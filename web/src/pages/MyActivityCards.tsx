import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, List, Popconfirm, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";

interface SignIn {
  id: number;
  occurredAt: string;
  result: string;
  failureCode: string | null;
  clientId: string | null;
  application: string | null;
  ip: string | null;
  userAgent: string | null;
  mfaUsed: boolean;
}

interface MyApp {
  consentId: string;
  name: string;
  publisher: string | null;
  scopes: string[];
  grantedAt: string;
}

interface MyGroup {
  id: string;
  displayName: string;
  mail: string | null;
  type: string;
}

/** Contract 1.28 (B-22): a group I own; expiresAt null = it does not expire. */
interface OwnedGroup {
  id: string;
  displayName: string;
  mail: string | null;
  expiresAt: string | null;
}

/** docs/13 row 2e: my home organisation and the ones that invited me as a guest. */
interface Organization {
  tenantId: string;
  name: string;
  relationship: "home" | "guest";
  current: boolean;
  since: string | null;
}

interface Device {
  id: string;
  lastSeenAt: string;
  ip: string | null;
  userAgent: string | null;
  rememberedUntil: string | null;
}

/** PROMPT 6.7: recent sign-in activity, applications with access, my groups, devices, download my data. */
export function MyActivityCards({ prefs }: { prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const signIns = useQuery({ queryKey: ["me", "sign-ins"], queryFn: () => api<SignIn[]>("/me/v1/sign-ins?top=20") });
  const apps = useQuery({ queryKey: ["me", "apps"], queryFn: () => api<MyApp[]>("/me/v1/apps") });
  const groups = useQuery({ queryKey: ["me", "groups"], queryFn: () => api<MyGroup[]>("/me/v1/groups") });
  const owned = useQuery({ queryKey: ["me", "groups", "owned"], queryFn: () => api<OwnedGroup[]>("/me/v1/groups/owned") });
  const devices = useQuery({ queryKey: ["me", "devices"], queryFn: () => api<Device[]>("/me/v1/devices") });
  const orgs = useQuery({ queryKey: ["me", "organizations"], queryFn: () => api<Organization[]>("/me/v1/organizations") });
  const leave = useMutation({
    mutationFn: (id: string) => api<{ signedOut: boolean }>(`/me/v1/organizations/${id}/leave`, { method: "POST" }),
    onSuccess: (r) => {
      void message.success(t("orgs.left"));
      if (r.signedOut) {
        window.location.assign("/portal/");
        return;
      }
      return qc.invalidateQueries({ queryKey: ["me", "organizations"] });
    },
    onError,
  });
  const renew = useMutation({
    mutationFn: (id: string) => api(`/me/v1/groups/${id}/renew`, { method: "POST" }),
    onSuccess: () => {
      void message.success(t("owned.renewed"));
      return qc.invalidateQueries({ queryKey: ["me", "groups", "owned"] });
    },
    onError,
  });
  const revokeApp = useMutation({
    mutationFn: (id: string) => api(`/me/v1/apps/${id}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["me", "apps"] }),
    onError,
  });
  // docs/13 row 2c: "this wasn't me" ends my other sessions; then the password change.
  const report = useMutation({
    mutationFn: (id: number) => api<{ sessionsEnded: number; passwordChangeUrl: string | null }>(`/me/v1/sign-ins/${id}/report`, { method: "POST" }),
    onSuccess: (r) => {
      void message.success(t("activity.reported", { count: r.sessionsEnded }));
      if (r.passwordChangeUrl) {
        window.location.assign(r.passwordChangeUrl);
      }
    },
    onError,
  });
  const forget = useMutation({
    mutationFn: (id: string) => api(`/me/v1/devices/${id}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["me", "devices"] }),
    onError,
  });

  return (
    <>
      <Card title={t("activity.title")}>
        <Table<SignIn>
          rowKey="id" dataSource={signIns.data ?? []} loading={signIns.isPending} pagination={false} style={{ overflowX: "auto" }} size="small"
          columns={[
            { title: t("activity.when"), dataIndex: "occurredAt", render: (v: string) => formatDateTime(v, prefs) },
            {
              title: t("activity.result"),
              render: (_, s) => (s.result === "SUCCESS"
                ? <Tag color="green">{t("activity.success")}</Tag>
                : <Tag color="red">{t("activity.failure")}{s.failureCode ? ` · ${s.failureCode}` : ""}</Tag>),
            },
            { title: t("activity.app"), render: (_, s) => s.application ?? s.clientId ?? t("activity.portal") },
            { title: t("session.ip"), dataIndex: "ip", render: (v: string | null) => v ?? "—" },
            { title: t("session.device"), dataIndex: "userAgent", render: (v: string | null) => <Typography.Text ellipsis style={{ maxWidth: 260 }}>{v ?? "—"}</Typography.Text> },
            {
              title: t("activity.actions"),
              render: (_, s) => (
                <Popconfirm title={t("activity.report_confirm")} onConfirm={() => report.mutate(s.id)} okText={t("common.yes")} cancelText={t("common.no")}>
                  <Button size="small" danger loading={report.isPending && report.variables === s.id}>{t("activity.report")}</Button>
                </Popconfirm>
              ),
            },
          ]}
        />
        <Typography.Paragraph type="secondary" style={{ marginTop: 12 }}>{t("activity.not_you")}</Typography.Paragraph>
      </Card>
      <Card title={t("orgs.title")}>
        <List
          dataSource={orgs.data ?? []} loading={orgs.isPending}
          renderItem={(o) => (
            <List.Item actions={o.relationship === "guest" ? [
              <Popconfirm key="leave" title={t("orgs.leave_confirm", { name: o.name })} onConfirm={() => leave.mutate(o.tenantId)} okText={t("common.yes")} cancelText={t("common.no")}>
                <Button danger size="small">{t("orgs.leave")}</Button>
              </Popconfirm>,
            ] : []}>
              <List.Item.Meta
                title={<Space wrap><bdi>{o.name}</bdi>{o.current && <Tag color="blue">{t("orgs.current")}</Tag>}</Space>}
                description={o.relationship === "home" ? t("orgs.home") : t("orgs.guest", { at: o.since ? formatDateTime(o.since, prefs) : "—" })}
              />
            </List.Item>
          )}
        />
      </Card>
      <Card title={t("myapps.title")}>
        <List
          dataSource={apps.data ?? []} loading={apps.isPending} locale={{ emptyText: t("myapps.none") }}
          renderItem={(a) => (
            <List.Item actions={[
              <Popconfirm key="revoke" title={t("myapps.revoke_confirm")} onConfirm={() => revokeApp.mutate(a.consentId)} okText={t("common.yes")} cancelText={t("common.no")}>
                <Button danger size="small">{t("myapps.revoke")}</Button>
              </Popconfirm>,
            ]}>
              <List.Item.Meta
                title={<bdi>{a.name}</bdi>}
                description={t("myapps.granted", { at: formatDateTime(a.grantedAt, prefs), scopes: a.scopes.join(", ") })}
              />
            </List.Item>
          )}
        />
      </Card>
      <Card title={t("mygroups.title")}>
        <List
          dataSource={groups.data ?? []} loading={groups.isPending} locale={{ emptyText: t("mygroups.none") }}
          renderItem={(g) => <List.Item><Space wrap><bdi>{g.displayName}</bdi>{g.mail && <Typography.Text type="secondary"><bdi>{g.mail}</bdi></Typography.Text>}</Space></List.Item>}
        />
      </Card>
      {(owned.data?.length ?? 0) > 0 && (
        <Card title={t("owned.title")}>
          <List
            dataSource={owned.data ?? []} loading={owned.isPending}
            renderItem={(g) => (
              <List.Item actions={g.expiresAt
                ? [<Button key="renew" size="small" loading={renew.isPending && renew.variables === g.id} onClick={() => renew.mutate(g.id)}>{t("owned.renew")}</Button>]
                : []}>
                <List.Item.Meta
                  title={<bdi>{g.displayName}</bdi>}
                  description={g.expiresAt ? t("owned.expires", { at: formatDateTime(g.expiresAt, prefs) }) : t("owned.no_expiry")}
                />
              </List.Item>
            )}
          />
        </Card>
      )}
      <Card title={t("devices.title")}>
        <List
          dataSource={devices.data ?? []} loading={devices.isPending} locale={{ emptyText: t("devices.none") }}
          renderItem={(d) => (
            <List.Item actions={[<Button key="forget" size="small" onClick={() => forget.mutate(d.id)}>{t("devices.forget")}</Button>]}>
              <List.Item.Meta
                title={<Typography.Text ellipsis style={{ display: "block", maxWidth: "100%" }}>{d.userAgent ?? "—"}</Typography.Text>}
                description={t("devices.seen", { at: formatDateTime(d.lastSeenAt, prefs), ip: d.ip ?? "—" }) +
                  (d.rememberedUntil ? " · " + t("devices.remembered", { until: formatDateTime(d.rememberedUntil, prefs) }) : "")}
              />
            </List.Item>
          )}
        />
      </Card>
      <Card title={t("export.title")}>
        <Typography.Paragraph>{t("export.intro")}</Typography.Paragraph>
        <Button href="/me/v1/export" download="blueid-my-data.json">{t("export.download")}</Button>
      </Card>
    </>
  );
}

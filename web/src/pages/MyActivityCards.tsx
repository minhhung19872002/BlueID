import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Input, List, Modal, Popconfirm, Space, Switch, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure } from "../api/client";
import { deviceName, failureText } from "../readable";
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
  /** Contract 1.78 (BUG-201): false = through another group, or kept by a rule or another system. */
  canLeave: boolean;
  membership: "ASSIGNED" | "DYNAMIC";
  source: string;
}

/** Contract 1.28 (B-22): a group I own; expiresAt null = it does not expire. */
interface OwnedGroup {
  id: string;
  displayName: string;
  mail: string | null;
  expiresAt: string | null;
  /** Contract 1.49 (B-42): the organisation lets me invite guests into this group. */
  mayInviteGuests: boolean;
  /** Contract 1.61 (docs/00 D139): members may ask to join; how many wait for my answer. */
  acceptsJoinRequests: boolean;
  waitingJoinRequests: number;
}

interface JoinRequest { id: string; displayName: string; userPrincipalName: string; reason: string | null; requestedAt: string }

/** Contract 1.61: a private group whose owners take requests; requestedAt = mine waits. */
interface RequestableGroup { id: string; displayName: string; description: string | null; requestedAt: string | null }

/** Contract 1.61: private groups I may ask to join. */
function RequestableGroups({ search, prefs }: { search: string; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const [asking, setAsking] = useState<RequestableGroup | null>(null);
  const [reason, setReason] = useState("");
  const groups = useQuery({ queryKey: ["me", "groups", "requestable", search], queryFn: () => api<RequestableGroup[]>(`/me/v1/groups/requestable?search=${encodeURIComponent(search)}`) });
  const ask = useMutation({
    mutationFn: (id: string) => api(`/me/v1/groups/${id}/join-requests`, { method: "POST", body: { reason } }),
    onSuccess: () => { setAsking(null); return qc.invalidateQueries({ queryKey: ["me", "groups", "requestable"] }); },
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  return (
    <>
      <Typography.Title level={5} style={{ marginTop: 16 }}>{t("mygroups.ask_title")}</Typography.Title>
      <List
        dataSource={groups.data ?? []} loading={groups.isPending} locale={{ emptyText: t("mygroups.none_requestable") }}
        renderItem={(g) => (
          <List.Item actions={g.requestedAt ? [] : [<Button key="ask" size="small" onClick={() => { setReason(""); setAsking(g); }}>{t("mygroups.ask")}</Button>]}>
            <List.Item.Meta title={<bdi>{g.displayName}</bdi>} description={<>
              {g.description && <div><bdi>{g.description}</bdi></div>}
              {g.requestedAt && t("mygroups.asked", { at: formatDateTime(g.requestedAt, prefs) })}
            </>} />
          </List.Item>
        )}
      />
      <Modal open={asking !== null} title={asking?.displayName} onCancel={() => setAsking(null)} okText={t("mygroups.ask")} cancelText={t("common.cancel")} destroyOnClose
        okButtonProps={{ loading: ask.isPending }} onOk={() => asking && ask.mutate(asking.id)}>
        <Input.TextArea aria-label={t("mygroups.ask_reason")} placeholder={t("mygroups.ask_reason")} maxLength={500} rows={3} value={reason} onChange={(e) => setReason(e.target.value)} />
      </Modal>
    </>
  );
}

/** Contract 1.61: whether members may ask to join my group, and the requests that wait. */
function OwnedGroupRequests({ group, prefs }: { group: OwnedGroup; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const requests = useQuery({ queryKey: ["me", "groups", group.id, "join-requests"], queryFn: () => api<JoinRequest[]>(`/me/v1/groups/${group.id}/join-requests`) });
  const onSettled = () => qc.invalidateQueries({ queryKey: ["me", "groups"] });
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const accept = useMutation({ mutationFn: (enabled: boolean) => api(`/me/v1/groups/${group.id}/join-requests`, { method: "PUT", body: { enabled } }), onSettled, onError });
  const decide = useMutation({ mutationFn: (x: { id: string; how: "approve" | "deny" }) => api(`/me/v1/groups/${group.id}/join-requests/${x.id}/${x.how}`, { method: "POST", body: {} }), onSettled, onError });
  return (
    <Space direction="vertical" style={{ width: "100%" }}>
      <Space wrap><Switch aria-label={t("owned.accept_requests")} checked={group.acceptsJoinRequests} loading={accept.isPending} onChange={(v) => accept.mutate(v)} /><span>{t("owned.accept_requests")}</span></Space>
      <Typography.Text type="secondary">{t("owned.accept_requests_help")}</Typography.Text>
      {(requests.data?.length ?? 0) > 0 && (
        <List size="small" header={<Typography.Text strong>{t("owned.requests")}</Typography.Text>} dataSource={requests.data}
          renderItem={(r) => (
            <List.Item actions={[
              <Button key="approve" size="small" type="primary" disabled={decide.isPending} onClick={() => decide.mutate({ id: r.id, how: "approve" })}>{t("owned.approve")}</Button>,
              <Popconfirm key="deny" title={t("owned.deny_confirm", { name: r.displayName })} onConfirm={() => decide.mutate({ id: r.id, how: "deny" })} okText={t("common.yes")} cancelText={t("common.no")}>
                <Button size="small" disabled={decide.isPending}>{t("owned.deny")}</Button>
              </Popconfirm>,
            ]}>
              <List.Item.Meta title={<bdi>{r.displayName}</bdi>} description={<><div><bdi>{r.userPrincipalName}</bdi> · {formatDateTime(r.requestedAt, prefs)}</div>{r.reason && <div><bdi>{r.reason}</bdi></div>}</>} />
            </List.Item>
          )} />
      )}
    </Space>
  );
}

/** docs/13 row 3d (docs/00 D93): a public group I may join. */
interface JoinableGroup {
  id: string;
  displayName: string;
  description: string | null;
  mail: string | null;
}

/** The people of a group I own: add by sign-in name, remove (docs/00 D93). */
function OwnedGroupMembers({ groupId, mayInviteGuests }: { groupId: string; mayInviteGuests: boolean }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const key = ["me", "groups", groupId, "members"];
  const members = useQuery({ queryKey: key, queryFn: () => api<{ userId: string; displayName: string; userPrincipalName: string }[]>(`/me/v1/groups/${groupId}/members`) });
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const add = useMutation({
    mutationFn: () => api(`/me/v1/groups/${groupId}/members`, { method: "POST", body: { userPrincipalName: name.trim() } }),
    onSuccess: () => { setName(""); return qc.invalidateQueries({ queryKey: key }); },
    onError,
  });
  const [guest, setGuest] = useState("");
  const invite = useMutation({
    mutationFn: () => api<{ existing: boolean }>(`/me/v1/groups/${groupId}/guests`, { method: "POST", body: { email: guest.trim() } }),
    onSuccess: (g) => {
      void message.success(t(g.existing ? "owned.guest_added" : "owned.guest_invited"));
      setGuest("");
      return qc.invalidateQueries({ queryKey: key });
    },
    onError,
  });
  const remove = useMutation({
    mutationFn: (userId: string) => api(`/me/v1/groups/${groupId}/members/${userId}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: key }),
    onError,
  });
  return (
    <Space direction="vertical" style={{ width: "100%" }}>
      <List
        size="small" dataSource={members.data ?? []} loading={members.isPending} locale={{ emptyText: t("owned.no_members") }}
        renderItem={(m) => (
          <List.Item actions={[
            <Popconfirm key="remove" title={t("owned.remove_confirm", { name: m.displayName })} onConfirm={() => remove.mutate(m.userId)} okText={t("common.yes")} cancelText={t("common.no")}>
              <Button size="small">{t("owned.remove")}</Button>
            </Popconfirm>,
          ]}>
            <List.Item.Meta title={<bdi>{m.displayName}</bdi>} description={<bdi>{m.userPrincipalName}</bdi>} />
          </List.Item>
        )}
      />
      <Space.Compact style={{ width: "100%" }}>
        <Input aria-label={t("owned.add_placeholder")} placeholder={t("owned.add_placeholder")} value={name} onChange={(e) => setName(e.target.value)} onPressEnter={() => name.trim() && add.mutate()} />
        <Button onClick={() => add.mutate()} disabled={!name.trim()} loading={add.isPending}>{t("owned.add")}</Button>
      </Space.Compact>
      {mayInviteGuests && (
        <Space.Compact style={{ width: "100%" }}>
          <Input type="email" autoComplete="off" aria-label={t("owned.guest_placeholder")} placeholder={t("owned.guest_placeholder")} value={guest}
            onChange={(e) => setGuest(e.target.value)} onPressEnter={() => guest.includes("@") && invite.mutate()} />
          <Button onClick={() => invite.mutate()} disabled={!guest.includes("@")} loading={invite.isPending}>{t("owned.guest_invite")}</Button>
        </Space.Compact>
      )}
    </Space>
  );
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
  const [search, setSearch] = useState("");
  const [openGroup, setOpenGroup] = useState<string | null>(null);
  const joinable = useQuery({
    queryKey: ["me", "groups", "joinable", search],
    queryFn: () => api<JoinableGroup[]>(`/me/v1/groups/joinable?search=${encodeURIComponent(search)}`),
  });
  const groupsChanged = () => qc.invalidateQueries({ queryKey: ["me", "groups"] });
  const join = useMutation({ mutationFn: (id: string) => api(`/me/v1/groups/${id}/join`, { method: "POST" }), onSuccess: groupsChanged, onError });
  const leaveGroup = useMutation({ mutationFn: (id: string) => api(`/me/v1/groups/${id}/leave`, { method: "POST" }), onSuccess: groupsChanged, onError });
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
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Card title={t("activity.title")}>
        <Table<SignIn>
          rowKey="id" dataSource={signIns.data ?? []} loading={signIns.isPending} pagination={false} style={{ overflowX: "auto" }} size="small"
          columns={[
            { title: t("activity.when"), dataIndex: "occurredAt", render: (v: string) => formatDateTime(v, prefs) },
            {
              title: t("activity.result"),
              render: (_, s) => (s.result === "SUCCESS"
                ? <Tag color="green">{t("activity.success")}</Tag>
                : <Tag color="red">{t("activity.failure")}{s.failureCode ? ` · ${failureText(t, s.failureCode)}` : ""}</Tag>),
            },
            { title: t("activity.app"), render: (_, s) => s.application ?? s.clientId ?? t("activity.portal") },
            { title: t("session.ip"), dataIndex: "ip", render: (v: string | null) => v ?? "—" },
            { title: t("session.device"), dataIndex: "userAgent", render: (v: string | null) => <span title={v ?? undefined}>{deviceName(t, v)}</span> },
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
          renderItem={(g) => (
            <List.Item actions={!g.canLeave ? [] : [
              <Popconfirm key="leave" title={t("mygroups.leave_confirm", { name: g.displayName })} onConfirm={() => leaveGroup.mutate(g.id)} okText={t("common.yes")} cancelText={t("common.no")}>
                <Button size="small">{t("mygroups.leave")}</Button>
              </Popconfirm>,
            ]}>
              <Space wrap><bdi>{g.displayName}</bdi>{g.mail && <Typography.Text type="secondary"><bdi>{g.mail}</bdi></Typography.Text>}
                {!g.canLeave && <Tag>{t(g.membership === "DYNAMIC" ? "mygroups.by_rule" : g.source !== "LOCAL" ? "mygroups.synced" : "mygroups.through_group")}</Tag>}</Space>
            </List.Item>
          )}
        />
        <Typography.Title level={5} style={{ marginTop: 16 }}>{t("mygroups.join_title")}</Typography.Title>
        <Input.Search aria-label={t("mygroups.search")} placeholder={t("mygroups.search")} allowClear onSearch={setSearch} style={{ maxWidth: 360 }} />
        <List
          dataSource={joinable.data ?? []} loading={joinable.isPending} locale={{ emptyText: t("mygroups.none_joinable") }}
          renderItem={(g) => (
            <List.Item actions={[
              <Button key="join" size="small" type="primary" loading={join.isPending && join.variables === g.id} onClick={() => join.mutate(g.id)}>{t("mygroups.join")}</Button>,
            ]}>
              <List.Item.Meta title={<bdi>{g.displayName}</bdi>} description={g.description ? <bdi>{g.description}</bdi> : null} />
            </List.Item>
          )}
        />
        <RequestableGroups search={search} prefs={prefs} />
      </Card>
      {(owned.data?.length ?? 0) > 0 && (
        <Card title={t("owned.title")}>
          <List
            dataSource={owned.data ?? []} loading={owned.isPending}
            renderItem={(g) => (
              <List.Item actions={[
                <Button key="members" size="small" onClick={() => setOpenGroup(openGroup === g.id ? null : g.id)} aria-expanded={openGroup === g.id}>{t("owned.members")}</Button>,
                ...(g.expiresAt
                  ? [<Button key="renew" size="small" loading={renew.isPending && renew.variables === g.id} onClick={() => renew.mutate(g.id)}>{t("owned.renew")}</Button>]
                  : []),
              ]}>
                <Space direction="vertical" style={{ width: "100%" }}>
                  <List.Item.Meta
                    title={<Space wrap><bdi>{g.displayName}</bdi>{g.waitingJoinRequests > 0 && <Tag color="blue">{t("owned.waiting", { count: g.waitingJoinRequests })}</Tag>}</Space>}
                    description={g.expiresAt ? t("owned.expires", { at: formatDateTime(g.expiresAt, prefs) }) : t("owned.no_expiry")}
                  />
                  {openGroup === g.id && <OwnedGroupRequests group={g} prefs={prefs} />}
                  {openGroup === g.id && <OwnedGroupMembers groupId={g.id} mayInviteGuests={g.mayInviteGuests} />}
                </Space>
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
                title={<Typography.Text ellipsis style={{ display: "block", maxWidth: "100%" }} title={d.userAgent ?? undefined}>{deviceName(t, d.userAgent)}</Typography.Text>}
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
    </Space>
  );
}

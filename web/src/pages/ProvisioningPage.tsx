import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, Checkbox, Descriptions, Form, Input, Popconfirm, Radio, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type Me } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";

interface SyncReport {
  mode: string;
  finishedAt: string | null;
  errors?: string[];
  users: { read: number; created: number; updated: number; unchanged: number; disabled: number; failed: number };
  groups: { read: number; created: number; updated: number; failed: number };
}

interface Client {
  id: string;
  name: string;
  kind: "token" | "agent";
  enabled: boolean;
  passThrough: boolean;
  lastUsedAt: string | null;
  online: boolean;
  lastSyncReport: SyncReport | null;
}

interface Setup {
  clients: Client[];
  scimBaseUrl: string;
  agentBaseUrl: string;
  tenantId: string;
}

/** Who pushes people and groups into the organisation (PROMPT 6.10): an IdP over SCIM with a token, or BlueID Connect agents. */
export function ProvisioningPage({ me, prefs }: { me: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const canWrite = me.permissions.includes("tenant.domains.write");
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const setup = useQuery({ queryKey: ["provisioning"], queryFn: () => api<Setup>("/admin/v1/provisioning") });
  const refresh = () => qc.invalidateQueries({ queryKey: ["provisioning"] });
  const [token, setToken] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [kind, setKind] = useState<"token" | "agent">("token");
  const [jwk, setJwk] = useState("");
  const [passThrough, setPassThrough] = useState(false);

  const create = useMutation({
    mutationFn: () => {
      let publicKeyJwk: unknown = null;
      if (kind === "agent") {
        try {
          publicKeyJwk = JSON.parse(jwk);
        } catch {
          throw new Error(t("provisioning.jwk_not_json"));
        }
      }
      return api<{ client: Client; token: string }>("/admin/v1/provisioning/clients", { method: "POST", body: { name, kind, publicKeyJwk, passThrough } });
    },
    onSuccess: async (r) => {
      setToken(r.token || null);
      setName("");
      setJwk("");
      await refresh();
    },
    onError: (e) => (e instanceof Error && !(e instanceof ApiFailure) ? void message.error(e.message) : onError(e)),
  });
  const update = useMutation({
    mutationFn: ({ id, body }: { id: string; body: object }) => api<Client>(`/admin/v1/provisioning/clients/${id}`, { method: "PATCH", body }),
    onSuccess: refresh,
    onError,
  });
  const rotate = useMutation({
    mutationFn: (id: string) => api<{ client: Client; token: string }>(`/admin/v1/provisioning/clients/${id}/token`, { method: "POST" }),
    onSuccess: async (r) => {
      setToken(r.token);
      await refresh();
    },
    onError,
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`/admin/v1/provisioning/clients/${id}`, { method: "DELETE" }),
    onSuccess: refresh,
    onError,
  });

  const s = setup.data;
  const report = (r: SyncReport | null) => r
    ? t("provisioning.report", { ...r.users, groups: r.groups.read, when: r.finishedAt ? formatDateTime(r.finishedAt, prefs) : "—" })
    : "—";

  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("provisioning.title")}</Typography.Title>
      <Typography.Paragraph type="secondary">{t("provisioning.intro")}</Typography.Paragraph>
      {s && (
        <Card title={t("provisioning.endpoints")}>
          <Descriptions column={1} size="small" layout="vertical">
            <Descriptions.Item label={t("provisioning.scim_url")}><Typography.Text copyable style={{ wordBreak: "break-all" }}>{s.scimBaseUrl}</Typography.Text></Descriptions.Item>
            <Descriptions.Item label={t("provisioning.tenant_id")}><Typography.Text copyable>{s.tenantId}</Typography.Text></Descriptions.Item>
          </Descriptions>
        </Card>
      )}
      {token && (
        <Alert type="warning" showIcon closable onClose={() => setToken(null)} message={t("provisioning.token_once")}
          description={<Typography.Text copyable code style={{ wordBreak: "break-all" }} id="provisioning-token">{token}</Typography.Text>} />
      )}
      <Card title={t("provisioning.clients")}>
        <Table<Client>
          rowKey="id" dataSource={s?.clients ?? []} loading={setup.isPending} pagination={false} scroll={{ x: 1000 }}
          columns={[
            { title: t("provisioning.name"), dataIndex: "name", render: (v: string) => <bdi>{v}</bdi> },
            { title: t("provisioning.kind"), dataIndex: "kind", render: (v: string) => <Tag>{v === "agent" ? "BlueID Connect" : "SCIM token"}</Tag> },
            {
              title: t("provisioning.state"),
              render: (_, c) => (
                <Space wrap size={4}>
                  {!c.enabled && <Tag color="red">{t("provisioning.disabled")}</Tag>}
                  {c.kind === "agent" && (c.online ? <Tag color="green">{t("provisioning.online")}</Tag> : <Tag>{t("provisioning.offline")}</Tag>)}
                  {c.passThrough && <Tag color="blue">{t("provisioning.pass_through")}</Tag>}
                </Space>
              ),
            },
            { title: t("provisioning.last_used"), dataIndex: "lastUsedAt", render: (v: string | null) => (v ? formatDateTime(v, prefs) : "—") },
            { title: t("provisioning.last_sync"), render: (_, c) => (c.kind !== "agent" ? "—" : (
              <>
                {report(c.lastSyncReport)}
                {(c.lastSyncReport?.errors?.length ?? 0) > 0 && (
                  <details>
                    <summary><Typography.Text type="danger">{t("provisioning.sync_errors", { count: c.lastSyncReport!.errors!.length })}</Typography.Text></summary>
                    <ul style={{ margin: 0, paddingInlineStart: 16, wordBreak: "break-word" }}>
                      {c.lastSyncReport!.errors!.map((e, i) => <li key={i}><bdi>{e}</bdi></li>)}
                    </ul>
                  </details>
                )}
              </>
            )) },
            {
              title: t("common.actions"),
              render: (_, c) => canWrite && (
                <Space wrap>
                  <Button size="small" onClick={() => update.mutate({ id: c.id, body: { enabled: !c.enabled } })}>
                    {c.enabled ? t("provisioning.disable") : t("provisioning.enable")}
                  </Button>
                  {c.kind === "agent" && (
                    <Button size="small" onClick={() => update.mutate({ id: c.id, body: { passThrough: !c.passThrough } })}>
                      {c.passThrough ? t("provisioning.pass_through_off") : t("provisioning.pass_through_on")}
                    </Button>
                  )}
                  {c.kind === "token" && (
                    <Popconfirm title={t("provisioning.rotate_confirm")} onConfirm={() => rotate.mutate(c.id)}>
                      <Button size="small">{t("provisioning.rotate")}</Button>
                    </Popconfirm>
                  )}
                  <Popconfirm title={t("provisioning.delete_confirm")} onConfirm={() => remove.mutate(c.id)}>
                    <Button size="small" danger>{t("common.delete")}</Button>
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
      </Card>
      {canWrite && (
        <Card title={t("provisioning.add")}>
          <Form layout="vertical" onFinish={() => create.mutate()}>
            <Form.Item label={t("provisioning.name")} htmlFor="prov-name" required>
              <Input id="prov-name" value={name} maxLength={200} onChange={(e) => setName(e.target.value)} />
            </Form.Item>
            <Form.Item label={t("provisioning.kind")}>
              <Radio.Group value={kind} onChange={(e) => setKind(e.target.value)}>
                <Radio value="token">{t("provisioning.kind_token")}</Radio>
                <Radio value="agent">{t("provisioning.kind_agent")}</Radio>
              </Radio.Group>
            </Form.Item>
            {kind === "agent" && (
              <>
                <Form.Item label={t("provisioning.jwk")} htmlFor="prov-jwk" required extra={t("provisioning.jwk_hint")}>
                  <Input.TextArea id="prov-jwk" rows={4} value={jwk} onChange={(e) => setJwk(e.target.value)} spellCheck={false} />
                </Form.Item>
                <Checkbox checked={passThrough} onChange={(e) => setPassThrough(e.target.checked)}>{t("provisioning.pass_through_long")}</Checkbox>
              </>
            )}
            <div style={{ marginTop: 16 }}>
              <Button type="primary" htmlType="submit" loading={create.isPending} disabled={!name.trim() || (kind === "agent" && !jwk.trim())}>
                {t("provisioning.create")}
              </Button>
            </div>
          </Form>
        </Card>
      )}
    </Space>
  );
}

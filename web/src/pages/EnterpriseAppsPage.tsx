import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, Checkbox, Descriptions, Drawer, Form, Input, List, Popconfirm, Select, Space, Switch, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type DirectoryUser, type Group, type Me, type Page } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";
import { useAttributes } from "./ExtensionAttributes";

/** Contract 1.67: an extra field of the SCIM push and the attribute the application knows it by. */
interface OutboundAttribute {
  source: string;
  target: string;
}

const enterpriseUser = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
const usualTarget = (source: string) => source === "department" ? `${enterpriseUser}:department`
  : source === "employee_id" ? `${enterpriseUser}:employeeNumber`
    : `urn:blueid:params:scim:schemas:extension:organisation:1.0:User:${source === "office_location" ? "officeLocation" : source.replace(/^ext\./, "")}`;

interface Outbound {
  targetUrl: string;
  enabled: boolean;
  attributes?: OutboundAttribute[] | null;
  pushGroups?: boolean;
  lastRunAt: string | null;
  lastReport: { created: number; adopted: number; updated: number; deactivated: number; failed: number;
    errors?: string[]; groupsCreated?: number; groupsUpdated?: number; groupsEmptied?: number } | null;
}

interface SamlApp {
  id: string;
  name: string;
  entityId: string;
  acsUrl: string;
  nameIdFormat: "email" | "persistent";
  assignmentRequired: boolean;
  enabled: boolean;
  assignments: number;
  provisioning: Outbound | null;
  launchUrl: string;
  sloUrl: string | null;
  signingCertificate: AppCertificate | null;
  encryptionCertificate: AppCertificate | null;
  encryptionMethod: "aes256-gcm" | "aes256-cbc";
}

interface AppCertificate {
  thumbprint: string;
  subject: string;
  notAfter: string;
}

interface OidcApp {
  id: string;
  name: string;
  clientId: string;
  assignmentRequired: boolean;
  assignments: number;
  provisioning: Outbound | null;
}

interface Setup {
  idp: { entityId: string; ssoUrl: string; sloUrl: string | null; metadataUrl: string; certificates: { thumbprint: string; notAfter: string; active: boolean }[] };
  saml: SamlApp[];
  oidc: OidcApp[];
}

interface Assignment {
  id: string;
  userId: string | null;
  userPrincipalName: string | null;
  groupId: string | null;
  groupName: string | null;
}

/** Certificates: null keeps the stored one, "" removes it, PEM or base64 replaces it (contract 1.21). */
interface Draft {
  id: string | null;
  name: string;
  entityId: string;
  acsUrl: string;
  nameIdFormat: "email" | "persistent";
  assignmentRequired: boolean;
  enabled: boolean;
  metadataXml: string;
  sloUrl: string;
  signingCertificate: string | null;
  encryptionCertificate: string | null;
  encryptionMethod: "aes256-gcm" | "aes256-cbc";
  current?: SamlApp;
}

const blank: Draft = {
  id: null, name: "", entityId: "", acsUrl: "", nameIdFormat: "email", assignmentRequired: true, enabled: true, metadataXml: "", sloUrl: "",
  signingCertificate: null, encryptionCertificate: null, encryptionMethod: "aes256-gcm",
};

const draftOf = (a: SamlApp): Draft => ({
  id: a.id, name: a.name, entityId: a.entityId, acsUrl: a.acsUrl, nameIdFormat: a.nameIdFormat, assignmentRequired: a.assignmentRequired, enabled: a.enabled,
  metadataXml: "", sloUrl: a.sloUrl ?? "", signingCertificate: null, encryptionCertificate: null, encryptionMethod: a.encryptionMethod, current: a,
});

/** What the API takes: metadata fills empty fields; an emptied SLO address switches Single Logout off. */
const bodyOf = (d: Draft) => ({
  name: d.name, entityId: d.entityId.trim() || null, acsUrl: d.acsUrl.trim() || null, nameIdFormat: d.nameIdFormat, assignmentRequired: d.assignmentRequired,
  enabled: d.enabled, metadataXml: d.metadataXml.trim() || null, sloUrl: d.metadataXml.trim() && !d.sloUrl.trim() ? null : d.sloUrl.trim(),
  signingCertificate: d.signingCertificate, encryptionCertificate: d.encryptionCertificate, encryptionMethod: d.encryptionMethod,
});

/** Third-party applications signing in with BlueID (SAML IdP, OIDC): who may use them, and SCIM push (PROMPT 6.11). */
export function EnterpriseAppsPage({ me, prefs }: { me: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const canWrite = me.permissions.includes("apps.write");
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const setup = useQuery({ queryKey: ["enterprise-apps"], queryFn: () => api<Setup>("/admin/v1/enterprise-apps") });
  const refresh = () => qc.invalidateQueries({ queryKey: ["enterprise-apps"] });
  const [draft, setDraft] = useState<Draft | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);
  // Looked up again on every answer: a copy kept from the click still showed what was removed or missed what was just saved (BUG-200).
  const open = [...(setup.data?.saml ?? []), ...(setup.data?.oidc ?? [])].find((a) => a.id === openId);

  const save = useMutation({
    mutationFn: (d: Draft) => d.id
      ? api(`/admin/v1/enterprise-apps/saml/${d.id}`, { method: "PUT", body: bodyOf(d) })
      : api("/admin/v1/enterprise-apps/saml", { method: "POST", body: bodyOf(d) }),
    onSuccess: async () => {
      void message.success(t("common.saved"));
      setDraft(null);
      await refresh();
    },
    onError,
  });
  const remove = useMutation({ mutationFn: (id: string) => api(`/admin/v1/enterprise-apps/saml/${id}`, { method: "DELETE" }), onSuccess: refresh, onError });
  const required = useMutation({
    mutationFn: (x: { id: string; required: boolean }) => api(`/admin/v1/enterprise-apps/oidc/${x.id}/assignment-required`, { method: "PUT", body: { required: x.required } }),
    onSuccess: refresh,
    onError,
  });
  const rotate = useMutation({ mutationFn: () => api("/admin/v1/enterprise-apps/saml-certificate/rotate", { method: "POST" }), onSuccess: refresh, onError });

  const idp = setup.data?.idp;
  const provisioningTag = (p: Outbound | null) => p
    ? <Tag color={p.enabled ? "blue" : "default"}>{t("eapps.scim_push")}{p.lastRunAt ? ` · ${formatDateTime(p.lastRunAt, prefs)}` : ""}</Tag>
    : null;

  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("eapps.title")}</Typography.Title>
      <Typography.Paragraph type="secondary">{t("eapps.intro")}</Typography.Paragraph>
      {idp && (
        <Card title={t("eapps.idp")} extra={canWrite && (
          <Popconfirm title={t("eapps.rotate_confirm")} onConfirm={() => rotate.mutate()}><Button>{t("eapps.rotate")}</Button></Popconfirm>
        )}>
          <Descriptions column={1} size="small" layout="vertical">
            <Descriptions.Item label={t("eapps.entity_id")}><Typography.Text copyable style={{ wordBreak: "break-all" }}>{idp.entityId}</Typography.Text></Descriptions.Item>
            <Descriptions.Item label={t("eapps.sso_url")}><Typography.Text copyable style={{ wordBreak: "break-all" }}>{idp.ssoUrl}</Typography.Text></Descriptions.Item>
            {idp.sloUrl && <Descriptions.Item label={t("eapps.slo_url")}><Typography.Text copyable style={{ wordBreak: "break-all" }}>{idp.sloUrl}</Typography.Text></Descriptions.Item>}
            <Descriptions.Item label={t("eapps.metadata_url")}><Typography.Text copyable style={{ wordBreak: "break-all" }}>{idp.metadataUrl}</Typography.Text></Descriptions.Item>
            <Descriptions.Item label={t("eapps.certificates")}>
              <Space direction="vertical" size={0}>
                {idp.certificates.map((c) => (
                  <Typography.Text key={c.thumbprint} type={c.active ? undefined : "secondary"} style={{ wordBreak: "break-all" }}>
                    {c.thumbprint} · {t("eapps.until", { date: formatDateTime(c.notAfter, prefs) })} {c.active ? <Tag color="green">{t("eapps.active")}</Tag> : <Tag>{t("eapps.previous")}</Tag>}
                  </Typography.Text>
                ))}
              </Space>
            </Descriptions.Item>
          </Descriptions>
        </Card>
      )}
      <Card title={t("eapps.saml_apps")}>
        {canWrite && !draft && <Button id="eapps-add" style={{ marginBottom: 16 }} onClick={() => setDraft({ ...blank })}>{t("eapps.add_saml")}</Button>}
        <Table<SamlApp>
          rowKey="id" dataSource={setup.data?.saml ?? []} loading={setup.isPending} pagination={false} scroll={{ x: 900 }}
          columns={[
            { title: t("eapps.name"), dataIndex: "name", render: (v: string) => <bdi>{v}</bdi> },
            { title: t("eapps.sp_entity"), dataIndex: "entityId", render: (v: string) => <Typography.Text style={{ wordBreak: "break-all" }}>{v}</Typography.Text> },
            {
              title: t("eapps.state"),
              render: (_, a) => (
                <Space wrap size={4}>
                  {!a.enabled && <Tag color="red">{t("eapps.disabled")}</Tag>}
                  {a.assignmentRequired ? <Tag>{t("eapps.assigned_only", { n: a.assignments })}</Tag> : <Tag color="green">{t("eapps.everyone")}</Tag>}
                  {provisioningTag(a.provisioning)}
                  {a.sloUrl && <Tag>{t("eapps.slo_tag")}</Tag>}
                  {a.signingCertificate && <Tag>{t("eapps.signed_tag")}</Tag>}
                  {a.encryptionCertificate && <Tag color="purple">{t("eapps.encrypted_tag")}</Tag>}
                </Space>
              ),
            },
            {
              title: t("common.actions"),
              render: (_, a) => (
                <Space wrap>
                  <Button size="small" onClick={() => setOpenId(a.id)}>{t("eapps.access")}</Button>
                  {canWrite && <Button size="small" onClick={() => setDraft(draftOf(a))}>{t("common.edit")}</Button>}
                  {canWrite && (
                    <Popconfirm title={t("eapps.delete_confirm")} onConfirm={() => remove.mutate(a.id)}>
                      <Button size="small" danger>{t("common.delete")}</Button>
                    </Popconfirm>
                  )}
                </Space>
              ),
            },
          ]}
        />
      </Card>
      {draft && (
        <Card title={draft.id ? t("eapps.edit_saml") : t("eapps.add_saml")}>
          <Form layout="vertical" onFinish={() => save.mutate(draft)}>
            <Form.Item label={t("eapps.name")} htmlFor="eapp-name" required>
              <Input id="eapp-name" value={draft.name} maxLength={200} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
            </Form.Item>
            <Form.Item label={t("eapps.sp_metadata")} htmlFor="eapp-metadata" extra={t("eapps.sp_metadata_hint")}>
              <Input.TextArea id="eapp-metadata" rows={4} value={draft.metadataXml} spellCheck={false} onChange={(e) => setDraft({ ...draft, metadataXml: e.target.value })} />
            </Form.Item>
            <Form.Item label={t("eapps.sp_entity")} htmlFor="eapp-entity" required={!draft.metadataXml.trim()}>
              <Input id="eapp-entity" value={draft.entityId} onChange={(e) => setDraft({ ...draft, entityId: e.target.value })} />
            </Form.Item>
            <Form.Item label={t("eapps.acs")} htmlFor="eapp-acs" required={!draft.metadataXml.trim()} extra={t("eapps.acs_hint")}>
              <Input id="eapp-acs" value={draft.acsUrl} inputMode="url" onChange={(e) => setDraft({ ...draft, acsUrl: e.target.value })} />
            </Form.Item>
            <Form.Item label={t("eapps.app_slo")} htmlFor="eapp-slo" extra={t("eapps.app_slo_hint")}>
              <Input id="eapp-slo" value={draft.sloUrl} inputMode="url" onChange={(e) => setDraft({ ...draft, sloUrl: e.target.value })} />
            </Form.Item>
            <CertificateField id="eapp-signing" label={t("eapps.signing_cert")} hint={t("eapps.signing_cert_hint")} current={draft.current?.signingCertificate ?? null}
              value={draft.signingCertificate} onChange={(v) => setDraft({ ...draft, signingCertificate: v })} prefs={prefs} />
            <CertificateField id="eapp-encryption" label={t("eapps.encryption_cert")} hint={t("eapps.encryption_cert_hint")}
              current={draft.current?.encryptionCertificate ?? null} value={draft.encryptionCertificate}
              onChange={(v) => setDraft({ ...draft, encryptionCertificate: v })} prefs={prefs} />
            <Form.Item label={t("eapps.encryption_method")} htmlFor="eapp-cipher">
              <Select<"aes256-gcm" | "aes256-cbc"> id="eapp-cipher" value={draft.encryptionMethod} style={{ maxWidth: 320 }}
                onChange={(v) => setDraft({ ...draft, encryptionMethod: v })}
                options={[{ value: "aes256-gcm", label: t("eapps.cipher_gcm") }, { value: "aes256-cbc", label: t("eapps.cipher_cbc") }]} />
            </Form.Item>
            <Form.Item label={t("eapps.name_id")}>
              <Select<"email" | "persistent"> aria-label={t("eapps.name_id")} value={draft.nameIdFormat} onChange={(v) => setDraft({ ...draft, nameIdFormat: v })} style={{ maxWidth: 320 }}
                options={[{ value: "email", label: t("eapps.name_id_email") }, { value: "persistent", label: t("eapps.name_id_persistent") }]} />
            </Form.Item>
            <Space direction="vertical">
              <Checkbox checked={draft.assignmentRequired} onChange={(e) => setDraft({ ...draft, assignmentRequired: e.target.checked })}>{t("eapps.assignment_required")}</Checkbox>
              <Checkbox checked={draft.enabled} onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })}>{t("eapps.enabled")}</Checkbox>
            </Space>
            <Space wrap style={{ marginTop: 16, display: "flex" }}>
              <Button type="primary" htmlType="submit" loading={save.isPending} disabled={!draft.name.trim() || (!draft.metadataXml.trim() && (!draft.entityId.trim() || !draft.acsUrl.trim()))}>{t("common.save")}</Button>
              <Button onClick={() => setDraft(null)}>{t("common.cancel")}</Button>
            </Space>
          </Form>
        </Card>
      )}
      <Card title={t("eapps.oidc_apps")}>
        <Table<OidcApp>
          rowKey="id" dataSource={setup.data?.oidc ?? []} loading={setup.isPending} pagination={false} scroll={{ x: 700 }}
          columns={[
            { title: t("eapps.name"), dataIndex: "name", render: (v: string) => <bdi>{v}</bdi> },
            { title: "client_id", dataIndex: "clientId", render: (v: string) => <code>{v}</code> },
            {
              title: t("eapps.assignment_required"),
              render: (_, a) => <Switch checked={a.assignmentRequired} disabled={!canWrite} onChange={(v) => required.mutate({ id: a.id, required: v })}
                aria-label={t("eapps.assignment_required")} />,
            },
            {
              title: t("common.actions"),
              render: (_, a) => <Button size="small" onClick={() => setOpenId(a.id)}>{t("eapps.access")}</Button>,
            },
          ]}
        />
      </Card>
      {open && <AccessDrawer app={open} canWrite={canWrite} prefs={prefs} onClose={() => setOpenId(null)} onChanged={refresh} />}
    </Space>
  );
}

function AccessDrawer({ app, canWrite, prefs, onClose, onChanged }: {
  app: { id: string; name: string; provisioning: Outbound | null }; canWrite: boolean; prefs: DisplayPrefs; onClose: () => void; onChanged: () => void;
}) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const assignments = useQuery({ queryKey: ["app-assignments", app.id], queryFn: () => api<Assignment[]>(`/admin/v1/enterprise-apps/${app.id}/assignments`) });
  const [q, setQ] = useState("");
  const users = useQuery({ queryKey: ["users", "pick", q], queryFn: () => api<Page<DirectoryUser>>(`/admin/v1/users?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 });
  const groups = useQuery({ queryKey: ["groups", "pick", q], queryFn: () => api<Page<Group>>(`/admin/v1/groups?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 });
  const [url, setUrl] = useState(app.provisioning?.targetUrl ?? "");
  const [token, setToken] = useState("");
  const [enabled, setEnabled] = useState(app.provisioning?.enabled ?? true);
  const [extra, setExtra] = useState<OutboundAttribute[]>(app.provisioning?.attributes ?? []);
  const [pushGroups, setPushGroups] = useState(app.provisioning?.pushGroups ?? false);
  const defined = useAttributes();
  const sources = [
    ...(["department", "employee_id", "office_location"] as const).map((c) => ({ value: c as string, label: t(`claims.${c}`) })),
    ...(defined.data ?? []).map((a) => ({ value: `ext.${a.name}`, label: a.displayName })),
  ];
  const done = async () => {
    await qc.invalidateQueries({ queryKey: ["app-assignments", app.id] });
    onChanged();
  };
  const assign = useMutation({
    mutationFn: (v: string) => {
      const [kind, id] = v.split(":");
      return api(`/admin/v1/enterprise-apps/${app.id}/assignments`, { method: "POST", body: kind === "user" ? { userId: id } : { groupId: id } });
    },
    onSuccess: done,
    onError,
  });
  const unassign = useMutation({ mutationFn: (id: string) => api(`/admin/v1/enterprise-apps/assignments/${id}`, { method: "DELETE" }), onSuccess: done, onError });
  const saveProvisioning = useMutation({
    mutationFn: () => api(`/admin/v1/enterprise-apps/${app.id}/provisioning`, { method: "PUT", body: { targetUrl: url, token: token || null, enabled, attributes: extra, pushGroups } }),
    onSuccess: async () => {
      void message.success(t("common.saved"));
      setToken("");
      onChanged();
    },
    onError,
  });
  const stopProvisioning = useMutation({
    mutationFn: () => api(`/admin/v1/enterprise-apps/${app.id}/provisioning`, { method: "DELETE" }),
    onSuccess: () => { setUrl(""); setToken(""); setEnabled(true); setExtra([]); setPushGroups(false); onChanged(); },
    onError,
  });
  const report = app.provisioning?.lastReport;
  return (
    <Drawer open width={560} onClose={onClose} title={app.name}>
      <Typography.Title level={5}>{t("eapps.assignments")}</Typography.Title>
      {canWrite && (
        <Select aria-label={t("eapps.assign")} showSearch filterOption={false} onSearch={setQ} value={null} style={{ width: "100%", marginBottom: 12 }} placeholder={t("eapps.assign")}
          options={[
            ...(users.data?.items ?? []).map((u) => ({ value: `user:${u.id}`, label: `${u.displayName} (${u.userPrincipalName})` })),
            ...(groups.data?.items ?? []).map((g) => ({ value: `group:${g.id}`, label: `${t("groups.group")}: ${g.displayName}` })),
          ]}
          onChange={(v: string | null) => v && assign.mutate(v)} />
      )}
      <List
        dataSource={assignments.data ?? []} loading={assignments.isPending} locale={{ emptyText: t("eapps.nobody") }}
        renderItem={(a) => (
          <List.Item actions={canWrite ? [<Button key="x" size="small" onClick={() => unassign.mutate(a.id)}>{t("common.remove")}</Button>] : []}>
            <bdi>{a.userPrincipalName ?? `${t("groups.group")}: ${a.groupName}`}</bdi>
          </List.Item>
        )}
      />
      <Typography.Title level={5} style={{ marginTop: 24 }}>{t("eapps.scim_push")}</Typography.Title>
      <Typography.Paragraph type="secondary">{t("eapps.scim_push_intro")}</Typography.Paragraph>
      {report && app.provisioning?.lastRunAt && (
        <Typography.Paragraph>{t("eapps.scim_report", { ...report, when: formatDateTime(app.provisioning.lastRunAt, prefs) })}</Typography.Paragraph>
      )}
      {report && app.provisioning?.pushGroups && (
        <Typography.Paragraph>
          {t("eapps.scim_groups_report", { created: report.groupsCreated ?? 0, updated: report.groupsUpdated ?? 0, emptied: report.groupsEmptied ?? 0 })}
        </Typography.Paragraph>
      )}
      {report && (report.errors ?? []).length > 0 && (
        <Alert type="error" showIcon style={{ marginBottom: 16 }} message={t("eapps.scim_errors")}
          description={<ul style={{ margin: 0, paddingInlineStart: 18, overflowWrap: "anywhere" }}>{report.errors!.map((e, i) => <li key={i}><bdi>{e}</bdi></li>)}</ul>} />
      )}
      <Form layout="vertical" onFinish={() => saveProvisioning.mutate()} disabled={!canWrite}>
        <Form.Item label={t("eapps.scim_url")} htmlFor="eapp-scim-url" required>
          <Input id="eapp-scim-url" value={url} inputMode="url" onChange={(e) => setUrl(e.target.value)} />
        </Form.Item>
        <Form.Item label={t("eapps.scim_token")} htmlFor="eapp-scim-token" required={!app.provisioning} extra={app.provisioning ? t("eapps.token_keep") : undefined}>
          <Input.Password id="eapp-scim-token" value={token} autoComplete="new-password" onChange={(e) => setToken(e.target.value)} />
        </Form.Item>
        <Typography.Text strong>{t("eapps.scim_extra")}</Typography.Text>
        <Typography.Paragraph type="secondary">{t("eapps.scim_extra_help")}</Typography.Paragraph>
        {extra.map((a, i) => (
          <Space key={a.source} direction="vertical" size={4} style={{ width: "100%", marginBottom: 12 }}>
            <Space wrap>
              <Typography.Text>{sources.find((s) => s.value === a.source)?.label ?? a.source}</Typography.Text>
              <Button size="small" aria-label={`${t("common.remove")}: ${sources.find((s) => s.value === a.source)?.label ?? a.source}`}
                onClick={() => setExtra(extra.filter((_, n) => n !== i))}>{t("common.remove")}</Button>
            </Space>
            <Input dir="ltr" aria-label={`${t("eapps.scim_extra_target")}: ${sources.find((s) => s.value === a.source)?.label ?? a.source}`} value={a.target}
              onChange={(e) => setExtra(extra.map((x, n) => n === i ? { ...x, target: e.target.value } : x))} />
          </Space>
        ))}
        <Select aria-label={t("eapps.scim_extra_add")} placeholder={t("eapps.scim_extra_add")} value={null} style={{ width: "100%", marginBottom: 12 }}
          options={sources.filter((s) => !extra.some((x) => x.source === s.value))}
          onChange={(v: string | null) => v && setExtra([...extra, { source: v, target: usualTarget(v) }])} />
        <Checkbox checked={pushGroups} onChange={(e) => setPushGroups(e.target.checked)}>{t("eapps.scim_groups")}</Checkbox>
        <Typography.Paragraph type="secondary">{t("eapps.scim_groups_help")}</Typography.Paragraph>
        <Checkbox checked={enabled} onChange={(e) => setEnabled(e.target.checked)}>{t("eapps.enabled")}</Checkbox>
        <div style={{ marginTop: 12 }}>
          <Button type="primary" htmlType="submit" loading={saveProvisioning.isPending} disabled={!url.trim() || (!app.provisioning && !token)}>{t("common.save")}</Button>
          {app.provisioning && canWrite && (
            <Popconfirm title={t("eapps.scim_remove_confirm")} onConfirm={() => stopProvisioning.mutate()} okText={t("common.yes")} cancelText={t("common.no")}>
              <Button danger loading={stopProvisioning.isPending} style={{ marginInlineStart: 8 }}>{t("eapps.scim_remove")}</Button>
            </Popconfirm>
          )}
        </div>
      </Form>
    </Drawer>
  );
}

/** A certificate the application registered: shown by thumbprint; paste to replace, or remove it. */
function CertificateField({ id, label, hint, current, value, onChange, prefs }: {
  id: string; label: string; hint: string; current: AppCertificate | null; value: string | null; onChange: (v: string | null) => void; prefs: DisplayPrefs;
}) {
  const { t } = useTranslation();
  const removed = value === "";
  return (
    <Form.Item label={label} htmlFor={id} extra={hint}>
      {current && value === null && (
        <Space wrap style={{ marginBottom: 8 }}>
          <Typography.Text style={{ wordBreak: "break-all" }}>{current.thumbprint} · {t("eapps.until", { date: formatDateTime(current.notAfter, prefs) })}</Typography.Text>
          <Button size="small" onClick={() => onChange("")}>{t("eapps.cert_remove")}</Button>
        </Space>
      )}
      {removed ? (
        <Space wrap>
          <Typography.Text type="secondary">{t("eapps.cert_removed")}</Typography.Text>
          <Button size="small" onClick={() => onChange(null)}>{t("common.cancel")}</Button>
        </Space>
      ) : (
        <Input.TextArea id={id} rows={3} spellCheck={false} placeholder="-----BEGIN CERTIFICATE-----" value={value ?? ""}
          onChange={(e) => onChange(e.target.value.trim() ? e.target.value : null)} />
      )}
    </Form.Item>
  );
}

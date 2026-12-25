import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Checkbox, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type DirectoryUser, type Me, type Page } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";
import { OptionalClaimsModal } from "./ExtensionAttributes";
import { AppCollectionsCard } from "./AppCollections";
import { AppManifestModal } from "./AppManifest";
import { ApiRolesModal } from "./ApiRoles";
import { BlockedAppsCard, CatalogCard, ListingModal } from "./AppCatalog";
import { ConsentRequestsCard } from "./ConsentRequests";

interface TenantApp {
  id: string;
  clientId: string;
  name: string;
  kind: string;
  enabled: boolean;
  redirectUris: string[];
  scopes: string[];
  secretExpiresAt: string | null;
  certificates?: AppCertificate[];
  /** Contract 1.40 (docs/00 D86): the replaced secret still works until then. */
  previousSecretExpiresAt?: string | null;
  postLogoutRedirectUris?: string[];
  /** Contract 1.40 (docs/13 row 3a): opened from the people's app launcher. */
  homePageUrl?: string | null;
  /** Contract 1.41 (docs/00 D108): extra id_token claims. */
  optionalClaims?: string[];
  multiTenant?: boolean;
}

/** Contract 1.39 (docs/00 D81): a certificate the application authenticates with (private_key_jwt). */
interface AppCertificate {
  id: string;
  thumbprint: string;
  kid: string;
  subject: string;
  notAfter: string;
  expired: boolean;
}

interface Consent {
  id: string;
  applicationId: string;
  application: string;
  userId: string | null;
  userPrincipalName: string | null;
  scopes: string[];
  grantedAt: string;
}

/** PROMPT 6.5 / 6.8: the tenant's applications (secrets with an end date) and consents. */
export function AppsPage({ me, prefs }: { me: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const canWrite = me.permissions.includes("apps.write");
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const apps = useQuery({ queryKey: ["apps"], queryFn: () => api<TenantApp[]>("/admin/v1/applications") });
  const consents = useQuery({ queryKey: ["consents"], queryFn: () => api<Consent[]>("/admin/v1/consents") });
  const [draft, setDraft] = useState<{ name: string; kind: string; redirect: string; scopes: string; days: number; par?: boolean; alg?: string; multi?: boolean } | null>(null);
  const external = useQuery({ queryKey: ["apps-external"], queryFn: () => api<{ applicationId: string; clientId: string; name: string; publisher: string | null; addedAt: string }[]>("/admin/v1/applications/external") });
  const [externalId, setExternalId] = useState("");
  const [secret, setSecret] = useState<string | null>(null);
  const [certAppId, setCertAppId] = useState<string | null>(null);
  const [certText, setCertText] = useState("");
  const certApp = (apps.data ?? []).find((a) => a.id === certAppId) ?? null;
  const refresh = () => Promise.all([qc.invalidateQueries({ queryKey: ["apps"] }), qc.invalidateQueries({ queryKey: ["consents"] })]);
  const register = useMutation({
    mutationFn: (d: NonNullable<typeof draft>) => api<{ clientSecret: string | null }>("/admin/v1/applications", {
      method: "POST",
      body: { name: d.name, kind: d.kind, redirectUris: d.redirect.split(/\s+/).filter(Boolean), scopes: d.scopes.split(/\s+/).filter(Boolean), secretDays: d.days, requirePar: !!d.par, tokenSigningAlgorithm: d.alg ?? "RS256", multiTenant: !!d.multi },
    }),
    onSuccess: async (r) => { setDraft(null); setSecret(r.clientSecret); await refresh(); },
    onError,
  });
  const rotate = useMutation({
    // The old secret keeps working 7 days (docs/00 D86) so the application can be redeployed without an outage.
    mutationFn: (id: string) => api<{ clientSecret: string | null }>(`/admin/v1/applications/${id}/secret`, { method: "POST", body: { secretDays: 365, keepPreviousDays: 7 } }),
    onSuccess: async (r) => { setSecret(r.clientSecret); await refresh(); },
    onError,
  });
  const endPrevious = useMutation({ mutationFn: (id: string) => api(`/admin/v1/applications/${id}/secret/previous`, { method: "DELETE" }), onSuccess: refresh, onError });
  const [redirectEdit, setRedirectEdit] = useState<{ id: string; redirect: string; logout: string; home: string } | null>(null);
  const saveRedirects = useMutation({
    mutationFn: async (v: NonNullable<typeof redirectEdit>) => {
      await api(`/admin/v1/applications/${v.id}/redirect-uris`, {
        method: "PUT",
        body: { redirectUris: v.redirect.split(/\s+/).filter(Boolean), postLogoutRedirectUris: v.logout.split(/\s+/).filter(Boolean) },
      });
      return api(`/admin/v1/applications/${v.id}/home-page`, { method: "PUT", body: { homePageUrl: v.home.trim() || null } });
    },
    onSuccess: async () => { setRedirectEdit(null); void message.success(t("common.saved")); await refresh(); },
    onError,
  });
  const remove = useMutation({ mutationFn: (id: string) => api(`/admin/v1/applications/${id}`, { method: "DELETE" }), onSuccess: refresh, onError });
  const addCert = useMutation({
    mutationFn: (v: { id: string; certificate: string }) => api(`/admin/v1/applications/${v.id}/certificates`, { method: "POST", body: { certificate: v.certificate } }),
    onSuccess: async () => { setCertText(""); await refresh(); },
    onError,
  });
  const removeCert = useMutation({
    mutationFn: (v: { id: string; certId: string }) => api(`/admin/v1/applications/${v.id}/certificates/${v.certId}`, { method: "DELETE" }),
    onSuccess: refresh,
    onError,
  });
  const revoke = useMutation({ mutationFn: (id: string) => api(`/admin/v1/consents/${id}`, { method: "DELETE" }), onSuccess: refresh, onError });
  const grant = useMutation({
    mutationFn: (a: TenantApp) => api("/admin/v1/consents", { method: "POST", body: { applicationId: a.id, scopes: a.scopes } }),
    onSuccess: refresh,
    onError,
  });
  const addExternal = useMutation({
    mutationFn: (clientId: string) => api("/admin/v1/applications/external", { method: "POST", body: { clientId } }),
    onSuccess: async () => { setExternalId(""); await qc.invalidateQueries({ queryKey: ["apps-external"] }); },
    onError,
  });
  const removeExternal = useMutation({
    mutationFn: (id: string) => api(`/admin/v1/applications/external/${id}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["apps-external"] }),
    onError,
  });
  // Contract 1.41 (docs/00 D105): owners keep an application running without an admin role.
  const [ownersAppId, setOwnersAppId] = useState<string | null>(null);
  const [claimsAppId, setClaimsAppId] = useState<string | null>(null);
  const [manifestAppId, setManifestAppId] = useState<string | null>(null);
  const [listingApp, setListingApp] = useState<TenantApp | null>(null);
  const [apiRolesAppId, setApiRolesAppId] = useState<string | null>(null);
  const ownersApp = (apps.data ?? []).find((a) => a.id === ownersAppId) ?? null;
  const owners = useQuery({
    queryKey: ["app-owners", ownersAppId],
    queryFn: () => api<{ userId: string; userPrincipalName: string; displayName: string; addedAt: string }[]>(`/admin/v1/applications/${ownersAppId}/owners`),
    enabled: ownersAppId !== null,
  });
  const [q, setQ] = useState("");
  const people = useQuery({ queryKey: ["users", "pick", q], queryFn: () => api<Page<DirectoryUser>>(`/admin/v1/users?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 });
  const addOwner = useMutation({
    mutationFn: (userId: string) => api(`/admin/v1/applications/${ownersAppId}/owners`, { method: "POST", body: { userId } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["app-owners", ownersAppId] }),
    onError,
  });
  const removeOwner = useMutation({
    mutationFn: (userId: string) => api(`/admin/v1/applications/${ownersAppId}/owners/${userId}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["app-owners", ownersAppId] }),
    onError,
  });
  const soon = (v: string | null) => v !== null && new Date(v).getTime() - Date.now() < 30 * 86_400_000;

  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("apps.title")}</Typography.Title>
      <ConsentRequestsCard canWrite={canWrite} prefs={prefs} />
      <Card title={t("apps.registered")} extra={canWrite && <Button onClick={() => setDraft({ name: "", kind: "confidential", redirect: "", scopes: "openid profile", days: 365 })}>{t("apps.register")}</Button>}>
        <Table<TenantApp> rowKey="id" dataSource={apps.data ?? []} loading={apps.isPending} pagination={false} style={{ overflowX: "auto" }}
          columns={[
            { title: t("apps.name"), render: (_, a) => <Space direction="vertical" size={0}><bdi>{a.name}</bdi><Typography.Text code copyable>{a.clientId}</Typography.Text></Space> },
            { title: t("apps.kind"), dataIndex: "kind", render: (v: string) => <Tag>{t(`apps.kind_${v}`)}</Tag> },
            {
              title: t("apps.secret_until"),
              render: (_, a) => (
                <Space direction="vertical" size={4}>
                  {a.secretExpiresAt ? <Tag color={soon(a.secretExpiresAt) ? "orange" : "default"}>{formatDateTime(a.secretExpiresAt, prefs)}</Tag> : "—"}
                  {a.previousSecretExpiresAt && (
                    <Space wrap size={4}>
                      <Typography.Text type="secondary">{t("apps.previous_until", { at: formatDateTime(a.previousSecretExpiresAt, prefs) })}</Typography.Text>
                      {canWrite && (
                        <Popconfirm title={t("apps.previous_end_confirm")} onConfirm={() => endPrevious.mutate(a.id)} okText={t("common.yes")} cancelText={t("common.no")}>
                          <Button size="small">{t("apps.previous_end")}</Button>
                        </Popconfirm>
                      )}
                    </Space>
                  )}
                </Space>
              ),
            },
            {
              title: t("common.actions"),
              render: (_, a) => canWrite && (
                <Space wrap>
                  {a.kind === "confidential" && (
                    <Popconfirm title={t("apps.rotate_confirm")} onConfirm={() => rotate.mutate(a.id)} okText={t("common.yes")} cancelText={t("common.no")}>
                      <Button size="small">{t("apps.rotate")}</Button>
                    </Popconfirm>
                  )}
                  <Button size="small" onClick={() => setRedirectEdit({ id: a.id, redirect: a.redirectUris.join("\n"), logout: (a.postLogoutRedirectUris ?? []).join("\n"), home: a.homePageUrl ?? "" })}>
                    {t("apps.redirects_edit")}
                  </Button>
                  {a.kind === "confidential" && (
                    <Button size="small" onClick={() => { setCertText(""); setCertAppId(a.id); }}>
                      {t("apps.certificates")}{a.certificates?.length ? ` (${a.certificates.length})` : ""}
                    </Button>
                  )}
                  <Button size="small" onClick={() => { setQ(""); setOwnersAppId(a.id); }}>{t("apps.owners")}</Button>
                  <Button size="small" onClick={() => setManifestAppId(a.id)}>{t("manifest.title")}</Button>
                  <Button size="small" onClick={() => setApiRolesAppId(a.id)}>{t("api_roles.title")}</Button>
                  <Button size="small" onClick={() => setClaimsAppId(a.id)}>{t("claims.title")}{a.optionalClaims?.length ? ` (${a.optionalClaims.length})` : ""}</Button>
                  {a.multiTenant && <Button size="small" onClick={() => setListingApp(a)}>{t("app_catalog.listing")}</Button>}
                  <Button size="small" onClick={() => grant.mutate(a)}>{t("apps.admin_consent")}</Button>
                  <Popconfirm title={t("apps.remove_confirm")} onConfirm={() => remove.mutate(a.id)} okText={t("common.yes")} cancelText={t("common.no")}>
                    <Button size="small" danger>{t("common.remove")}</Button>
                  </Popconfirm>
                </Space>
              ),
            },
          ]} />
      </Card>
      <Card title={t("apps.consents")}>
        <Table<Consent> rowKey="id" dataSource={consents.data ?? []} loading={consents.isPending} pagination={{ pageSize: 50 }} style={{ overflowX: "auto" }} size="small"
          columns={[
            { title: t("apps.name"), dataIndex: "application", render: (v: string) => <bdi>{v}</bdi> },
            { title: t("apps.who"), render: (_, c) => (c.userPrincipalName ? <bdi>{c.userPrincipalName}</bdi> : <Tag color="blue">{t("apps.whole_org")}</Tag>) },
            { title: t("apps.scopes"), render: (_, c) => c.scopes.join(" ") },
            { title: t("activity.when"), dataIndex: "grantedAt", render: (v: string) => formatDateTime(v, prefs) },
            {
              title: t("common.actions"),
              render: (_, c) => canWrite && (
                <Popconfirm title={t("myapps.revoke_confirm")} onConfirm={() => revoke.mutate(c.id)} okText={t("common.yes")} cancelText={t("common.no")}>
                  <Button size="small" danger>{t("myapps.revoke")}</Button>
                </Popconfirm>
              ),
            },
          ]} />
      </Card>
      <Card title={t("apps.external")}>
        <Typography.Paragraph type="secondary">{t("apps.external_help")}</Typography.Paragraph>
        {canWrite && (
          <Space wrap style={{ marginBottom: 16 }}>
            <Input aria-label={t("apps.external_client_id")} placeholder={t("apps.external_client_id")} value={externalId} onChange={(e) => setExternalId(e.target.value)} style={{ width: 280 }} />
            <Button disabled={externalId.trim().length === 0} loading={addExternal.isPending} onClick={() => addExternal.mutate(externalId.trim())}>{t("apps.external_add")}</Button>
          </Space>
        )}
        <Table rowKey="applicationId" size="small" pagination={false} style={{ overflowX: "auto" }} dataSource={external.data ?? []} loading={external.isPending}
          columns={[
            { title: t("apps.name"), render: (_, a) => <Space direction="vertical" size={0}><bdi>{a.name}</bdi><Typography.Text code>{a.clientId}</Typography.Text></Space> },
            { title: t("apps.publisher"), dataIndex: "publisher", render: (v: string | null) => v ?? "—" },
            { title: t("apps.added"), dataIndex: "addedAt", render: (v: string) => formatDateTime(v, prefs) },
            {
              title: "", key: "x",
              render: (_, a) => canWrite && (
                <Popconfirm title={t("apps.external_remove_confirm")} onConfirm={() => removeExternal.mutate(a.applicationId)} okText={t("common.yes")} cancelText={t("common.no")}>
                  <Button size="small" danger>{t("apps.external_remove")}</Button>
                </Popconfirm>
              ),
            },
          ]} />
      </Card>
      <CatalogCard canWrite={canWrite} />
      <BlockedAppsCard canWrite={canWrite} prefs={prefs}
        candidates={[...new Map([
          ...(external.data ?? []).map((a): [string, string] => [a.applicationId, a.name]),
          ...(consents.data ?? []).map((c): [string, string] => [c.applicationId, c.application]),
          ...(apps.data ?? []).map((a): [string, string] => [a.id, a.name]),
        ])].map(([id, name]) => ({ id, name }))} />
      <ListingModal app={listingApp} onClose={() => setListingApp(null)} />
      <Modal open={draft !== null} title={t("apps.register")} onCancel={() => setDraft(null)} okText={t("apps.register")} cancelText={t("common.cancel")}
        okButtonProps={{ loading: register.isPending, disabled: !draft?.name || !draft.redirect }} onOk={() => draft && register.mutate(draft)} destroyOnClose>
        {draft && (
          <Form layout="vertical">
            <Form.Item label={t("apps.name")} htmlFor="app-name"><Input id="app-name" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} maxLength={200} /></Form.Item>
            <Form.Item label={t("apps.kind")} htmlFor="app-kind">
              <Select id="app-kind" value={draft.kind} onChange={(v: string) => setDraft({ ...draft, kind: v })}
                options={[{ value: "confidential", label: t("apps.kind_confidential") }, { value: "public", label: t("apps.kind_public") }]} />
            </Form.Item>
            <Form.Item label={t("apps.redirects")} htmlFor="app-redirects"><Input.TextArea id="app-redirects" rows={2} value={draft.redirect} onChange={(e) => setDraft({ ...draft, redirect: e.target.value })} /></Form.Item>
            <Form.Item label={t("apps.scopes")} htmlFor="app-scopes"><Input id="app-scopes" value={draft.scopes} onChange={(e) => setDraft({ ...draft, scopes: e.target.value })} /></Form.Item>
            {draft.kind === "confidential" && (
              <Form.Item label={t("apps.secret_days")} htmlFor="app-days"><InputNumber id="app-days" min={1} max={730} value={draft.days} onChange={(v) => setDraft({ ...draft, days: v ?? 365 })} /></Form.Item>
            )}
              <Form.Item label={t("apps.token_alg")} htmlFor="app-alg" extra={t("apps.token_alg_help")}>
                <Select id="app-alg" style={{ maxWidth: 200 }} value={draft.alg ?? "RS256"} onChange={(v: string) => setDraft({ ...draft, alg: v })} options={[{ value: "RS256", label: "RS256" }, { value: "ES256", label: "ES256" }]} />
              </Form.Item>
              <Checkbox checked={!!draft.par} onChange={(e) => setDraft({ ...draft, par: e.target.checked })}>{t("apps.require_par")}</Checkbox>
              <Checkbox checked={!!draft.multi} onChange={(e) => setDraft({ ...draft, multi: e.target.checked })}>{t("apps.multi_tenant")}</Checkbox>
          </Form>
        )}
      </Modal>
      <Modal open={certApp !== null} title={certApp ? `${t("apps.certificates")}: ${certApp.name}` : ""} onCancel={() => setCertAppId(null)} footer={null} width={720}>
        <Typography.Paragraph type="secondary">{t("apps.certificates_hint")}</Typography.Paragraph>
        <Table<AppCertificate> rowKey="id" size="small" pagination={false} dataSource={certApp?.certificates ?? []} scroll={{ x: "max-content" }}
          columns={[
            { title: t("apps.certificate_kid"), render: (_, c) => <Space direction="vertical" size={0}><Typography.Text code copyable>{c.kid}</Typography.Text><Typography.Text type="secondary">{c.subject}</Typography.Text></Space> },
            { title: t("apps.certificate_until"), render: (_, c) => <Tag color={c.expired ? "red" : soon(c.notAfter) ? "orange" : "default"}>{formatDateTime(c.notAfter, prefs)}</Tag> },
            {
              title: t("common.actions"),
              render: (_, c) => canWrite && certApp && (
                <Popconfirm title={t("apps.certificate_remove_confirm")} onConfirm={() => removeCert.mutate({ id: certApp.id, certId: c.id })} okText={t("common.yes")} cancelText={t("common.no")}>
                  <Button size="small" danger>{t("common.remove")}</Button>
                </Popconfirm>
              ),
            },
          ]} />
        {canWrite && certApp && (
          <Form layout="vertical" style={{ marginBlockStart: 16 }} onFinish={() => addCert.mutate({ id: certApp.id, certificate: certText })}>
            <Form.Item label={t("apps.certificate_add")} htmlFor="app-cert">
              <Input.TextArea id="app-cert" rows={5} value={certText} onChange={(e) => setCertText(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" spellCheck={false} />
            </Form.Item>
            <Button type="primary" htmlType="submit" disabled={!certText.trim()} loading={addCert.isPending}>{t("apps.certificate_add_button")}</Button>
          </Form>
        )}
      </Modal>
      <Modal open={redirectEdit !== null} title={t("apps.redirects_edit")} onCancel={() => setRedirectEdit(null)} okText={t("common.save")}
        onOk={() => redirectEdit && saveRedirects.mutate(redirectEdit)} confirmLoading={saveRedirects.isPending}>
        {redirectEdit && (
          <Form layout="vertical">
            <Form.Item label={t("apps.redirects")} htmlFor="app-redirects-edit" extra={t("apps.redirects_hint")}>
              <Input.TextArea id="app-redirects-edit" rows={3} value={redirectEdit.redirect} onChange={(e) => setRedirectEdit({ ...redirectEdit, redirect: e.target.value })} />
            </Form.Item>
            <Form.Item label={t("apps.logout_redirects")} htmlFor="app-logout-edit">
              <Input.TextArea id="app-logout-edit" rows={2} value={redirectEdit.logout} onChange={(e) => setRedirectEdit({ ...redirectEdit, logout: e.target.value })} />
            </Form.Item>
            <Form.Item label={t("apps.home_page")} htmlFor="app-home-edit" extra={t("apps.home_page_hint")}>
              <Input id="app-home-edit" value={redirectEdit.home} onChange={(e) => setRedirectEdit({ ...redirectEdit, home: e.target.value })} />
            </Form.Item>
          </Form>
        )}
      </Modal>
      <ApiRolesModal app={(apps.data ?? []).find((a) => a.id === apiRolesAppId) ?? null} canWrite={me.permissions.includes("apps.write")} onClose={() => setApiRolesAppId(null)} />
      <AppManifestModal app={(apps.data ?? []).find((a) => a.id === manifestAppId) ?? null} canWrite={me.permissions.includes("apps.write")} onClose={() => setManifestAppId(null)} />
      <OptionalClaimsModal app={(apps.data ?? []).find((a) => a.id === claimsAppId) ?? null} onClose={() => setClaimsAppId(null)} />
      <Modal open={ownersApp !== null} title={ownersApp ? `${t("apps.owners")}: ${ownersApp.name}` : ""} onCancel={() => setOwnersAppId(null)} footer={null} width={640}>
        <Typography.Paragraph type="secondary">{t("apps.owners_help")}</Typography.Paragraph>
        <Table rowKey="userId" size="small" pagination={false} dataSource={owners.data ?? []} loading={owners.isPending} scroll={{ x: "max-content" }}
          columns={[
            { title: t("apps.owner"), render: (_, o) => <Space direction="vertical" size={0}><bdi>{o.displayName}</bdi><Typography.Text type="secondary"><bdi>{o.userPrincipalName}</bdi></Typography.Text></Space> },
            { title: t("apps.added"), dataIndex: "addedAt", render: (v: string) => formatDateTime(v, prefs) },
            {
              title: t("common.actions"),
              render: (_, o) => canWrite && (
                <Popconfirm title={t("apps.owner_remove_confirm")} onConfirm={() => removeOwner.mutate(o.userId)} okText={t("common.yes")} cancelText={t("common.no")}>
                  <Button size="small" danger>{t("common.remove")}</Button>
                </Popconfirm>
              ),
            },
          ]} />
        {canWrite && (
          <Select aria-label={t("apps.owner_add")} showSearch filterOption={false} onSearch={setQ} style={{ minWidth: 280, marginBlockStart: 16 }} placeholder={t("apps.owner_add")}
            value={null} loading={people.isFetching || addOwner.isPending} onChange={(v: string) => addOwner.mutate(v)}
            options={(people.data?.items ?? []).map((u) => ({ value: u.id, label: `${u.displayName} (${u.userPrincipalName})` }))} />
        )}
      </Modal>
      <Modal open={secret !== null} title={t("apps.secret")} onOk={() => setSecret(null)} onCancel={() => setSecret(null)} okText={t("app_passwords.saved")} cancelButtonProps={{ style: { display: "none" } }}>
        <Typography.Paragraph>{t("apps.secret_once")}</Typography.Paragraph>
        <Typography.Text code copyable style={{ wordBreak: "break-all" }}>{secret}</Typography.Text>
      </Modal>
      <AppCollectionsCard canWrite={me.permissions.includes("apps.write")} />
    </Space>
  );
}

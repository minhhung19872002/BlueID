import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Checkbox, Descriptions, Form, Input, Popconfirm, Radio, Select, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type Me } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";

interface Mapping {
  userPrincipalName: string | null;
  displayName: string | null;
  givenName: string | null;
  familyName: string | null;
}

interface Provider {
  id: string;
  name: string;
  type: "oidc" | "saml";
  jitProvisioning: boolean;
  trustMfa: boolean;
  enabled: boolean;
  mapping: Mapping;
  authority: string | null;
  clientId: string | null;
  scopes: string | null;
  hasClientSecret: boolean;
  entityId: string | null;
  ssoUrl: string | null;
  certificates: { thumbprint: string; subject: string; notAfter: string }[];
  domains: string[];
  sloUrl: string | null;
  signAuthnRequests: boolean;
}

interface Setup {
  providers: Provider[];
  serviceProvider: {
    oidcRedirectUri: string; samlEntityId: string; samlAcsUrl: string; samlMetadataUrl: string; samlSloUrl: string | null;
    samlCertificates: { thumbprint: string; subject: string; notAfter: string }[] | null;
  };
}

interface Domain {
  id: string;
  name: string;
  unicodeName: string;
  verified: boolean;
}

interface Draft {
  id: string | null;
  name: string;
  type: "oidc" | "saml";
  jitProvisioning: boolean;
  trustMfa: boolean;
  enabled: boolean;
  authority: string;
  clientId: string;
  clientSecret: string;
  scopes: string;
  metadataXml: string;
  mapping: Mapping;
  sloUrl: string;
  signAuthnRequests: boolean;
}

const emptyMapping: Mapping = { userPrincipalName: null, displayName: null, givenName: null, familyName: null };
const blank: Draft = {
  id: null, name: "", type: "saml", jitProvisioning: false, trustMfa: false, enabled: true, authority: "", clientId: "", clientSecret: "",
  scopes: "openid profile email", metadataXml: "", mapping: emptyMapping, sloUrl: "", signAuthnRequests: false,
};

/** The organisation's own identity providers (PROMPT 6.9): SAML 2.0 or OpenID Connect, JIT, domains sent to them. */
export function FederationPage({ me, prefs }: { me: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const canWrite = me.permissions.includes("tenant.domains.write");
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const setup = useQuery({ queryKey: ["federation"], queryFn: () => api<Setup>("/admin/v1/federation") });
  const domains = useQuery({ queryKey: ["domains"], queryFn: () => api<Domain[]>("/admin/v1/domains") });
  const [draft, setDraft] = useState<Draft | null>(null);
  const refresh = () => Promise.all([qc.invalidateQueries({ queryKey: ["federation"] }), qc.invalidateQueries({ queryKey: ["domains"] })]);

  const save = useMutation({
    mutationFn: (d: Draft) => {
      const body = {
        name: d.name, type: d.type, jitProvisioning: d.jitProvisioning, trustMfa: d.trustMfa, enabled: d.enabled, mapping: d.mapping,
        ...(d.type === "oidc"
          ? { authority: d.authority, clientId: d.clientId, clientSecret: d.clientSecret || null, scopes: d.scopes || null }
          // New metadata brings its own SLO address and signing wish; without it the form's values are kept or changed.
          : d.metadataXml ? { metadataXml: d.metadataXml } : { metadataXml: null, sloUrl: d.sloUrl.trim(), signAuthnRequests: d.signAuthnRequests }),
      };
      return d.id
        ? api<Provider>(`/admin/v1/federation/providers/${d.id}`, { method: "PUT", body })
        : api<Provider>("/admin/v1/federation/providers", { method: "POST", body });
    },
    onSuccess: async () => {
      void message.success(t("federation.saved"));
      setDraft(null);
      await refresh();
    },
    onError,
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`/admin/v1/federation/providers/${id}`, { method: "DELETE" }),
    onSuccess: refresh,
    onError,
  });
  const route = useMutation({
    mutationFn: ({ domainId, providerId }: { domainId: string; providerId: string | null }) =>
      api(`/admin/v1/federation/domains/${domainId}`, { method: "PUT", body: { providerId } }),
    onSuccess: async () => {
      void message.success(t("federation.saved"));
      await refresh();
    },
    onError,
  });

  const providers = setup.data?.providers ?? [];
  const providerOf = (domain: string) => providers.find((p) => p.domains.includes(domain))?.id ?? null;
  const sp = setup.data?.serviceProvider;
  const edit = (p: Provider) => setDraft({
    id: p.id, name: p.name, type: p.type, jitProvisioning: p.jitProvisioning, trustMfa: p.trustMfa, enabled: p.enabled, authority: p.authority ?? "",
    clientId: p.clientId ?? "", clientSecret: "", scopes: p.scopes ?? "", metadataXml: "", mapping: p.mapping ?? emptyMapping,
    sloUrl: p.sloUrl ?? "", signAuthnRequests: p.signAuthnRequests,
  });

  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("federation.title")}</Typography.Title>
      <Typography.Paragraph type="secondary">{t("federation.intro")}</Typography.Paragraph>
      {sp && (
        <Card title={t("federation.sp")}>
          <Descriptions column={1} size="small" layout="vertical">
            <Descriptions.Item label={t("federation.oidc_redirect")}><Typography.Text copyable style={{ wordBreak: "break-all" }}>{sp.oidcRedirectUri}</Typography.Text></Descriptions.Item>
            <Descriptions.Item label={t("federation.saml_entity")}><Typography.Text copyable style={{ wordBreak: "break-all" }}>{sp.samlEntityId}</Typography.Text></Descriptions.Item>
            <Descriptions.Item label={t("federation.saml_acs")}><Typography.Text copyable style={{ wordBreak: "break-all" }}>{sp.samlAcsUrl}</Typography.Text></Descriptions.Item>
            {sp.samlSloUrl && <Descriptions.Item label={t("federation.saml_slo")}><Typography.Text copyable style={{ wordBreak: "break-all" }}>{sp.samlSloUrl}</Typography.Text></Descriptions.Item>}
            {(sp.samlCertificates ?? []).length > 0 && (
              <Descriptions.Item label={t("federation.saml_sp_certs")}>
                <Space direction="vertical" size={0}>
                  {(sp.samlCertificates ?? []).map((c) => (
                    <Typography.Text key={c.thumbprint} style={{ wordBreak: "break-all" }}>{c.thumbprint} · {t("federation.cert_until", { date: formatDateTime(c.notAfter, prefs) })}</Typography.Text>
                  ))}
                </Space>
              </Descriptions.Item>
            )}
          </Descriptions>
        </Card>
      )}
      <Card title={t("federation.providers")}>
        {canWrite && !draft && <Button id="federation-add" style={{ marginBottom: 16 }} onClick={() => setDraft({ ...blank })}>{t("federation.add")}</Button>}
        <Table<Provider>
          rowKey="id" dataSource={providers} loading={setup.isPending} pagination={false} style={{ overflowX: "auto" }}
          columns={[
            { title: t("federation.name"), dataIndex: "name", render: (v: string) => <bdi>{v}</bdi> },
            { title: t("federation.type"), dataIndex: "type", render: (v: string) => <Tag>{v === "oidc" ? "OpenID Connect" : "SAML 2.0"}</Tag> },
            { title: t("federation.domains"), dataIndex: "domains", render: (v: string[]) => (v.length ? v.join(", ") : "—") },
            {
              title: t("federation.options"),
              render: (_, p) => (
                <Space wrap size={4}>
                  {!p.enabled && <Tag color="red">{t("federation.disabled")}</Tag>}
                  {p.jitProvisioning && <Tag color="blue">{t("federation.jit")}</Tag>}
                  {p.trustMfa && <Tag color="green">{t("federation.trust_mfa")}</Tag>}
                </Space>
              ),
            },
            {
              title: t("federation.certificates"),
              render: (_, p) => p.certificates.map((c) => (
                <div key={c.thumbprint}><Typography.Text type="secondary">{t("federation.cert_until", { date: formatDateTime(c.notAfter, prefs) })}</Typography.Text></div>
              )),
            },
            {
              title: t("common.actions"),
              render: (_, p) => canWrite && (
                <Space wrap>
                  <Button size="small" onClick={() => edit(p)}>{t("common.edit")}</Button>
                  <Popconfirm title={t("federation.delete_confirm")} onConfirm={() => remove.mutate(p.id)}>
                    <Button size="small" danger disabled={p.domains.length > 0}>{t("common.delete")}</Button>
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
      </Card>
      {draft && <ProviderForm draft={draft} saving={save.isPending} onChange={setDraft} onSave={() => save.mutate(draft)} onCancel={() => setDraft(null)} />}
      <Card title={t("federation.domain_routing")}>
        <Typography.Paragraph type="secondary">{t("federation.domain_routing_intro")}</Typography.Paragraph>
        <Table<Domain>
          rowKey="id" dataSource={(domains.data ?? []).filter((d) => d.verified)} loading={domains.isPending} pagination={false} style={{ overflowX: "auto" }}
          columns={[
            { title: t("federation.domain"), dataIndex: "unicodeName", render: (v: string) => <bdi>{v}</bdi> },
            {
              title: t("federation.signs_in_with"),
              render: (_, d) => (
                <Select<string>
                  aria-label={t("federation.signs_in_with")} style={{ minWidth: 150, maxWidth: "100%" }} disabled={!canWrite || route.isPending}
                  value={providerOf(d.name) ?? ""}
                  onChange={(v) => route.mutate({ domainId: d.id, providerId: v || null })}
                  options={[{ value: "", label: t("federation.passwords") }, ...providers.map((p) => ({ value: p.id, label: p.name }))]}
                />
              ),
            },
          ]}
        />
      </Card>
    </Space>
  );
}

function ProviderForm({ draft, saving, onChange, onSave, onCancel }: {
  draft: Draft; saving: boolean; onChange: (d: Draft) => void; onSave: () => void; onCancel: () => void;
}) {
  const { t } = useTranslation();
  const set = (patch: Partial<Draft>) => onChange({ ...draft, ...patch });
  const map = (patch: Partial<Mapping>) => set({ mapping: { ...draft.mapping, ...patch } });
  const field = (v: string) => (v.trim() ? v.trim() : null);
  return (
    <Card title={draft.id ? t("federation.edit") : t("federation.add")}>
      <Form layout="vertical" onFinish={onSave}>
        <Form.Item label={t("federation.name")} htmlFor="fed-name" required>
          <Input id="fed-name" value={draft.name} maxLength={200} onChange={(e) => set({ name: e.target.value })} />
        </Form.Item>
        <Form.Item label={t("federation.type")}>
          <Radio.Group value={draft.type} disabled={!!draft.id} onChange={(e) => set({ type: e.target.value })}>
            <Radio value="saml">SAML 2.0</Radio>
            <Radio value="oidc">OpenID Connect</Radio>
          </Radio.Group>
        </Form.Item>
        {draft.type === "oidc" ? (
          <>
            <Form.Item label={t("federation.authority")} htmlFor="fed-authority" required extra={t("federation.authority_hint")}>
              <Input id="fed-authority" value={draft.authority} onChange={(e) => set({ authority: e.target.value })} inputMode="url" />
            </Form.Item>
            <Form.Item label={t("federation.client_id")} htmlFor="fed-client" required>
              <Input id="fed-client" value={draft.clientId} onChange={(e) => set({ clientId: e.target.value })} />
            </Form.Item>
            <Form.Item label={t("federation.client_secret")} htmlFor="fed-secret" required={!draft.id} extra={draft.id ? t("federation.secret_keep") : undefined}>
              <Input.Password id="fed-secret" value={draft.clientSecret} onChange={(e) => set({ clientSecret: e.target.value })} autoComplete="new-password" />
            </Form.Item>
            <Form.Item label={t("federation.scopes")} htmlFor="fed-scopes">
              <Input id="fed-scopes" value={draft.scopes} onChange={(e) => set({ scopes: e.target.value })} />
            </Form.Item>
          </>
        ) : (
          <Form.Item label={t("federation.metadata")} htmlFor="fed-metadata" required={!draft.id} extra={draft.id ? t("federation.metadata_keep") : t("federation.metadata_hint")}>
            <Input.TextArea id="fed-metadata" rows={6} value={draft.metadataXml} onChange={(e) => set({ metadataXml: e.target.value })} spellCheck={false} />
          </Form.Item>
        )}
        {draft.type === "saml" && draft.id && !draft.metadataXml.trim() && (
          <>
            <Form.Item label={t("federation.idp_slo")} htmlFor="fed-slo" extra={t("federation.idp_slo_hint")}>
              <Input id="fed-slo" value={draft.sloUrl} inputMode="url" onChange={(e) => set({ sloUrl: e.target.value })} />
            </Form.Item>
            <Form.Item>
              <Checkbox checked={draft.signAuthnRequests} onChange={(e) => set({ signAuthnRequests: e.target.checked })}>{t("federation.sign_requests")}</Checkbox>
            </Form.Item>
          </>
        )}
        <Typography.Paragraph type="secondary">{t("federation.mapping_intro")}</Typography.Paragraph>
        <Space wrap>
          <Form.Item label={t("federation.map_upn")} htmlFor="fed-map-upn">
            <Input id="fed-map-upn" placeholder="email" value={draft.mapping.userPrincipalName ?? ""} onChange={(e) => map({ userPrincipalName: field(e.target.value) })} />
          </Form.Item>
          <Form.Item label={t("federation.map_display")} htmlFor="fed-map-display">
            <Input id="fed-map-display" placeholder="name" value={draft.mapping.displayName ?? ""} onChange={(e) => map({ displayName: field(e.target.value) })} />
          </Form.Item>
          <Form.Item label={t("federation.map_given")} htmlFor="fed-map-given">
            <Input id="fed-map-given" placeholder="given_name" value={draft.mapping.givenName ?? ""} onChange={(e) => map({ givenName: field(e.target.value) })} />
          </Form.Item>
          <Form.Item label={t("federation.map_family")} htmlFor="fed-map-family">
            <Input id="fed-map-family" placeholder="family_name" value={draft.mapping.familyName ?? ""} onChange={(e) => map({ familyName: field(e.target.value) })} />
          </Form.Item>
        </Space>
        <Space direction="vertical">
          <Checkbox checked={draft.jitProvisioning} onChange={(e) => set({ jitProvisioning: e.target.checked })}>{t("federation.jit_long")}</Checkbox>
          <Checkbox checked={draft.trustMfa} onChange={(e) => set({ trustMfa: e.target.checked })}>{t("federation.trust_mfa_long")}</Checkbox>
          <Checkbox checked={draft.enabled} onChange={(e) => set({ enabled: e.target.checked })}>{t("federation.enabled")}</Checkbox>
        </Space>
        <Space wrap style={{ marginTop: 16 }}>
          <Button type="primary" htmlType="submit" loading={saving} disabled={!draft.name.trim()}>{t("common.save")}</Button>
          <Button onClick={onCancel}>{t("common.cancel")}</Button>
        </Space>
      </Form>
    </Card>
  );
}

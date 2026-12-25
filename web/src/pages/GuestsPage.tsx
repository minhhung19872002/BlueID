import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Checkbox, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type Me } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";

interface Guest {
  id: string;
  mail: string | null;
  displayName: string;
  invitationState: string;
  homeTenantId: string | null;
  homeTenantName: string | null;
  expiresAt: string | null;
  lastSignInAt: string | null;
  createdAt: string;
  emailCodeGuest: boolean;
}

interface Settings {
  inboundAllowed: boolean;
  inboundTrustMfa: boolean;
  outboundAllowed: boolean;
  /** Contract 1.26 (docs/00 D63): people talk and share with their own account; null for a partner = as for everyone. */
  externalAccessInbound: boolean | null;
  externalAccessOutbound: boolean | null;
  directConnectInbound: boolean | null;
  directConnectOutbound: boolean | null;
}

const WITHOUT_GUESTS = ["externalAccessInbound", "externalAccessOutbound", "directConnectInbound", "directConnectOutbound"] as const;

interface CrossTenant {
  default: Settings;
  partners: { tenantId: string; name: string; settings: Settings }[];
}

/** Guests (PROMPT 6.4): invite by e-mail, see who accepted and until when, review (extend), cross-tenant settings. */
export function GuestsPage({ me, prefs }: { me: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const can = (p: string) => me.permissions.includes(p);
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const guests = useQuery({ queryKey: ["guests"], queryFn: () => api<Guest[]>("/admin/v1/guests") });
  const cross = useQuery({ queryKey: ["cross-tenant"], queryFn: () => api<CrossTenant>("/admin/v1/policies/cross-tenant"), enabled: can("policies.read") });
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [days, setDays] = useState<number>(180);

  const invite = useMutation({
    mutationFn: () => api<Guest>("/admin/v1/guests/invitations", { method: "POST", body: { email, displayName: name || null, expiresInDays: days } }),
    onSuccess: async () => {
      void message.success(t("guests.invited"));
      setEmail("");
      setName("");
      await qc.invalidateQueries({ queryKey: ["guests"] });
    },
    onError,
  });
  const review = useMutation({
    mutationFn: (id: string) => api<Guest>(`/admin/v1/guests/${id}/review`, { method: "POST", body: { expiresInDays: days } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["guests"] }),
    onError,
  });
  const saveDefault = useMutation({
    mutationFn: (s: Settings) => api<CrossTenant>("/admin/v1/policies/cross-tenant", { method: "PUT", body: { partnerTenantId: null, ...s } }),
    onSuccess: async () => {
      void message.success(t("guests.saved"));
      await qc.invalidateQueries({ queryKey: ["cross-tenant"] });
    },
    onError,
  });

  const [partner, setPartner] = useState<{ id?: string; domain?: string; name: string; settings: Settings } | null>(null);
  const [partnerDomain, setPartnerDomain] = useState("");
  const savePartner = useMutation({
    mutationFn: (x: { id?: string; domain?: string; settings: Settings }) =>
      api<CrossTenant>("/admin/v1/policies/cross-tenant", { method: "PUT", body: { partnerTenantId: x.id ?? null, partnerDomain: x.domain ?? null, ...x.settings } }),
    onSuccess: async () => {
      void message.success(t("guests.saved"));
      setPartner(null);
      setPartnerDomain("");
      await qc.invalidateQueries({ queryKey: ["cross-tenant"] });
    },
    onError,
  });
  const removePartner = useMutation({
    mutationFn: (id: string) => api<CrossTenant>(`/admin/v1/policies/cross-tenant/partners/${id}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["cross-tenant"] }),
    onError,
  });

  const state = (g: Guest) =>
    g.expiresAt && new Date(g.expiresAt) < new Date() ? <Tag color="red">{t("guests.expired")}</Tag>
      : g.invitationState === "ACCEPTED" ? <Tag color="green">{t("guests.accepted")}</Tag>
      : <Tag color="orange">{t("guests.pending")}</Tag>;

  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("guests.title")}</Typography.Title>
      {can("directory.guests.invite") && (
        <Card title={t("guests.invite")}>
          <Form layout="vertical" onFinish={() => invite.mutate()}>
            <Form.Item label={t("guests.email")} htmlFor="guest-email" required>
              <Input id="guest-email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="off" />
            </Form.Item>
            <Form.Item label={t("guests.name")} htmlFor="guest-name">
              <Input id="guest-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={256} />
            </Form.Item>
            <Form.Item label={t("guests.days")} htmlFor="guest-days">
              <InputNumber id="guest-days" min={1} max={730} value={days} onChange={(v) => setDays(v ?? 180)} />
            </Form.Item>
            <Button type="primary" htmlType="submit" loading={invite.isPending} disabled={!email.includes("@")}>{t("guests.send")}</Button>
          </Form>
        </Card>
      )}
      <Card title={t("guests.list")}>
        <Table<Guest>
          rowKey="id" dataSource={guests.data ?? []} loading={guests.isPending} pagination={{ pageSize: 50 }} style={{ overflowX: "auto" }}
          columns={[
            { title: t("guests.name"), dataIndex: "displayName", render: (v: string, g) => <Space direction="vertical" size={0}><bdi>{v}</bdi><Typography.Text type="secondary"><bdi>{g.mail}</bdi></Typography.Text></Space> },
            { title: t("guests.home"), render: (_, g) => g.homeTenantName ?? (g.emailCodeGuest ? t("guests.email_code") : "—") },
            { title: t("guests.state"), render: (_, g) => state(g) },
            { title: t("guests.until"), dataIndex: "expiresAt", render: (v: string | null) => formatDateTime(v, prefs) },
            { title: t("guests.last_sign_in"), dataIndex: "lastSignInAt", render: (v: string | null) => (v ? formatDateTime(v, prefs) : "—") },
            {
              title: t("common.actions"),
              render: (_, g) => can("directory.users.write") && (
                <Button size="small" onClick={() => review.mutate(g.id)}>{t("guests.review", { days })}</Button>
              ),
            },
          ]}
        />
      </Card>
      {cross.data && (
        <Card title={t("guests.cross_tenant")}>
          <Typography.Paragraph type="secondary">{t("guests.cross_tenant_intro")}</Typography.Paragraph>
          <CrossTenantForm value={cross.data.default} disabled={!can("policies.write")} saving={saveDefault.isPending} onSave={(s) => saveDefault.mutate(s)} />
          <Typography.Title level={4} style={{ marginTop: 24 }}>{t("guests.partner_title")}</Typography.Title>
          <Table
            rowKey="tenantId" dataSource={cross.data.partners} pagination={false} style={{ overflowX: "auto" }}
            locale={{ emptyText: t("guests.no_partners") }}
            columns={[
              { title: t("guests.partner"), dataIndex: "name" },
              { title: t("guests.inbound"), render: (_, p) => (p.settings.inboundAllowed ? t("common.yes") : t("common.no")) },
              { title: t("guests.trust_mfa"), render: (_, p) => (p.settings.inboundTrustMfa ? t("common.yes") : t("common.no")) },
              { title: t("guests.outbound"), render: (_, p) => (p.settings.outboundAllowed ? t("common.yes") : t("common.no")) },
              {
                title: t("common.actions"),
                render: (_, p) => can("policies.write") && (
                  <Space>
                    <Button size="small" onClick={() => setPartner({ id: p.tenantId, name: p.name, settings: p.settings })}>{t("guests.partner_edit")}</Button>
                    <Popconfirm title={t("guests.partner_remove_confirm", { name: p.name })} okText={t("common.yes")} cancelText={t("common.no")}
                      onConfirm={() => removePartner.mutate(p.tenantId)}>
                      <Button size="small" danger>{t("guests.partner_remove")}</Button>
                    </Popconfirm>
                  </Space>
                ),
              },
            ]}
          />
          {can("policies.write") && (
            <Form layout="inline" style={{ marginTop: 12 }} onFinish={() => setPartner({ domain: partnerDomain, name: partnerDomain, settings: { ...cross.data.default, externalAccessInbound: null, externalAccessOutbound: null, directConnectInbound: null, directConnectOutbound: null } })}>
              <Form.Item label={t("guests.partner_domain")} htmlFor="partner-domain">
                <Input id="partner-domain" value={partnerDomain} onChange={(e) => setPartnerDomain(e.target.value)} placeholder="partner.example" autoComplete="off" />
              </Form.Item>
              <Button htmlType="submit" disabled={!partnerDomain.includes(".")}>{t("guests.partner_add")}</Button>
            </Form>
          )}
        </Card>
      )}
      <Modal open={partner !== null} title={t("guests.partner_settings", { name: partner?.name ?? "" })} footer={null} onCancel={() => setPartner(null)} destroyOnHidden>
        {partner && (
          <CrossTenantForm partner value={partner.settings} disabled={false} saving={savePartner.isPending}
            onSave={(settings) => savePartner.mutate({ id: partner.id, domain: partner.domain, settings })} />
        )}
      </Modal>
    </Space>
  );
}

function CrossTenantForm({ value, partner = false, disabled, saving, onSave }: { value: Settings; partner?: boolean; disabled: boolean; saving: boolean; onSave: (s: Settings) => void }) {
  const { t } = useTranslation();
  const [s, setS] = useState(value);
  return (
    <Space direction="vertical">
      <Checkbox checked={s.inboundAllowed} disabled={disabled} onChange={(e) => setS({ ...s, inboundAllowed: e.target.checked })}>{t("guests.inbound")}</Checkbox>
      <Checkbox checked={s.inboundTrustMfa} disabled={disabled || !s.inboundAllowed} onChange={(e) => setS({ ...s, inboundTrustMfa: e.target.checked })}>{t("guests.trust_mfa")}</Checkbox>
      <Checkbox checked={s.outboundAllowed} disabled={disabled} onChange={(e) => setS({ ...s, outboundAllowed: e.target.checked })}>{t("guests.outbound")}</Checkbox>
      <Typography.Text strong>{t("guests.without_guests")}</Typography.Text>
      <Typography.Text type="secondary">{t("guests.without_guests_help")}</Typography.Text>
      {WITHOUT_GUESTS.map((k) => partner ? (
        <Space key={k} direction="vertical" size={2} style={{ width: "100%" }}>
          <label htmlFor={`ct-${k}`}>{t(`guests.${k}`)}</label>
          <Select id={`ct-${k}`} disabled={disabled} style={{ width: 240 }} value={s[k] === null ? "default" : String(s[k])}
            // Once a partner has an own value it can be changed, not taken back: a value left out is kept by the server.
            onChange={(v: string) => setS({ ...s, [k]: v === "default" ? null : v === "true" })}
            options={[...(value[k] === null ? [{ value: "default", label: t("guests.as_everyone") }] : []), { value: "true", label: t("guests.allowed") }, { value: "false", label: t("guests.not_allowed") }]} />
        </Space>
      ) : (
        <Checkbox key={k} checked={s[k] === true} disabled={disabled} onChange={(e) => setS({ ...s, [k]: e.target.checked })}>{t(`guests.${k}`)}</Checkbox>
      ))}
      <Button onClick={() => onSave(s)} disabled={disabled} loading={saving}>{t("common.save")}</Button>
    </Space>
  );
}

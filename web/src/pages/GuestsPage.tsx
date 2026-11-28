import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Checkbox, Form, Input, InputNumber, Space, Table, Tag, Typography } from "antd";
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
}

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
          {cross.data.partners.length > 0 && (
            <Typography.Paragraph type="secondary" style={{ marginTop: 16 }}>
              {t("guests.partners", { names: cross.data.partners.map((p) => p.name).join(", ") })}
            </Typography.Paragraph>
          )}
        </Card>
      )}
    </Space>
  );
}

function CrossTenantForm({ value, disabled, saving, onSave }: { value: Settings; disabled: boolean; saving: boolean; onSave: (s: Settings) => void }) {
  const { t } = useTranslation();
  const [s, setS] = useState(value);
  return (
    <Space direction="vertical">
      <Checkbox checked={s.inboundAllowed} disabled={disabled} onChange={(e) => setS({ ...s, inboundAllowed: e.target.checked })}>{t("guests.inbound")}</Checkbox>
      <Checkbox checked={s.inboundTrustMfa} disabled={disabled || !s.inboundAllowed} onChange={(e) => setS({ ...s, inboundTrustMfa: e.target.checked })}>{t("guests.trust_mfa")}</Checkbox>
      <Checkbox checked={s.outboundAllowed} disabled={disabled} onChange={(e) => setS({ ...s, outboundAllowed: e.target.checked })}>{t("guests.outbound")}</Checkbox>
      <Button onClick={() => onSave(s)} disabled={disabled} loading={saving}>{t("common.save")}</Button>
    </Space>
  );
}

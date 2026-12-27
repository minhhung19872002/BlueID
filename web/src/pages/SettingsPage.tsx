import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Checkbox, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Typography, Upload } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type Me } from "../api/client";
import { formatDateTime, timeZones } from "../format";
import { streamProblem } from "../readable";
import { ExtensionAttributesCard } from "./ExtensionAttributes";
import { TenantProfileCard } from "./TenantProfile";
import { SignUpPolicyCard } from "./SignUpPolicy";
import { CollaborationGuestsCard, GroupPolicyCard, GuestInvitationPolicyCard, LicenseAutoClaimCard, ProfileFieldsCard, ReleaseTrackCard, SelfServiceResetCard } from "./TenantPolicies";
import { ThemesCard } from "./Themes";
import { ProfileCardPolicyCard } from "./ProfileCardPolicy";
import { SupportAccessCard } from "./SupportAccess";
import type { DisplayPrefs } from "../format";
import { LifecycleWorkflowsCard } from "./LifecycleWorkflows";
import { CertificateAuthCard } from "./CertificateAuth";

interface TenantSettings {
  id: string;
  name: string;
  slug: string;
  defaultLocale: string;
  defaultTimeZone: string;
  /** PROMPT 6.5: people may consent themselves to applications that are not first-party. */
  usersMayConsent: boolean;
  /** docs/00 D97: ALL, LOW_RISK_VERIFIED or NONE. */
  userConsent: string;
}

/** docs/00 D101: a log stream to the organisation's SIEM (the header value is never returned). */
interface LogStream {
  id: string; name: string; targetUrl: string; format: string; auditLogs: boolean; signInLogs: boolean; enabled: boolean; headerName: string | null;
  headerValueSet: boolean; lastSentAt: string | null; lastError: string | null; nextAttemptAt: string | null;
}
interface StreamDraft { id?: string; name: string; targetUrl: string; format: string; auditLogs: boolean; signInLogs: boolean; enabled: boolean; headerName: string; headerValue: string }

interface Branding {
  displayName: string | null;
  accentColor: string | null;
  signInMessage: string | null;
  logoVersion: number;
  hasLogo: boolean;
  darkLogoVersion: number;
  hasDarkLogo: boolean;
  termsUrl: string | null;
  privacyUrl: string | null;
  backgroundVersion: number;
  hasBackground: boolean;
  /** Contract 1.40 (docs/00 D89): name and message per page language; missing = the default texts. */
  localized?: Record<string, { displayName: string | null; signInMessage: string | null }> | null;
}

interface PasswordPolicy {
  minLength: number;
  requireClasses: number;
  blocklistEnabled: boolean;
  maxAgeDays: number | null;
  history: number;
  /** Contract 1.40 (docs/00 D87): the organisation's own banned words. */
  bannedWords?: string[];
}

interface MfaPolicy {
  required: boolean;
  emailOtpAllowed: boolean;
  rememberDeviceDays: number;
  passkeyAttestation: string;
  /** Contract 1.40 (docs/00 D92): 0 = no registration campaign; 1–14 = days a person may put it off. */
  registrationNudgeDays?: number;
  appPasswordsAllowed: boolean;
  allowedAaguids: string[];
}

/** docs/05 5.4: null = the default lifetime. */
interface TokenPolicy {
  accessTokenMinutes: number | null;
  refreshTokenDays: number | null;
  defaultAccessTokenMinutes: number;
  defaultRefreshTokenDays: number;
}

/** Page languages with their own branding texts (BlueID's languages, docs/00 D80). */
const BRAND_LANGUAGES = ["en", "vi"] as const;

/** PROMPT 6.8: tenant settings, branding, password and MFA policies (they take effect at the next sign-in: lesson 5). */
export function SettingsPage({ me, prefs }: { me: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const can = (p: string) => me.permissions.includes(p);
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const saved = () => void message.success(t("guests.saved"));
  const tenant = useQuery({ queryKey: ["tenant"], queryFn: () => api<TenantSettings>("/admin/v1/tenant") });
  const classes = useQuery({ queryKey: ["permission-classifications"], queryFn: () => api<{ low: string[]; alwaysLow: string[] }>("/admin/v1/consent/permission-classifications") });
  const [low, setLow] = useState<string[] | null>(null);
  const streams = useQuery({ queryKey: ["log-streams"], queryFn: () => api<LogStream[]>("/admin/v1/log-streams"), enabled: can("policies.read") });
  const [streamDraft, setStreamDraft] = useState<StreamDraft | null>(null);
  const branding = useQuery({ queryKey: ["branding"], queryFn: () => api<Branding>("/admin/v1/branding") });
  const pw = useQuery({ queryKey: ["policy", "password"], queryFn: () => api<PasswordPolicy>("/admin/v1/policies/password"), enabled: can("policies.read") });
  const mfa = useQuery({ queryKey: ["policy", "mfa"], queryFn: () => api<MfaPolicy>("/admin/v1/policies/mfa"), enabled: can("policies.read") });
  const [ts, setTs] = useState<TenantSettings | null>(null);
  const [b, setB] = useState<Branding | null>(null);
  const [p, setP] = useState<PasswordPolicy | null>(null);
  const [m, setM] = useState<MfaPolicy | null>(null);
  const tokens = useQuery({ queryKey: ["policy", "tokens"], queryFn: () => api<TokenPolicy>("/admin/v1/policies/tokens"), enabled: can("policies.read") });
  const [tp, setTp] = useState<TokenPolicy | null>(null);
  useEffect(() => { if (tokens.data) setTp(tokens.data); }, [tokens.data]);
  useEffect(() => { if (tenant.data) setTs(tenant.data); }, [tenant.data]);
  useEffect(() => { if (branding.data) setB(branding.data); }, [branding.data]);
  useEffect(() => { if (pw.data) setP(pw.data); }, [pw.data]);
  useEffect(() => { if (mfa.data) setM(mfa.data); }, [mfa.data]);
  const call = useMutation({
    mutationFn: (x: { path: string; method: string; body?: unknown; key: string[] }) => api(x.path, { method: x.method, body: x.body }),
    onSuccess: async (_, x) => { saved(); await qc.invalidateQueries({ queryKey: x.key }); },
    onError,
  });
  const base64 = async (file: File) => {
    const bytes = new Uint8Array(await file.arrayBuffer());
    let bin = "";
    bytes.forEach((x) => (bin += String.fromCharCode(x)));
    return btoa(bin);
  };
  const upload = (path: string) => async (file: File) => {
    call.mutate({ path, method: "PUT", body: { png: await base64(file) }, key: ["branding"] });
    return false;
  };
  const uploadBackground = async (file: File) => {
    call.mutate({ path: "/admin/v1/branding/background", method: "PUT", body: { image: await base64(file) }, key: ["branding"] });
    return false;
  };
  const writeTenant = can("tenant.settings.write");

  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("settings.title")}</Typography.Title>
      {ts && (
        <Card title={t("settings.organisation")}>
          <Form layout="vertical" disabled={!writeTenant}>
            <Form.Item label={t("settings.name")} htmlFor="org-name"><Input id="org-name" value={ts.name} onChange={(e) => setTs({ ...ts, name: e.target.value })} maxLength={200} /></Form.Item>
            <Form.Item label={t("tenants.slug")} extra={t("tenants.slug_about")}><Typography.Text>{ts.slug}</Typography.Text></Form.Item>
            <Form.Item label={t("account.language")} htmlFor="org-locale">
              <Select id="org-locale" value={ts.defaultLocale} onChange={(v: string) => setTs({ ...ts, defaultLocale: v })} options={[{ value: "vi", label: "Tiếng Việt" }, { value: "en", label: "English" }]} />
            </Form.Item>
            <Form.Item label={t("account.time_zone")} htmlFor="org-tz">
              <Select id="org-tz" showSearch value={ts.defaultTimeZone} onChange={(v: string) => setTs({ ...ts, defaultTimeZone: v })} options={timeZones().map((z) => ({ value: z, label: z }))} />
            </Form.Item>
            <Form.Item label={t("settings.user_consent")} htmlFor="org-consent" extra={t("settings.users_may_consent_help")}>
              <Select id="org-consent" value={ts.userConsent ?? (ts.usersMayConsent ? "ALL" : "NONE")} onChange={(v: string) => setTs({ ...ts, userConsent: v, usersMayConsent: v !== "NONE" })}
                options={["ALL", "LOW_RISK_VERIFIED", "NONE"].map((v) => ({ value: v, label: t(`settings.consent_${v.toLowerCase()}`) }))} />
            </Form.Item>
            <Button onClick={() => call.mutate({ path: "/admin/v1/tenant", method: "PATCH", body: { name: ts.name, defaultLocale: ts.defaultLocale, defaultTimeZone: ts.defaultTimeZone, userConsent: ts.userConsent ?? (ts.usersMayConsent ? "ALL" : "NONE") }, key: ["tenant"] })}>{t("common.save")}</Button>
            <Form.Item label={t("settings.low_risk")} htmlFor="org-low" extra={t("settings.low_risk_help", { always: (classes.data?.alwaysLow ?? []).join(", ") })} style={{ marginTop: 16 }}>
              <Select id="org-low" mode="tags" tokenSeparators={[" ", ","]} value={low ?? classes.data?.low ?? []} onChange={(v: string[]) => setLow(v)} placeholder="t.read" />
            </Form.Item>
            <Button disabled={low === null} onClick={() => call.mutate({ path: "/admin/v1/consent/permission-classifications", method: "PUT", body: { low }, key: ["permission-classifications"] })}>{t("common.save")}</Button>
          </Form>
        </Card>
      )}
      {b && (
        <Card title={t("settings.branding")}>
          <Form layout="vertical" disabled={!writeTenant}>
            <Form.Item label={t("settings.brand_name")} htmlFor="brand-name-input"><Input id="brand-name-input" value={b.displayName ?? ""} onChange={(e) => setB({ ...b, displayName: e.target.value })} maxLength={100} /></Form.Item>
            <Form.Item label={t("settings.accent")} htmlFor="brand-accent" extra={t("settings.accent_hint")}><Input id="brand-accent" value={b.accentColor ?? ""} placeholder="#0b57d0" onChange={(e) => setB({ ...b, accentColor: e.target.value })} maxLength={7} style={{ maxWidth: 160 }} /></Form.Item>
            <Form.Item label={t("settings.message")} htmlFor="brand-message-input"><Input.TextArea id="brand-message-input" rows={2} value={b.signInMessage ?? ""} onChange={(e) => setB({ ...b, signInMessage: e.target.value })} maxLength={500} /></Form.Item>
            {BRAND_LANGUAGES.map((lang) => {
              const own = b.localized?.[lang] ?? { displayName: null, signInMessage: null };
              const put = (v: Partial<typeof own>) => setB({ ...b, localized: { ...(b.localized ?? {}), [lang]: { ...own, ...v } } });
              return (
                <Space key={lang} direction="vertical" style={{ width: "100%" }}>
                  <Typography.Text strong>{t("settings.brand_in_language", { language: t(`settings.language_${lang}`) })}</Typography.Text>
                  <Form.Item label={t("settings.brand_name")} htmlFor={`brand-name-${lang}`}><Input id={`brand-name-${lang}`} value={own.displayName ?? ""} onChange={(e) => put({ displayName: e.target.value })} maxLength={100} /></Form.Item>
                  <Form.Item label={t("settings.message")} htmlFor={`brand-message-${lang}`}><Input.TextArea id={`brand-message-${lang}`} rows={2} value={own.signInMessage ?? ""} onChange={(e) => put({ signInMessage: e.target.value })} maxLength={500} /></Form.Item>
                </Space>
              );
            })}
            <Form.Item label={t("settings.terms_url")} htmlFor="brand-terms" extra={t("settings.link_help")}>
              <Input id="brand-terms" type="url" maxLength={2048} value={b.termsUrl ?? ""} onChange={(e) => setB({ ...b, termsUrl: e.target.value || null })} placeholder="https://" />
            </Form.Item>
            <Form.Item label={t("settings.privacy_url")} htmlFor="brand-privacy">
              <Input id="brand-privacy" type="url" maxLength={2048} value={b.privacyUrl ?? ""} onChange={(e) => setB({ ...b, privacyUrl: e.target.value || null })} placeholder="https://" />
            </Form.Item>
            <Space wrap>
              <Button onClick={() => call.mutate({ path: "/admin/v1/branding", method: "PUT", body: { displayName: b.displayName, accentColor: b.accentColor, signInMessage: b.signInMessage, termsUrl: b.termsUrl, privacyUrl: b.privacyUrl, localized: b.localized ?? {} }, key: ["branding"] })}>{t("common.save")}</Button>
              <Upload accept="image/png" showUploadList={false} beforeUpload={upload("/admin/v1/branding/logo")}><Button>{t("settings.logo")}</Button></Upload>
              {b.hasLogo && <Button danger onClick={() => call.mutate({ path: "/admin/v1/branding/logo", method: "DELETE", key: ["branding"] })}>{t("settings.logo_remove")}</Button>}
              <Upload accept="image/png" showUploadList={false} beforeUpload={upload("/admin/v1/branding/logo-dark")}><Button>{t("settings.logo_dark")}</Button></Upload>
              {b.hasDarkLogo && <Button danger onClick={() => call.mutate({ path: "/admin/v1/branding/logo-dark", method: "DELETE", key: ["branding"] })}>{t("settings.logo_dark_remove")}</Button>}
              <Upload accept="image/png,image/jpeg" showUploadList={false} beforeUpload={uploadBackground}><Button>{t("settings.background")}</Button></Upload>
              {b.hasBackground && <Button danger onClick={() => call.mutate({ path: "/admin/v1/branding/background", method: "DELETE", key: ["branding"] })}>{t("settings.background_remove")}</Button>}
            </Space>
            {b.hasBackground && tenant.data && <img src={`/branding/${tenant.data.id}/background?v=${b.backgroundVersion}`} alt={t("settings.background")} width={240} height={135} style={{ display: "block", marginTop: 12, objectFit: "cover" }} />}
            {b.hasDarkLogo && tenant.data && <img src={`/branding/${tenant.data.id}/logo-dark?v=${b.darkLogoVersion}`} alt={t("settings.logo_dark")} width={64} height={64} style={{ display: "block", marginTop: 12, objectFit: "contain", background: "#1b2230", borderRadius: 6 }} />}
            {b.hasLogo && tenant.data && <img src={`/branding/${tenant.data.id}/logo?v=${b.logoVersion}`} alt={t("settings.logo")} width={64} height={64} style={{ display: "block", marginTop: 12, objectFit: "contain" }} />}
          </Form>
        </Card>
      )}
      {tenant.data && <ThemesCard tenantId={tenant.data.id} canWrite={writeTenant} />}
      {p && (
        <Card title={t("settings.password_policy")}>
          <Form layout="vertical" disabled={!can("policies.write")}>
            <Form.Item label={t("settings.min_length")} htmlFor="pw-min"><InputNumber id="pw-min" min={8} max={128} value={p.minLength} onChange={(v) => setP({ ...p, minLength: v ?? 12 })} /></Form.Item>
            <Form.Item label={t("settings.classes")} htmlFor="pw-classes"><InputNumber id="pw-classes" min={0} max={4} value={p.requireClasses} onChange={(v) => setP({ ...p, requireClasses: v ?? 0 })} /></Form.Item>
            <Form.Item label={t("settings.max_age")} htmlFor="pw-age"><InputNumber id="pw-age" min={0} max={730} value={p.maxAgeDays ?? 0} onChange={(v) => setP({ ...p, maxAgeDays: v ? v : null })} /></Form.Item>
            <Form.Item label={t("settings.history")} htmlFor="pw-history"><InputNumber id="pw-history" min={0} max={24} value={p.history} onChange={(v) => setP({ ...p, history: v ?? 0 })} /></Form.Item>
            <Checkbox checked={p.blocklistEnabled} onChange={(e) => setP({ ...p, blocklistEnabled: e.target.checked })}>{t("settings.blocklist")}</Checkbox>
            <Form.Item label={t("settings.banned_words")} htmlFor="pw-banned" extra={t("settings.banned_words_hint")} style={{ marginTop: 12 }}>
              <Input.TextArea id="pw-banned" rows={3} value={(p.bannedWords ?? []).join("\n")}
                onChange={(e) => setP({ ...p, bannedWords: e.target.value.split("\n").map((w) => w.trim()).filter(Boolean) })} />
            </Form.Item>
            <div style={{ marginTop: 12 }}><Button onClick={() => call.mutate({ path: "/admin/v1/policies/password", method: "PUT", body: p, key: ["policy", "password"] })}>{t("common.save")}</Button></div>
          </Form>
        </Card>
      )}
      {m && (
        <Card title={t("settings.mfa_policy")}>
          <Form layout="vertical" disabled={!can("policies.write")}>
            <Space direction="vertical">
              <Checkbox checked={m.required} onChange={(e) => setM({ ...m, required: e.target.checked })}>{t("settings.mfa_required")}</Checkbox>
              <Checkbox checked={m.emailOtpAllowed} onChange={(e) => setM({ ...m, emailOtpAllowed: e.target.checked })}>{t("settings.email_otp")}</Checkbox>
              <Checkbox checked={m.appPasswordsAllowed} onChange={(e) => setM({ ...m, appPasswordsAllowed: e.target.checked })}>{t("settings.app_passwords")}</Checkbox>
            </Space>
            <Form.Item label={t("settings.remember_days")} htmlFor="mfa-remember" style={{ marginTop: 12 }}><InputNumber id="mfa-remember" min={0} max={90} value={m.rememberDeviceDays} onChange={(v) => setM({ ...m, rememberDeviceDays: v ?? 0 })} /></Form.Item>
            <Form.Item label={t("settings.nudge_days")} htmlFor="mfa-nudge" extra={t("settings.nudge_days_help")}><InputNumber id="mfa-nudge" min={0} max={14} value={m.registrationNudgeDays ?? 0} onChange={(v) => setM({ ...m, registrationNudgeDays: v ?? 0 })} /></Form.Item>
            <Form.Item label={t("settings.attestation")} htmlFor="mfa-attestation">
              <Select id="mfa-attestation" style={{ maxWidth: 320 }} value={m.passkeyAttestation}
                onChange={(v: string) => setM({ ...m, passkeyAttestation: v, allowedAaguids: v === "packed" ? m.allowedAaguids : [] })}
                options={[{ value: "none", label: t("settings.attestation_none") }, { value: "packed", label: t("settings.attestation_packed") }]} />
            </Form.Item>
            {m.passkeyAttestation === "packed" && (
              <Form.Item label={t("settings.allowed_aaguids")} htmlFor="mfa-aaguids" extra={t("settings.allowed_aaguids_help")}>
                <Input.TextArea id="mfa-aaguids" rows={3} style={{ maxWidth: 420, fontFamily: "monospace" }} value={m.allowedAaguids.join("\n")}
                  onChange={(e) => setM({ ...m, allowedAaguids: e.target.value.split(/\s+/).filter((x) => x.length > 0) })} />
              </Form.Item>
            )}
            <Button onClick={() => call.mutate({ path: "/admin/v1/policies/mfa", method: "PUT", body: m, key: ["policy", "mfa"] })}>{t("common.save")}</Button>
          </Form>
        </Card>
      )}
      {tp && (
        <Card title={t("settings.token_policy")}>
          <Form layout="vertical" disabled={!can("policies.write")}>
            <Typography.Paragraph type="secondary">{t("settings.token_policy_help")}</Typography.Paragraph>
            <Form.Item label={t("settings.access_minutes")} htmlFor="tok-access" extra={t("settings.default_is", { value: tp.defaultAccessTokenMinutes })}>
              <InputNumber id="tok-access" min={5} max={60} value={tp.accessTokenMinutes} placeholder={String(tp.defaultAccessTokenMinutes)}
                onChange={(v) => setTp({ ...tp, accessTokenMinutes: v ?? null })} />
            </Form.Item>
            <Form.Item label={t("settings.refresh_days")} htmlFor="tok-refresh" extra={t("settings.default_is", { value: tp.defaultRefreshTokenDays })}>
              <InputNumber id="tok-refresh" min={1} max={90} value={tp.refreshTokenDays} placeholder={String(tp.defaultRefreshTokenDays)}
                onChange={(v) => setTp({ ...tp, refreshTokenDays: v ?? null })} />
            </Form.Item>
            <Button onClick={() => call.mutate({ path: "/admin/v1/policies/tokens", method: "PUT",
              body: { accessTokenMinutes: tp.accessTokenMinutes, refreshTokenDays: tp.refreshTokenDays }, key: ["policy", "tokens"] })}>{t("common.save")}</Button>
          </Form>
        </Card>
      )}
      {can("policies.read") && (
        <Card title={t("settings.log_streams")} extra={can("policies.write") && (
          <Button onClick={() => setStreamDraft({ name: "", targetUrl: "https://", format: "JSON_LINES", auditLogs: true, signInLogs: true, enabled: true, headerName: "Authorization", headerValue: "" })}>
            {t("settings.new_log_stream")}</Button>
        )}>
          <Typography.Paragraph type="secondary">{t("settings.log_streams_intro")}</Typography.Paragraph>
          <Table<LogStream> rowKey="id" dataSource={streams.data ?? []} pagination={false} scroll={{ x: 760 }}
            columns={[
              { title: t("settings.stream_name"), render: (_, x) => <><div>{x.name}</div><Typography.Text type="secondary" style={{ wordBreak: "break-all" }}>{x.targetUrl}</Typography.Text></> },
              { title: t("settings.stream_logs"), render: (_, x) => <>{x.auditLogs && <Tag>{t("settings.stream_audit")}</Tag>}{x.signInLogs && <Tag>{t("settings.stream_signins")}</Tag>}</> },
              { title: t("settings.stream_status"), render: (_, x) => !x.enabled ? <Tag>{t("settings.stream_off")}</Tag>
                : x.lastError ? <Tag color="red" title={x.lastError} style={{ whiteSpace: "normal" }}>{streamProblem(t, x.lastError)}</Tag>
                : x.lastSentAt ? <Tag color="green">{formatDateTime(x.lastSentAt, prefs)}</Tag> : <Tag>{t("settings.stream_waiting")}</Tag> },
              { title: t("common.actions"), render: (_, x) => can("policies.write") && (
                <Space wrap>
                  <Button size="small" onClick={() => setStreamDraft({ id: x.id, name: x.name, targetUrl: x.targetUrl, format: x.format, auditLogs: x.auditLogs, signInLogs: x.signInLogs,
                    enabled: x.enabled, headerName: x.headerName ?? "", headerValue: "" })}>{t("common.edit")}</Button>
                  <Popconfirm title={t("settings.stream_delete")} onConfirm={() => call.mutate({ path: `/admin/v1/log-streams/${x.id}`, method: "DELETE", key: ["log-streams"] })}>
                    <Button size="small" danger>{t("common.remove")}</Button>
                  </Popconfirm>
                </Space>
              ) },
            ]} />
        </Card>
      )}

      <Modal open={streamDraft !== null} title={streamDraft?.id ? t("common.edit") : t("settings.new_log_stream")} onCancel={() => setStreamDraft(null)} destroyOnClose
        okText={t("common.save")} cancelText={t("common.cancel")} okButtonProps={{ disabled: !streamDraft?.name || !streamDraft.targetUrl, loading: call.isPending }}
        onOk={() => streamDraft && call.mutate({
          path: streamDraft.id ? `/admin/v1/log-streams/${streamDraft.id}` : "/admin/v1/log-streams", method: streamDraft.id ? "PUT" : "POST", key: ["log-streams"],
          body: { name: streamDraft.name, targetUrl: streamDraft.targetUrl, format: streamDraft.format, auditLogs: streamDraft.auditLogs, signInLogs: streamDraft.signInLogs,
            enabled: streamDraft.enabled, headerName: streamDraft.headerName || null, headerValue: streamDraft.headerValue || null, clearHeader: !streamDraft.headerName },
        }, { onSuccess: () => setStreamDraft(null) })}>
        {streamDraft && (
          <Form layout="vertical">
            <Form.Item label={t("settings.stream_name")} htmlFor="ls-name"><Input id="ls-name" maxLength={200} value={streamDraft.name} onChange={(e) => setStreamDraft({ ...streamDraft, name: e.target.value })} /></Form.Item>
            <Form.Item label={t("settings.stream_url")} htmlFor="ls-url"><Input id="ls-url" maxLength={2048} value={streamDraft.targetUrl} onChange={(e) => setStreamDraft({ ...streamDraft, targetUrl: e.target.value })} /></Form.Item>
            <Form.Item label={t("settings.stream_format")} htmlFor="ls-format">
              <Select id="ls-format" value={streamDraft.format} onChange={(v: string) => setStreamDraft({ ...streamDraft, format: v })}
                options={[{ value: "JSON_LINES", label: t("settings.format_json_lines") }, { value: "SPLUNK_HEC", label: "Splunk HEC" }]} />
            </Form.Item>
            <Form.Item label={t("settings.stream_logs")}>
              <Space wrap>
                <Checkbox checked={streamDraft.auditLogs} onChange={(e) => setStreamDraft({ ...streamDraft, auditLogs: e.target.checked })}>{t("settings.stream_audit")}</Checkbox>
                <Checkbox checked={streamDraft.signInLogs} onChange={(e) => setStreamDraft({ ...streamDraft, signInLogs: e.target.checked })}>{t("settings.stream_signins")}</Checkbox>
              </Space>
            </Form.Item>
            <Form.Item label={t("settings.stream_header")} htmlFor="ls-header" extra={t("settings.stream_header_help")}>
              <Space.Compact style={{ width: "100%" }}>
                <Input id="ls-header" aria-label={t("settings.stream_header")} style={{ maxWidth: 180 }} value={streamDraft.headerName} onChange={(e) => setStreamDraft({ ...streamDraft, headerName: e.target.value })} />
                <Input.Password aria-label={t("settings.stream_header_value")} autoComplete="new-password" placeholder={streamDraft.id ? t("settings.stream_header_keep") : ""}
                  value={streamDraft.headerValue} onChange={(e) => setStreamDraft({ ...streamDraft, headerValue: e.target.value })} />
              </Space.Compact>
            </Form.Item>
            <Form.Item>
              <Space><Switch id="ls-enabled" checked={streamDraft.enabled} onChange={(v) => setStreamDraft({ ...streamDraft, enabled: v })} /><label htmlFor="ls-enabled">{t("settings.stream_enabled")}</label></Space>
            </Form.Item>
          </Form>
        )}
      </Modal>
      {can("policies.read") && <SignUpPolicyCard canWrite={can("policies.write")} />}
      {tenant.data && <TenantProfileCard canWrite={writeTenant} />}
      {can("policies.read") && <SelfServiceResetCard canWrite={can("policies.write")} />}
      {can("policies.read") && <GuestInvitationPolicyCard canWrite={can("policies.write")} />}
      {can("policies.read") && <GroupPolicyCard canWrite={can("policies.write")} />}
      {can("policies.read") && <LicenseAutoClaimCard canWrite={can("policies.write")} />}
      {can("policies.read") && <CollaborationGuestsCard canWrite={can("policies.write")} />}
      {can("policies.read") && <ReleaseTrackCard canWrite={can("policies.write")} />}
      {can("policies.read") && <SupportAccessCard canDecide={can("roles.write")} prefs={prefs} />}
      {can("policies.read") && <CertificateAuthCard prefs={prefs} canWrite={can("policies.write")} />}
      {can("lifecycle.read") && <LifecycleWorkflowsCard prefs={prefs} canWrite={can("lifecycle.write")} />}
      {can("policies.read") && <ProfileFieldsCard canWrite={can("policies.write")} />}
      {can("policies.read") && <ProfileCardPolicyCard canWrite={can("policies.write")} />}
      {can("directory.users.read") && <ExtensionAttributesCard canWrite={can("tenant.settings.write")} />}
      {can("directory.security_attributes.read") && <ExtensionAttributesCard security canWrite={can("directory.security_attributes.write")} />}
    </Space>
  );
}

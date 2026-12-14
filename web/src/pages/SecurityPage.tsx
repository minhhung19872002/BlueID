import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, Input, List, Modal, Popconfirm, Space, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";
import { createCredential, webAuthnAvailable } from "../webauthn";
import { AppPasswordsCard } from "./AppPasswordsCard";

interface Method {
  id: string;
  type: "totp" | "webauthn" | "email_otp";
  name: string;
  email: string | null;
  isPasskey: boolean;
  isDefault: boolean;
  createdAt: string;
  lastUsedAt: string | null;
}

interface SecurityInfo {
  methods: Method[];
  recoveryCodesLeft: number;
  mfaRequired: boolean;
  emailOtpAllowed: boolean;
  signedInAt: string;
  recentSignIn: boolean;
  appPasswordsAllowed: boolean;
}

interface TotpEnrolment {
  methodId: string;
  secret: string;
  otpAuthUri: string;
  qrDataUri: string;
}

interface EnrolResult {
  recoveryCodes: string[] | null;
}

const reauthUrl = "/login?fresh=true&ReturnUrl=" + encodeURIComponent("/portal/security");

/** "Sign-in and security" (PROMPT 6.1, 6.7): the person's second factors, passkeys and recovery codes. */
export function SecurityPage({ prefs }: { prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const info = useQuery({ queryKey: ["me", "security"], queryFn: () => api<SecurityInfo>("/me/v1/security") });
  const [totp, setTotp] = useState<TotpEnrolment | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [emailStep, setEmailStep] = useState<{ id: string | null; address: string; code: string } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);

  const refresh = () => qc.invalidateQueries({ queryKey: ["me", "security"] });
  const fail = (e: unknown) => {
    if (e instanceof ApiFailure && e.code === "recent_sign_in_required") {
      window.location.assign(reauthUrl);
      return;
    }
    void message.error(e instanceof ApiFailure ? e.message : t("security.failed"));
  };
  const enrolled = async (r: EnrolResult) => {
    void message.success(t("security.added"));
    if (r.recoveryCodes && r.recoveryCodes.length > 0) setCodes(r.recoveryCodes);
    await refresh();
  };

  const beginTotp = useMutation({ mutationFn: () => api<TotpEnrolment>("/me/v1/security/totp", { method: "POST", body: { name: t("security.totp_default_name") } }), onSuccess: setTotp, onError: fail });
  const confirmTotp = useMutation({
    mutationFn: () => api<EnrolResult>(`/me/v1/security/totp/${totp!.methodId}/confirm`, { method: "POST", body: { code: totpCode } }),
    onSuccess: async (r) => {
      setTotp(null);
      setTotpCode("");
      await enrolled(r);
    },
    onError: fail,
  });
  const addPasskey = useMutation({
    mutationFn: async () => {
      const opt = await api<{ state: string; publicKey: Parameters<typeof createCredential>[0] }>("/me/v1/security/passkeys/options", { method: "POST" });
      const credential = await createCredential(opt.publicKey);
      return api<EnrolResult>("/me/v1/security/passkeys", { method: "POST", body: { state: opt.state, credential, name: t("security.passkey_default_name") } });
    },
    onSuccess: enrolled,
    onError: (e) => (e instanceof ApiFailure ? fail(e) : void message.error(t("security.passkey_cancelled"))),
  });
  const beginEmail = useMutation({
    mutationFn: (address: string) => api<string>("/me/v1/security/email", { method: "POST", body: { email: address } }),
    onSuccess: (id) => setEmailStep((s) => (s ? { ...s, id } : s)),
    onError: fail,
  });
  const confirmEmail = useMutation({
    mutationFn: () => api<EnrolResult>(`/me/v1/security/email/${emailStep!.id}/confirm`, { method: "POST", body: { code: emailStep!.code } }),
    onSuccess: async (r) => {
      setEmailStep(null);
      await enrolled(r);
    },
    onError: fail,
  });
  const remove = useMutation({
    mutationFn: (id: string) => api<null>(`/me/v1/security/methods/${id}`, { method: "DELETE" }),
    onSuccess: refresh,
    onError: fail,
  });
  const makeDefault = useMutation({ mutationFn: (id: string) => api<null>(`/me/v1/security/methods/${id}/default`, { method: "POST" }), onSuccess: refresh, onError: fail });
  const regenerate = useMutation({ mutationFn: () => api<string[]>("/me/v1/security/recovery-codes", { method: "POST" }), onSuccess: async (c) => {
    setCodes(c);
    await refresh();
  }, onError: fail });

  const d = info.data;
  const typeLabel = (m: Method) => (m.type === "webauthn" ? (m.isPasskey ? t("security.type_passkey") : t("security.type_key")) : t(`security.type_${m.type}`));
  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("security.title")}</Typography.Title>
      {d && !d.recentSignIn && (
        <Alert
          type="info"
          showIcon
          message={t("security.reauth_needed")}
          action={
            <Button size="small" href={reauthUrl}>
              {t("security.reauth")}
            </Button>
          }
        />
      )}
      {d?.mfaRequired && d.methods.length === 0 && <Alert type="warning" showIcon message={t("security.required")} />}
      <Card title={t("security.password")}>
        <Space wrap style={{ justifyContent: "space-between", width: "100%" }}>
          <Typography.Text type="secondary">{t("security.password_hint")}</Typography.Text>
          {/* A server page: it asks for the current password and starts a fresh session after the change (PROMPT 6.7). */}
          <Button id="security-change-password" href={"/password/change?ReturnUrl=" + encodeURIComponent("/portal/security")}>
            {t("security.password_change")}
          </Button>
        </Space>
      </Card>
      <Card title={t("security.methods")} loading={info.isPending}>
        <List<Method>
          dataSource={d?.methods ?? []}
          locale={{ emptyText: t("security.none") }}
          renderItem={(m) => (
            <List.Item
              actions={[
                !m.isDefault && (
                  <Button key="default" size="small" onClick={() => makeDefault.mutate(m.id)}>
                    {t("security.make_default")}
                  </Button>
                ),
                <Popconfirm key="remove" title={t("security.remove_confirm")} onConfirm={() => remove.mutate(m.id)} okText={t("common.yes")} cancelText={t("common.no")}>
                  <Button danger size="small" loading={remove.isPending && remove.variables === m.id}>
                    {t("security.remove")}
                  </Button>
                </Popconfirm>,
              ].filter(Boolean)}
            >
              <List.Item.Meta
                title={
                  <Space wrap>
                    <span>{typeLabel(m)}</span>
                    {(m.email ?? m.name) !== typeLabel(m) && (
                      <Typography.Text type="secondary">
                        <bdi>{m.email ?? m.name}</bdi>
                      </Typography.Text>
                    )}
                    {m.isDefault && <Tag color="blue">{t("security.default")}</Tag>}
                  </Space>
                }
                description={t("security.used", { added: formatDateTime(m.createdAt, prefs), used: formatDateTime(m.lastUsedAt, prefs) })}
              />
            </List.Item>
          )}
        />
        <Space wrap style={{ marginBlockStart: 16 }}>
          {webAuthnAvailable() && (
            <Button type="primary" onClick={() => addPasskey.mutate()} loading={addPasskey.isPending}>
              {t("security.add_passkey")}
            </Button>
          )}
          <Button onClick={() => beginTotp.mutate()} loading={beginTotp.isPending}>
            {t("security.add_totp")}
          </Button>
          {d?.emailOtpAllowed && !d.methods.some((m) => m.type === "email_otp") && (
            <Button onClick={() => setEmailStep({ id: null, address: "", code: "" })}>{t("security.add_email")}</Button>
          )}
        </Space>
      </Card>
      <Card title={t("security.recovery")}>
        <Typography.Paragraph>{t("security.recovery_left", { count: d?.recoveryCodesLeft ?? 0 })}</Typography.Paragraph>
        <Popconfirm title={t("security.recovery_confirm")} onConfirm={() => regenerate.mutate()} okText={t("common.yes")} cancelText={t("common.no")} disabled={!d?.methods.length}>
          <Button disabled={!d?.methods.length} loading={regenerate.isPending}>
            {t("security.recovery_new")}
          </Button>
        </Popconfirm>
      </Card>
      {d && <AppPasswordsCard prefs={prefs} allowed={d.appPasswordsAllowed} onFail={fail} />}

      <Modal open={totp !== null} title={t("security.add_totp")} onCancel={() => setTotp(null)} onOk={() => confirmTotp.mutate()} okText={t("security.verify")}
        confirmLoading={confirmTotp.isPending} okButtonProps={{ disabled: totpCode.replace(/\D/g, "").length !== 6 }} destroyOnClose>
        {totp && (
          <Space direction="vertical" style={{ width: "100%" }}>
            <Typography.Paragraph>{t("security.totp_scan")}</Typography.Paragraph>
            <img src={totp.qrDataUri} alt={t("security.qr_alt")} width={192} height={192} style={{ display: "block", margin: "0 auto", background: "#fff" }} />
            <Typography.Paragraph>
              {t("security.totp_key")} <Typography.Text code copyable>{totp.secret}</Typography.Text>
            </Typography.Paragraph>
            <label htmlFor="totp-code">{t("security.code")}</label>
            <Input id="totp-code" inputMode="numeric" autoComplete="one-time-code" maxLength={8} value={totpCode} onChange={(e) => setTotpCode(e.target.value)} />
          </Space>
        )}
      </Modal>

      <Modal open={emailStep !== null} title={t("security.add_email")} onCancel={() => setEmailStep(null)} destroyOnClose
        okText={emailStep?.id ? t("security.verify") : t("security.send_code")}
        confirmLoading={beginEmail.isPending || confirmEmail.isPending}
        onOk={() => (emailStep?.id ? confirmEmail.mutate() : beginEmail.mutate(emailStep!.address))}>
        {emailStep && (
          <Space direction="vertical" style={{ width: "100%" }}>
            <label htmlFor="email-address">{t("security.email_address")}</label>
            <Input id="email-address" type="email" value={emailStep.address} disabled={!!emailStep.id} onChange={(e) => setEmailStep({ ...emailStep, address: e.target.value })} />
            {emailStep.id && (
              <>
                <label htmlFor="email-code">{t("security.code")}</label>
                <Input id="email-code" inputMode="numeric" autoComplete="one-time-code" maxLength={8} value={emailStep.code} onChange={(e) => setEmailStep({ ...emailStep, code: e.target.value })} />
              </>
            )}
          </Space>
        )}
      </Modal>

      <Modal open={codes !== null} title={t("security.recovery")} onOk={() => setCodes(null)} onCancel={() => setCodes(null)} okText={t("security.codes_saved")}
        cancelButtonProps={{ style: { display: "none" } }}>
        <Typography.Paragraph>{t("security.codes_once")}</Typography.Paragraph>
        <ul style={{ columns: 2, fontFamily: "ui-monospace, Consolas, monospace", paddingInlineStart: 20 }} aria-label={t("security.recovery")}>
          {(codes ?? []).map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
      </Modal>
    </Space>
  );
}

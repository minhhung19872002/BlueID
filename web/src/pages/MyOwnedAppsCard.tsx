import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Form, Input, Modal, Popconfirm, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";

/** Same shape as /admin/v1/applications (contract 1.41, docs/00 D105). */
interface OwnedApp {
  id: string;
  clientId: string;
  name: string;
  kind: string;
  redirectUris: string[];
  postLogoutRedirectUris?: string[];
  homePageUrl?: string | null;
  secretExpiresAt: string | null;
  previousSecretExpiresAt?: string | null;
  certificates?: { id: string; kid: string; subject: string; notAfter: string; expired: boolean }[];
}

/** "Applications I own": what an owner may do to keep the application running. Hidden when the person owns none. */
export function MyOwnedAppsCard({ prefs }: { prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const apps = useQuery({ queryKey: ["me", "owned-applications"], queryFn: () => api<OwnedApp[]>("/me/v1/owned-applications") });
  const base = (id: string) => `/me/v1/owned-applications/${id}`;
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const refresh = () => qc.invalidateQueries({ queryKey: ["me", "owned-applications"] });
  const [secret, setSecret] = useState<string | null>(null);
  const [edit, setEdit] = useState<{ id: string; redirect: string; logout: string; home: string } | null>(null);
  const [certAppId, setCertAppId] = useState<string | null>(null);
  const [certText, setCertText] = useState("");
  const certApp = (apps.data ?? []).find((a) => a.id === certAppId) ?? null;
  const rotate = useMutation({
    mutationFn: (id: string) => api<{ clientSecret: string | null }>(`${base(id)}/secret`, { method: "POST", body: { secretDays: 365, keepPreviousDays: 7 } }),
    onSuccess: async (r) => { setSecret(r.clientSecret); await refresh(); },
    onError,
  });
  const endPrevious = useMutation({ mutationFn: (id: string) => api(`${base(id)}/secret/previous`, { method: "DELETE" }), onSuccess: refresh, onError });
  const save = useMutation({
    mutationFn: async (v: NonNullable<typeof edit>) => {
      await api(`${base(v.id)}/redirect-uris`, {
        method: "PUT",
        body: { redirectUris: v.redirect.split(/\s+/).filter(Boolean), postLogoutRedirectUris: v.logout.split(/\s+/).filter(Boolean) },
      });
      return api(`${base(v.id)}/home-page`, { method: "PUT", body: { homePageUrl: v.home.trim() || null } });
    },
    onSuccess: async () => { setEdit(null); void message.success(t("common.saved")); await refresh(); },
    onError,
  });
  const addCert = useMutation({
    mutationFn: (v: { id: string; certificate: string }) => api(`${base(v.id)}/certificates`, { method: "POST", body: { certificate: v.certificate } }),
    onSuccess: async () => { setCertText(""); await refresh(); },
    onError,
  });
  const removeCert = useMutation({ mutationFn: (v: { id: string; certId: string }) => api(`${base(v.id)}/certificates/${v.certId}`, { method: "DELETE" }), onSuccess: refresh, onError });

  if (!apps.data?.length) {
    return null;
  }

  return (
    <Card title={t("ownedapps.title")}>
      <Typography.Paragraph type="secondary">{t("ownedapps.help")}</Typography.Paragraph>
      <Table<OwnedApp> rowKey="id" size="small" pagination={false} dataSource={apps.data} scroll={{ x: "max-content" }}
        columns={[
          { title: t("apps.name"), render: (_, a) => <Space direction="vertical" size={0}><bdi>{a.name}</bdi><Typography.Text code copyable>{a.clientId}</Typography.Text></Space> },
          {
            title: t("apps.secret_until"),
            render: (_, a) => (
              <Space direction="vertical" size={4}>
                {a.secretExpiresAt ? <Tag>{formatDateTime(a.secretExpiresAt, prefs)}</Tag> : "—"}
                {a.previousSecretExpiresAt && (
                  <Space wrap size={4}>
                    <Typography.Text type="secondary">{t("apps.previous_until", { at: formatDateTime(a.previousSecretExpiresAt, prefs) })}</Typography.Text>
                    <Popconfirm title={t("apps.previous_end_confirm")} onConfirm={() => endPrevious.mutate(a.id)} okText={t("common.yes")} cancelText={t("common.no")}>
                      <Button size="small">{t("apps.previous_end")}</Button>
                    </Popconfirm>
                  </Space>
                )}
              </Space>
            ),
          },
          {
            title: t("common.actions"),
            render: (_, a) => (
              <Space wrap>
                {a.kind === "confidential" && (
                  <Popconfirm title={t("apps.rotate_confirm")} onConfirm={() => rotate.mutate(a.id)} okText={t("common.yes")} cancelText={t("common.no")}>
                    <Button size="small">{t("apps.rotate")}</Button>
                  </Popconfirm>
                )}
                <Button size="small" onClick={() => setEdit({ id: a.id, redirect: a.redirectUris.join("\n"), logout: (a.postLogoutRedirectUris ?? []).join("\n"), home: a.homePageUrl ?? "" })}>
                  {t("apps.redirects_edit")}
                </Button>
                {a.kind === "confidential" && (
                  <Button size="small" onClick={() => { setCertText(""); setCertAppId(a.id); }}>
                    {t("apps.certificates")}{a.certificates?.length ? ` (${a.certificates.length})` : ""}
                  </Button>
                )}
              </Space>
            ),
          },
        ]} />
      <Modal open={edit !== null} title={t("apps.redirects_edit")} onCancel={() => setEdit(null)} okText={t("common.save")} cancelText={t("common.cancel")}
        onOk={() => edit && save.mutate(edit)} confirmLoading={save.isPending}>
        {edit && (
          <Form layout="vertical">
            <Form.Item label={t("apps.redirects")} htmlFor="own-redirects" extra={t("apps.redirects_hint")}>
              <Input.TextArea id="own-redirects" rows={3} value={edit.redirect} onChange={(e) => setEdit({ ...edit, redirect: e.target.value })} />
            </Form.Item>
            <Form.Item label={t("apps.logout_redirects")} htmlFor="own-logout">
              <Input.TextArea id="own-logout" rows={2} value={edit.logout} onChange={(e) => setEdit({ ...edit, logout: e.target.value })} />
            </Form.Item>
            <Form.Item label={t("apps.home_page")} htmlFor="own-home" extra={t("apps.home_page_hint")}>
              <Input id="own-home" value={edit.home} onChange={(e) => setEdit({ ...edit, home: e.target.value })} />
            </Form.Item>
          </Form>
        )}
      </Modal>
      <Modal open={certApp !== null} title={certApp ? `${t("apps.certificates")}: ${certApp.name}` : ""} onCancel={() => setCertAppId(null)} footer={null} width={720}>
        <Typography.Paragraph type="secondary">{t("apps.certificates_hint")}</Typography.Paragraph>
        <Table rowKey="id" size="small" pagination={false} dataSource={certApp?.certificates ?? []} scroll={{ x: "max-content" }}
          columns={[
            { title: t("apps.certificate_kid"), render: (_, c) => <Space direction="vertical" size={0}><Typography.Text code copyable>{c.kid}</Typography.Text><Typography.Text type="secondary">{c.subject}</Typography.Text></Space> },
            { title: t("apps.certificate_until"), render: (_, c) => <Tag color={c.expired ? "red" : "default"}>{formatDateTime(c.notAfter, prefs)}</Tag> },
            {
              title: t("common.actions"),
              render: (_, c) => certApp && (
                <Popconfirm title={t("apps.certificate_remove_confirm")} onConfirm={() => removeCert.mutate({ id: certApp.id, certId: c.id })} okText={t("common.yes")} cancelText={t("common.no")}>
                  <Button size="small" danger>{t("common.remove")}</Button>
                </Popconfirm>
              ),
            },
          ]} />
        {certApp && (
          <Form layout="vertical" style={{ marginBlockStart: 16 }} onFinish={() => addCert.mutate({ id: certApp.id, certificate: certText })}>
            <Form.Item label={t("apps.certificate_add")} htmlFor="own-cert">
              <Input.TextArea id="own-cert" rows={5} value={certText} onChange={(e) => setCertText(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" spellCheck={false} />
            </Form.Item>
            <Button type="primary" htmlType="submit" disabled={!certText.trim()} loading={addCert.isPending}>{t("apps.certificate_add_button")}</Button>
          </Form>
        )}
      </Modal>
      <Modal open={secret !== null} title={t("apps.secret")} onOk={() => setSecret(null)} onCancel={() => setSecret(null)} okText={t("app_passwords.saved")} cancelButtonProps={{ style: { display: "none" } }}>
        <Typography.Paragraph>{t("apps.secret_once")}</Typography.Paragraph>
        <Typography.Text code copyable style={{ wordBreak: "break-all" }}>{secret}</Typography.Text>
      </Modal>
    </Card>
  );
}

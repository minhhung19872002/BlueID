import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, Input, List, Modal, Popconfirm, Select, Space, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";

interface AppPassword {
  id: string;
  name: string;
  resourceId: string;
  resourceName: string;
  createdAt: string;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
}

interface Resource {
  id: string;
  name: string;
}

/** App passwords (docs/05 10): for mail and calendar programs that cannot sign in through the browser. */
export function AppPasswordsCard({ prefs, allowed, onFail }: { prefs: DisplayPrefs; allowed: boolean; onFail: (e: unknown) => void }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["me", "app-passwords"], queryFn: () => api<AppPassword[]>("/me/v1/app-passwords") });
  const resources = useQuery({ queryKey: ["me", "app-password-resources"], queryFn: () => api<Resource[]>("/me/v1/app-passwords/resources") });
  const [draft, setDraft] = useState<{ resourceId: string | undefined; name: string } | null>(null);
  const [shown, setShown] = useState<string | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["me", "app-passwords"] });

  const create = useMutation({
    mutationFn: (d: { resourceId: string; name: string }) => api<{ password: string }>("/me/v1/app-passwords", { method: "POST", body: d }),
    onSuccess: async (r) => {
      setDraft(null);
      setShown(r.password);
      await refresh();
    },
    onError: onFail,
  });
  const revoke = useMutation({
    mutationFn: (id: string) => api(`/me/v1/app-passwords/${id}`, { method: "DELETE" }),
    onSuccess: async () => {
      void message.success(t("app_passwords.revoked"));
      await refresh();
    },
    onError: onFail,
  });

  const disabled = !allowed;
  return (
    <Card title={t("app_passwords.title")} loading={list.isPending}>
      <Typography.Paragraph type="secondary">{t("app_passwords.intro")}</Typography.Paragraph>
      {disabled && <Alert type="info" showIcon message={t("app_passwords.disabled")} />}
      <List
        dataSource={list.data ?? []}
        locale={{ emptyText: t("app_passwords.none") }}
        renderItem={(p) => (
          <List.Item
            actions={[
              <Popconfirm key="revoke" title={t("app_passwords.revoke_confirm")} onConfirm={() => revoke.mutate(p.id)} okText={t("common.yes")} cancelText={t("common.no")}>
                <Button danger size="small">
                  {t("app_passwords.revoke")}
                </Button>
              </Popconfirm>,
            ]}
          >
            <List.Item.Meta
              title={`${p.name} · ${p.resourceName}`}
              description={
                p.lastUsedAt
                  ? t("app_passwords.used", { added: formatDateTime(p.createdAt, prefs), used: formatDateTime(p.lastUsedAt, prefs), ip: p.lastUsedIp ?? "-" })
                  : t("app_passwords.used_never", { added: formatDateTime(p.createdAt, prefs) })
              }
            />
          </List.Item>
        )}
      />
      <Button onClick={() => setDraft({ resourceId: resources.data?.[0]?.id, name: "" })} disabled={disabled || !resources.data?.length}>
        {t("app_passwords.create")}
      </Button>

      <Modal open={draft !== null} title={t("app_passwords.create")} onCancel={() => setDraft(null)} okText={t("app_passwords.create")} cancelText={t("common.cancel")}
        okButtonProps={{ disabled: !draft?.resourceId || !draft.name.trim(), loading: create.isPending }}
        onOk={() => draft?.resourceId && create.mutate({ resourceId: draft.resourceId, name: draft.name.trim() })} destroyOnClose>
        <Space direction="vertical" style={{ width: "100%" }}>
          <label htmlFor="ap-resource">{t("app_passwords.product")}</label>
          <Select id="ap-resource" style={{ width: "100%" }} value={draft?.resourceId} onChange={(v: string) => setDraft((d) => d && { ...d, resourceId: v })}
            options={(resources.data ?? []).map((r) => ({ value: r.id, label: r.name }))} />
          <label htmlFor="ap-name">{t("app_passwords.name")}</label>
          <Input id="ap-name" maxLength={100} value={draft?.name} placeholder={t("app_passwords.name_hint")} onChange={(e) => setDraft((d) => d && { ...d, name: e.target.value })} />
        </Space>
      </Modal>

      <Modal open={shown !== null} title={t("app_passwords.created")} onOk={() => setShown(null)} onCancel={() => setShown(null)} okText={t("app_passwords.saved")}
        cancelButtonProps={{ style: { display: "none" } }}>
        <Typography.Paragraph>{t("app_passwords.once")}</Typography.Paragraph>
        <Typography.Paragraph>
          <Typography.Text code copyable style={{ fontSize: 18 }}>
            {shown}
          </Typography.Text>
        </Typography.Paragraph>
      </Modal>
    </Card>
  );
}

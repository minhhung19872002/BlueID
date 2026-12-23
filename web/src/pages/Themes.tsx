import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, ColorPicker, Empty, Form, Input, List, Modal, Popconfirm, Select, Space, Tag, Typography, Upload } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type Group, type Page } from "../api/client";

interface Theme {
  id: string;
  name: string;
  accentColor: string;
  groups: { id: string; displayName: string }[];
  hasLogo: boolean;
  hasDarkLogo: boolean;
  logoVersion: number;
}
interface Draft { id?: string; name: string; accentColor: string; groups: { value: string; label: string }[] }
interface Change { path: string; method: string; body?: unknown }

const MAX_THEMES = 5;
const BASE = "/admin/v1/branding/themes";

async function base64(file: File) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let bin = "";
  bytes.forEach((x) => (bin += String.fromCharCode(x)));
  return btoa(bin);
}

/** Contract 1.51 (docs/00 D129, B-43): what the products look like for the people of some groups. */
export function ThemesCard({ tenantId, canWrite }: { tenantId: string; canWrite: boolean }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const [draft, setDraft] = useState<Draft | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const themes = useQuery({ queryKey: ["branding-themes"], queryFn: () => api<Theme[]>(BASE) });
  const found = useQuery({
    queryKey: ["groups", "pick", q], queryFn: () => api<Page<Group>>(`/admin/v1/groups?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0,
  });
  const change = useMutation({
    mutationFn: (x: Change) => api(x.path, { method: x.method, body: x.body }),
    onSuccess: async () => {
      setDraft(null);
      setProblem(null);
      void message.success(t("guests.saved"));
      await qc.invalidateQueries({ queryKey: ["branding-themes"] });
    },
    onError: (e) => {
      const text = e instanceof ApiFailure ? e.message : t("common.load_failed");
      if (draft) setProblem(text);
      else void message.error(text);
    },
  });
  const rows = themes.data ?? [];
  const open = (d: Draft) => { setProblem(null); setQ(""); setDraft(d); };
  const move = (i: number, by: number) => {
    const ids = rows.map((x) => x.id);
    [ids[i], ids[i + by]] = [ids[i + by]!, ids[i]!];
    change.mutate({ path: `${BASE}/order`, method: "PUT", body: { ids } });
  };
  const upload = (path: string) => async (file: File) => {
    change.mutate({ path, method: "PUT", body: { png: await base64(file) } });
    return false;
  };
  const options = draft && [
    ...draft.groups,
    ...(found.data?.items ?? []).filter((g) => !draft.groups.some((x) => x.value === g.id)).map((g) => ({ value: g.id, label: g.displayName })),
  ];

  return (
    <Card title={t("themes.title")}>
      <Typography.Paragraph type="secondary">{t("themes.help")}</Typography.Paragraph>
      <List
        loading={themes.isPending}
        dataSource={rows}
        rowKey="id"
        locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t("themes.none")} /> }}
        renderItem={(x, i) => (
          <List.Item>
            <Space direction="vertical" style={{ width: "100%" }}>
              <Space wrap>
                <span aria-hidden="true" style={{ display: "inline-block", width: 20, height: 20, borderRadius: 4, background: x.accentColor }} />
                <Typography.Text strong>{x.name}</Typography.Text>
                <Typography.Text type="secondary">{x.accentColor}</Typography.Text>
                {x.groups.map((g) => <Tag key={g.id}>{g.displayName}</Tag>)}
                {x.groups.length === 0 && <Tag color="warning">{t("themes.no_groups")}</Tag>}
              </Space>
              {(x.hasLogo || x.hasDarkLogo) && (
                <Space wrap>
                  {x.hasLogo && <img src={`/branding/${tenantId}/themes/${x.id}/logo?v=${x.logoVersion}`} alt={t("themes.logo_of", { name: x.name })} width={48} height={48} style={{ objectFit: "contain" }} />}
                  {x.hasDarkLogo && <img src={`/branding/${tenantId}/themes/${x.id}/logo-dark?v=${x.logoVersion}`} alt={t("themes.logo_dark_of", { name: x.name })} width={48} height={48} style={{ objectFit: "contain", background: "#1b2230", borderRadius: 6 }} />}
                </Space>
              )}
              {canWrite && (
                <Space wrap>
                  <Button size="small" onClick={() => open({ id: x.id, name: x.name, accentColor: x.accentColor, groups: x.groups.map((g) => ({ value: g.id, label: g.displayName })) })}>{t("common.edit")}</Button>
                  <Button size="small" disabled={i === 0 || change.isPending} onClick={() => move(i, -1)} aria-label={t("themes.up_of", { name: x.name })}>{t("themes.up")}</Button>
                  <Button size="small" disabled={i === rows.length - 1 || change.isPending} onClick={() => move(i, 1)} aria-label={t("themes.down_of", { name: x.name })}>{t("themes.down")}</Button>
                  {([["logo", x.hasLogo], ["logo-dark", x.hasDarkLogo]] as const).map(([kind, has]) => {
                    const text = kind === "logo" ? "settings.logo" : "settings.logo_dark";
                    return (
                      <Space key={kind} wrap>
                        <Upload accept="image/png" showUploadList={false} beforeUpload={upload(`${BASE}/${x.id}/${kind}`)}><Button size="small">{t(text)}</Button></Upload>
                        {has && <Button size="small" danger onClick={() => change.mutate({ path: `${BASE}/${x.id}/${kind}`, method: "DELETE" })}>{t(`${text}_remove`)}</Button>}
                      </Space>
                    );
                  })}
                  <Popconfirm title={t("themes.delete_confirm", { name: x.name })} okText={t("common.delete")} cancelText={t("common.cancel")} onConfirm={() => change.mutate({ path: `${BASE}/${x.id}`, method: "DELETE" })}>
                    <Button size="small" danger>{t("common.delete")}</Button>
                  </Popconfirm>
                </Space>
              )}
            </Space>
          </List.Item>
        )}
      />
      {canWrite && (
        <Button style={{ marginTop: 12 }} disabled={rows.length >= MAX_THEMES} onClick={() => open({ name: "", accentColor: "#0b57d0", groups: [] })}>{t("themes.add")}</Button>
      )}
      <Modal
        open={draft !== null}
        title={draft?.id ? t("themes.edit") : t("themes.add")}
        okText={t("common.save")}
        cancelText={t("common.cancel")}
        confirmLoading={change.isPending}
        onCancel={() => setDraft(null)}
        onOk={() => draft && change.mutate({
          path: draft.id ? `${BASE}/${draft.id}` : BASE, method: draft.id ? "PUT" : "POST",
          body: { name: draft.name, accentColor: draft.accentColor, groupIds: draft.groups.map((g) => g.value) },
        })}
      >
        {draft && (
          <Form layout="vertical">
            {problem && <Alert type="error" showIcon message={problem} style={{ marginBottom: 12 }} />}
            <Form.Item label={t("themes.name")} htmlFor="theme-name">
              <Input id="theme-name" maxLength={64} value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
            </Form.Item>
            <Form.Item label={t("settings.accent")} htmlFor="theme-accent" extra={t("settings.accent_hint")}>
              <Space>
                <ColorPicker disabledAlpha value={/^#[0-9a-f]{6}$/i.test(draft.accentColor) ? draft.accentColor : "#0b57d0"} onChange={(c) => setDraft({ ...draft, accentColor: c.toHexString().slice(0, 7) })} />
                <Input id="theme-accent" maxLength={7} value={draft.accentColor} onChange={(e) => setDraft({ ...draft, accentColor: e.target.value })} />
              </Space>
            </Form.Item>
            <Form.Item label={t("themes.groups")} htmlFor="theme-groups" extra={t("themes.groups_help")}>
              <Select id="theme-groups" mode="multiple" labelInValue showSearch filterOption={false} onSearch={setQ} options={options ?? []} value={draft.groups}
                onChange={(v: { value: string; label: string }[]) => setDraft({ ...draft, groups: v.map((g) => ({ value: g.value, label: String(g.label) })) })}
                aria-label={t("themes.groups")} />
            </Form.Item>
          </Form>
        )}
      </Modal>
    </Card>
  );
}

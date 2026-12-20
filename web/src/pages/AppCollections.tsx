import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure } from "../api/client";

/** Contract 1.41 (docs/00 D109, docs/13 row 3b): a tab of the portal's app launcher. */
export interface AppCollection { id: string; name: string; description: string | null; position: number; applicationIds: string[] }

interface Draft { id: string | null; name: string; description: string; position: number; applicationIds: string[] }

/** Admin: the launcher's collections. Applications are the organisation's own (SAML and OIDC); only those with a way to open them show up for people. */
export function AppCollectionsCard({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["app-collections"], queryFn: () => api<AppCollection[]>("/admin/v1/app-collections") });
  const setup = useQuery({ queryKey: ["enterprise-apps"], queryFn: () => api<{ saml: { id: string; name: string }[]; oidc: { id: string; name: string }[] }>("/admin/v1/enterprise-apps") });
  const names = new Map([...(setup.data?.saml ?? []), ...(setup.data?.oidc ?? [])].map((a) => [a.id, a.name]));
  const [draft, setDraft] = useState<Draft | null>(null);
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const refresh = () => qc.invalidateQueries({ queryKey: ["app-collections"] });
  const save = useMutation({
    mutationFn: (d: Draft) => api(d.id ? `/admin/v1/app-collections/${d.id}` : "/admin/v1/app-collections", {
      method: d.id ? "PUT" : "POST", body: { name: d.name, description: d.description || null, position: d.position, applicationIds: d.applicationIds },
    }),
    onSuccess: async () => { setDraft(null); await refresh(); },
    onError,
  });
  const remove = useMutation({ mutationFn: (id: string) => api(`/admin/v1/app-collections/${id}`, { method: "DELETE" }), onSuccess: refresh, onError });

  return (
    <Card title={t("collections.title")} extra={canWrite && (
      <Button onClick={() => setDraft({ id: null, name: "", description: "", position: (list.data?.length ?? 0) + 1, applicationIds: [] })}>{t("collections.add")}</Button>
    )}>
      <Typography.Paragraph type="secondary">{t("collections.help")}</Typography.Paragraph>
      <Table<AppCollection> rowKey="id" size="small" pagination={false} dataSource={list.data ?? []} loading={list.isPending} scroll={{ x: "max-content" }}
        columns={[
          { title: t("collections.name"), render: (_, c) => <Space direction="vertical" size={0}><bdi>{c.name}</bdi>{c.description && <Typography.Text type="secondary">{c.description}</Typography.Text>}</Space> },
          { title: t("collections.apps"), render: (_, c) => c.applicationIds.map((id) => <Tag key={id}>{names.get(id) ?? "…"}</Tag>) },
          {
            title: t("common.actions"),
            render: (_, c) => canWrite && (
              <Space wrap>
                <Button size="small" onClick={() => setDraft({ id: c.id, name: c.name, description: c.description ?? "", position: c.position, applicationIds: c.applicationIds })}>{t("common.edit")}</Button>
                <Popconfirm title={t("collections.delete_confirm")} onConfirm={() => remove.mutate(c.id)} okText={t("common.yes")} cancelText={t("common.no")}>
                  <Button size="small" danger>{t("common.remove")}</Button>
                </Popconfirm>
              </Space>
            ),
          },
        ]} />
      <Modal open={draft !== null} title={draft?.id ? t("common.edit") : t("collections.add")} onCancel={() => setDraft(null)} okText={t("common.save")} cancelText={t("common.cancel")}
        okButtonProps={{ loading: save.isPending, disabled: !draft?.name.trim() }} onOk={() => draft && save.mutate(draft)} destroyOnClose>
        {draft && (
          <Form layout="vertical">
            <Form.Item label={t("collections.name")} htmlFor="col-name">
              <Input id="col-name" value={draft.name} maxLength={100} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
            </Form.Item>
            <Form.Item label={t("collections.description")} htmlFor="col-desc">
              <Input id="col-desc" value={draft.description} maxLength={500} onChange={(e) => setDraft({ ...draft, description: e.target.value })} />
            </Form.Item>
            <Form.Item label={t("collections.position")} htmlFor="col-pos" extra={t("collections.position_help")}>
              <InputNumber id="col-pos" precision={0} value={draft.position} onChange={(v) => setDraft({ ...draft, position: v ?? 0 })} />
            </Form.Item>
            <Form.Item label={t("collections.apps")} htmlFor="col-apps">
              <Select id="col-apps" mode="multiple" value={draft.applicationIds} onChange={(v: string[]) => setDraft({ ...draft, applicationIds: v })}
                options={[...names.entries()].map(([value, label]) => ({ value, label }))} optionFilterProp="label" />
            </Form.Item>
          </Form>
        )}
      </Modal>
    </Card>
  );
}

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure } from "../api/client";

/** Contract 1.41 (docs/00 D107, docs/13 row 7l): an attribute the organisation added to its people. */
export interface ExtensionAttribute { name: string; displayName: string; type: "STRING" | "INTEGER" | "BOOLEAN" | "DATE"; description: string | null; inUse: number }

type Value = string | number | boolean | null;

// docs/00 D110: custom security attributes share the shape and rules; only their endpoints (and who may use them) differ.
const baseOf = (security?: boolean) => (security ? "/admin/v1/security-attributes" : "/admin/v1/extension-attributes");
const keyOf = (security?: boolean) => [security ? "security-attributes" : "extension-attributes"];
export const useAttributes = (security?: boolean) => useQuery({ queryKey: keyOf(security), queryFn: () => api<ExtensionAttribute[]>(baseOf(security)) });

/** Settings: the definitions (create, rename, delete — deleting erases every value). */
export function ExtensionAttributesCard({ canWrite, security }: { canWrite: boolean; security?: boolean }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const list = useAttributes(security);
  const base = baseOf(security);
  const k = security ? "csa" : "ext";
  const [draft, setDraft] = useState<{ existing: string | null; name: string; displayName: string; type: ExtensionAttribute["type"]; description: string } | null>(null);
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const refresh = () => qc.invalidateQueries({ queryKey: keyOf(security) });
  const save = useMutation({
    mutationFn: (d: NonNullable<typeof draft>) => d.existing
      ? api(`${base}/${d.existing}`, { method: "PUT", body: { displayName: d.displayName, description: d.description || null } })
      : api(base, { method: "POST", body: { name: d.name, displayName: d.displayName, type: d.type, description: d.description || null } }),
    onSuccess: async () => { setDraft(null); await refresh(); },
    onError,
  });
  const remove = useMutation({ mutationFn: (name: string) => api(`${base}/${name}`, { method: "DELETE" }), onSuccess: refresh, onError });

  return (
    <Card title={t(`${k}.title`)} extra={canWrite && <Button onClick={() => setDraft({ existing: null, name: "", displayName: "", type: "STRING", description: "" })}>{t("ext.add")}</Button>}>
      <Typography.Paragraph type="secondary">{t(`${k}.help`)}</Typography.Paragraph>
      <Table<ExtensionAttribute> rowKey="name" size="small" pagination={false} dataSource={list.data ?? []} loading={list.isPending} scroll={{ x: "max-content" }}
        columns={[
          { title: t("ext.display_name"), render: (_, a) => <Space direction="vertical" size={0}><bdi>{a.displayName}</bdi><Typography.Text code>{a.name}</Typography.Text></Space> },
          { title: t("ext.type"), dataIndex: "type", render: (v: string) => <Tag>{t(`ext.type_${v.toLowerCase()}`)}</Tag> },
          { title: t("ext.in_use"), dataIndex: "inUse" },
          {
            title: t("common.actions"),
            render: (_, a) => canWrite && (
              <Space wrap>
                <Button size="small" onClick={() => setDraft({ existing: a.name, name: a.name, displayName: a.displayName, type: a.type, description: a.description ?? "" })}>{t("common.edit")}</Button>
                <Popconfirm title={t("ext.delete_confirm", { count: a.inUse })} onConfirm={() => remove.mutate(a.name)} okText={t("common.yes")} cancelText={t("common.no")}>
                  <Button size="small" danger>{t("common.remove")}</Button>
                </Popconfirm>
              </Space>
            ),
          },
        ]} />
      <Modal open={draft !== null} title={draft?.existing ? t("common.edit") : t("ext.add")} onCancel={() => setDraft(null)} okText={t("common.save")} cancelText={t("common.cancel")}
        okButtonProps={{ loading: save.isPending, disabled: !draft?.name || !draft.displayName }} onOk={() => draft && save.mutate(draft)} destroyOnClose>
        {draft && (
          <Form layout="vertical">
            {/* Name and type never change: shown as text when editing (a disabled field is hard to read). */}
            {draft.existing !== null ? (
              <Form.Item label={t("ext.name")}><Typography.Text code>{draft.name}</Typography.Text> <Tag>{t(`ext.type_${draft.type.toLowerCase()}`)}</Tag></Form.Item>
            ) : (
              <Form.Item label={t("ext.name")} htmlFor="ext-name" extra={t("ext.name_help")}>
                <Input id="ext-name" value={draft.name} maxLength={40} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
              </Form.Item>
            )}
            <Form.Item label={t("ext.display_name")} htmlFor="ext-label">
              <Input id="ext-label" value={draft.displayName} maxLength={100} onChange={(e) => setDraft({ ...draft, displayName: e.target.value })} />
            </Form.Item>
            {draft.existing === null && (
              <Form.Item label={t("ext.type")} htmlFor="ext-type">
                <Select id="ext-type" value={draft.type} onChange={(v: ExtensionAttribute["type"]) => setDraft({ ...draft, type: v })}
                  options={(["STRING", "INTEGER", "BOOLEAN", "DATE"] as const).map((v) => ({ value: v, label: t(`ext.type_${v.toLowerCase()}`) }))} />
              </Form.Item>
            )}
            <Form.Item label={t("ext.description")} htmlFor="ext-desc">
              <Input.TextArea id="ext-desc" rows={2} value={draft.description} maxLength={500} onChange={(e) => setDraft({ ...draft, description: e.target.value })} />
            </Form.Item>
          </Form>
        )}
      </Modal>
    </Card>
  );
}

/** User drawer: the person's values, one field per defined attribute; an empty field removes the value. */
export function ExtensionValuesForm({ values, disabled, saving, onSave, security }: {
  values: Record<string, Value> | null | undefined; disabled: boolean; saving: boolean; onSave: (extensions: Record<string, Value>) => void; security?: boolean;
}) {
  const { t } = useTranslation();
  const list = useAttributes(security);
  const [edit, setEdit] = useState<Record<string, Value>>(() => ({ ...(values ?? {}) }));
  if (!list.data?.length) {
    return <Typography.Paragraph type="secondary">{list.isPending ? "…" : t(security ? "csa.none" : "ext.none")}</Typography.Paragraph>;
  }

  const set = (name: string, v: Value) => setEdit({ ...edit, [name]: v });
  return (
    <>
      <Form layout="vertical" disabled={disabled} onFinish={() => onSave(Object.fromEntries(list.data.map((a): [string, Value] => [a.name, edit[a.name] === "" || edit[a.name] === undefined ? null : (edit[a.name] as Value)])))}>
        {list.data.map((a) => {
          const id = `ext-value-${a.name}`;
          const v = edit[a.name] ?? null;
          return (
            <Form.Item key={a.name} label={a.displayName} htmlFor={id} extra={a.description ?? undefined}>
              {a.type === "STRING" && <Input id={id} maxLength={1000} value={(v as string | null) ?? ""} onChange={(e) => set(a.name, e.target.value)} />}
              {a.type === "INTEGER" && <InputNumber id={id} precision={0} style={{ width: 200 }} value={v as number | null} onChange={(n) => set(a.name, n)} />}
              {a.type === "BOOLEAN" && (
                <Select id={id} allowClear style={{ width: 200 }} value={v === null ? undefined : String(v)} onChange={(s?: string) => set(a.name, s === undefined ? null : s === "true")}
                  options={[{ value: "true", label: t("common.yes") }, { value: "false", label: t("common.no") }]} />
              )}
              {a.type === "DATE" && (
                <Input id={id} type="date" style={{ width: 200 }} value={(v as string | null) ?? ""} onChange={(e) => set(a.name, e.target.value || null)} />
              )}
            </Form.Item>
          );
        })}
        <Button type="primary" htmlType="submit" loading={saving}>{t("common.save")}</Button>
      </Form>
    </>
  );
}


/** Contract 1.41 (docs/00 D108, docs/13 row 9i): the profile fields an application of the organisation gets in its id_token. */
export function OptionalClaimsModal({ app, onClose }: { app: { id: string; name: string; optionalClaims?: string[] } | null; onClose: () => void }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const attributes = useAttributes();
  const [chosen, setChosen] = useState<string[] | null>(null);
  const value = chosen ?? app?.optionalClaims ?? [];
  const save = useMutation({
    mutationFn: () => api(`/admin/v1/applications/${app!.id}/optional-claims`, { method: "PUT", body: { claims: value } }),
    onSuccess: async () => { setChosen(null); onClose(); await qc.invalidateQueries({ queryKey: ["apps"] }); void message.success(t("common.saved")); },
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  const options = [
    ...(["department", "job_title", "employee_id", "office_location"] as const).map((c) => ({ value: c, label: `${t(`claims.${c}`)} (${c})` })),
    ...(attributes.data ?? []).map((a) => ({ value: `ext.${a.name}`, label: `${a.displayName} (bid_ext.${a.name})` })),
  ];
  return (
    <Modal open={app !== null} title={app ? `${t("claims.title")}: ${app.name}` : ""} onCancel={() => { setChosen(null); onClose(); }} okText={t("common.save")}
      cancelText={t("common.cancel")} okButtonProps={{ loading: save.isPending }} onOk={() => save.mutate()} destroyOnClose>
      <Typography.Paragraph type="secondary">{t("claims.help")}</Typography.Paragraph>
      <Select mode="multiple" aria-label={t("claims.title")} style={{ width: "100%" }} value={value} onChange={setChosen} options={options} />
    </Modal>
  );
}

/** User drawer, docs/00 D110: the person's custom security attribute values, read and saved through their own endpoint. */
export function SecurityAttributeValues({ userId, canWrite }: { userId: string; canWrite: boolean }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const values = useQuery({ queryKey: ["user", userId, "security-attributes"], queryFn: () => api<Record<string, Value>>(`/admin/v1/users/${userId}/security-attributes`) });
  const save = useMutation({
    mutationFn: (v: Record<string, Value>) => api(`/admin/v1/users/${userId}/security-attributes`, { method: "PATCH", body: v }),
    onSuccess: async () => { void message.success(t("common.saved")); await qc.invalidateQueries({ queryKey: ["user", userId, "security-attributes"] }); },
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  if (values.isPending) {
    return null;
  }

  return <ExtensionValuesForm security values={values.data} disabled={!canWrite} saving={save.isPending} onSave={(v) => save.mutate(v)} />;
}

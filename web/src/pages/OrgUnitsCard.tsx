import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Form, Input, Modal, Popconfirm, Select, Space, Tree } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type OrgUnit } from "../api/client";

interface Node { key: string; title: React.ReactNode; children: Node[] }

/** Organisational units: create, rename, move, delete (an empty one). */
export function OrgUnitsCard({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const units = useQuery({ queryKey: ["org-units"], queryFn: () => api<OrgUnit[]>("/admin/v1/org-units") });
  const all = units.data ?? [];
  const [name, setName] = useState("");
  const [parent, setParent] = useState<string | null>(null);
  const [edit, setEdit] = useState<OrgUnit | null>(null);
  const call = useMutation({
    mutationFn: (x: { path: string; method: string; body?: unknown }) => api<unknown>(`/admin/v1/org-units${x.path}`, { method: x.method, body: x.body }),
    onSuccess: async () => { setEdit(null); await qc.invalidateQueries({ queryKey: ["org-units"] }); },
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  const tree = (of: string | null): Node[] => all.filter((u) => u.parentId === of).map((u) => ({
    key: u.id,
    title: canWrite ? (
      <Space wrap size={4}>
        <bdi>{u.name}</bdi>
        <Button size="small" type="link" aria-label={`${t("common.edit")}: ${u.name}`} onClick={() => setEdit(u)}>{t("common.edit")}</Button>
      </Space>
    ) : <bdi>{u.name}</bdi>,
    children: tree(u.id),
  }));
  // A unit cannot move under itself or under one of its own children.
  const under = (id: string): string[] => [id, ...all.filter((u) => u.parentId === id).flatMap((u) => under(u.id))];
  const inside = edit ? under(edit.id) : [];

  return (
    <Card title={t("org.units")} loading={units.isPending}>
      <Tree treeData={tree(null)} defaultExpandAll selectable={false} />
      {canWrite && (
        <Space wrap style={{ marginBlockStart: 12 }}>
          <Select aria-label={t("org.parent")} allowClear placeholder={t("org.parent")} style={{ minWidth: 200 }} value={parent ?? undefined} onChange={(v?: string) => setParent(v ?? null)}
            options={all.map((u) => ({ value: u.id, label: u.name }))} />
          <Space.Compact>
            <Input aria-label={t("org.add_unit")} placeholder={t("org.add_unit")} value={name} onChange={(e) => setName(e.target.value)} />
            <Button disabled={!name.trim()} onClick={() => call.mutate({ path: "", method: "POST", body: { name, parentId: parent } }, { onSuccess: () => setName("") })}>{t("common.add")}</Button>
          </Space.Compact>
        </Space>
      )}
      <Modal open={edit !== null} title={t("units_edit.title")} onCancel={() => setEdit(null)} destroyOnClose
        footer={edit && (
          <Space wrap>
            <Popconfirm title={t("units_edit.delete_confirm", { name: edit.name })} onConfirm={() => call.mutate({ path: `/${edit.id}`, method: "DELETE" })} okText={t("common.yes")} cancelText={t("common.no")}>
              <Button danger>{t("common.delete")}</Button>
            </Popconfirm>
            <Button onClick={() => setEdit(null)}>{t("common.cancel")}</Button>
            <Button type="primary" loading={call.isPending} disabled={!edit.name.trim()}
              onClick={() => call.mutate({ path: `/${edit.id}`, method: "PATCH", body: { name: edit.name, parentId: edit.parentId, moveToRoot: edit.parentId === null } })}>{t("common.save")}</Button>
          </Space>
        )}>
        {edit && (
          <Form layout="vertical">
            <Form.Item label={t("groups.name")} htmlFor="unit-name" required><Input id="unit-name" maxLength={200} value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} /></Form.Item>
            <Form.Item label={t("org.parent")} htmlFor="unit-parent">
              <Select id="unit-parent" allowClear placeholder={t("units_edit.top")} value={edit.parentId ?? undefined} onChange={(v?: string) => setEdit({ ...edit, parentId: v ?? null })}
                options={all.filter((u) => !inside.includes(u.id)).map((u) => ({ value: u.id, label: u.name }))} />
            </Form.Item>
          </Form>
        )}
      </Modal>
    </Card>
  );
}

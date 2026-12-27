import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Checkbox, Form, Input, Popconfirm, Radio, Space, Table, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type Group } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";

interface DeletedGroup { id: string; displayName: string; mail: string | null; deletedAt: string; restoreUntil: string }
interface Expiration { covered: boolean; expiresAt: string | null; renewedAt: string | null }

/** Contract 1.25: deleted groups can be brought back for 30 days; hidden when there are none. */
export function DeletedGroupsCard({ prefs }: { prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["groups", "deleted"], queryFn: () => api<DeletedGroup[]>("/admin/v1/groups/deleted") });
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const refresh = () => qc.invalidateQueries({ queryKey: ["groups"] });
  const restore = useMutation({
    mutationFn: (id: string) => api<{ skippedNestings: string[] }>(`/admin/v1/groups/${id}/restore`, { method: "POST" }),
    onSuccess: async (r) => {
      if (r.skippedNestings.length > 0) void message.warning(t("group_life.restored_partly", { count: r.skippedNestings.length }));
      else void message.success(t("group_life.restored"));
      await refresh();
    },
    onError,
  });
  const purge = useMutation({ mutationFn: (id: string) => api<unknown>(`/admin/v1/groups/${id}/permanent`, { method: "DELETE" }), onSuccess: refresh, onError });
  if (!list.data?.length) return null;
  return (
    <Card title={t("group_life.deleted")}>
      <Table<DeletedGroup> rowKey="id" size="small" dataSource={list.data} pagination={{ pageSize: 10, hideOnSinglePage: true }} scroll={{ x: 620 }}
        columns={[
          { title: t("groups.name"), render: (_, g) => <Space direction="vertical" size={0}><bdi>{g.displayName}</bdi>{g.mail && <Typography.Text type="secondary"><bdi>{g.mail}</bdi></Typography.Text>}</Space> },
          { title: t("group_life.restore_until"), dataIndex: "restoreUntil", render: (v: string) => formatDateTime(v, prefs) },
          {
            title: t("common.actions"),
            render: (_, g) => (
              <Space wrap>
                <Button size="small" loading={restore.isPending} onClick={() => restore.mutate(g.id)}>{t("group_life.restore")}</Button>
                <Popconfirm title={t("group_life.purge_confirm", { name: g.displayName })} onConfirm={() => purge.mutate(g.id)} okText={t("common.yes")} cancelText={t("common.no")}>
                  <Button size="small" danger>{t("group_life.purge")}</Button>
                </Popconfirm>
              </Space>
            ),
          },
        ]} />
    </Card>
  );
}

/** Contract 1.28: when the group ends if nobody renews it; nothing when no expiry covers it. */
export function GroupExpiry({ groupId, canWrite, prefs }: { groupId: string; canWrite: boolean; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const at = useQuery({ queryKey: ["group", groupId, "expiration"], queryFn: () => api<Expiration>(`/admin/v1/groups/${groupId}/expiration`) });
  const renew = useMutation({
    mutationFn: () => api<Expiration>(`/admin/v1/groups/${groupId}/renew`, { method: "POST" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["group", groupId, "expiration"] }),
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  if (!at.data?.covered) return null;
  return (
    <Space wrap style={{ marginBlockEnd: 12 }}>
      <Typography.Text>{t("group_life.expires", { at: formatDateTime(at.data.expiresAt, prefs) })}</Typography.Text>
      {canWrite && <Button size="small" loading={renew.isPending} onClick={() => renew.mutate()}>{t("group_life.renew")}</Button>}
    </Space>
  );
}

/** Name, description, visibility and the rule of a dynamic group. */
export function GroupDetailsForm({ group, disabled, saving, onSave }: { group: Group; disabled: boolean; saving: boolean; onSave: (patch: Record<string, string | boolean>) => void }) {
  const { t } = useTranslation();
  const [d, setD] = useState({ displayName: group.displayName, description: group.description ?? "", visibility: group.visibility as string, dynamicRule: group.dynamicRule ?? "", allowGuests: group.allowGuests ?? false });
  const dynamic = group.membership === "DYNAMIC";
  return (
    <Form layout="vertical" disabled={disabled}>
      <Form.Item label={t("groups.name")} htmlFor="gd-name" required><Input id="gd-name" maxLength={256} value={d.displayName} onChange={(e) => setD({ ...d, displayName: e.target.value })} /></Form.Item>
      <Form.Item label={t("groups.description")} htmlFor="gd-description"><Input.TextArea id="gd-description" maxLength={1024} value={d.description} onChange={(e) => setD({ ...d, description: e.target.value })} /></Form.Item>
      <Form.Item label={t("groups.visibility")}>
        <Radio.Group aria-label={t("groups.visibility")} value={d.visibility} onChange={(e) => setD({ ...d, visibility: e.target.value as string })}
          options={["PRIVATE", "PUBLIC"].map((x) => ({ value: x, label: t(`groups.visibility_${x.toLowerCase()}`) }))} />
      </Form.Item>
      {group.allowGuests !== null && (
        <Form.Item><Checkbox checked={d.allowGuests} onChange={(e) => setD({ ...d, allowGuests: e.target.checked })}>{t("groups.allow_guests")}</Checkbox>
          {group.allowGuests && group.guestAccess === false && <div><Typography.Text type="secondary">{t("groups.guests_blocked")}</Typography.Text></div>}</Form.Item>
      )}
      {dynamic && (
        <Form.Item label={t("groups.rule")} htmlFor="gd-rule" extra={t("groups.rule_help")} required>
          <Input.TextArea id="gd-rule" value={d.dynamicRule} onChange={(e) => setD({ ...d, dynamicRule: e.target.value })} />
        </Form.Item>
      )}
      {!disabled && (
        <Button loading={saving} disabled={!d.displayName.trim() || (dynamic && !d.dynamicRule.trim())}
          onClick={() => onSave({ displayName: d.displayName, description: d.description, visibility: d.visibility, ...(dynamic ? { dynamicRule: d.dynamicRule } : {}), ...(group.allowGuests !== null ? { allowGuests: d.allowGuests } : {}) })}>{t("common.save")}</Button>
      )}
    </Form>
  );
}

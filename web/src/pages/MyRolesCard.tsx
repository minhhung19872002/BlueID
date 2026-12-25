import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Form, Input, InputNumber, Modal, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure } from "../api/client";
import { roleName } from "../readable";
import { formatDateTime, type DisplayPrefs } from "../format";

/** docs/00 D102: an eligible admin role of the signed-in person, with its live activation if any. */
interface MyRole { approvalRequired: boolean; requestId: string | null; requestedAt: string | null; eligibilityId: string; role: string; scope: string; orgUnitId: string | null; eligibleUntil: string | null; activationId: string | null; activeUntil: string | null }
interface MyRoles { eligible: MyRole[]; permanent: string[]; settings: { maxHours: number; requireMfa: boolean; requireJustification: boolean } }

/** "My admin roles": activate an eligible role for a few hours (just-in-time), or end it early. Hidden for people with no eligible role. */
export function MyRolesCard({ prefs }: { prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const roles = useQuery({ queryKey: ["me", "roles"], queryFn: () => api<MyRoles>("/me/v1/roles") });
  const [draft, setDraft] = useState<{ id: string; role: string; hours: number; justification: string; approval: boolean } | null>(null);
  const call = useMutation({
    mutationFn: (x: { path: string; body?: unknown }) => api<unknown>(x.path, { method: "POST", body: x.body ?? {} }),
    onSuccess: () => { setDraft(null); void qc.invalidateQueries({ queryKey: ["me"] }); },
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  const data = roles.data;
  if (!data || data.eligible.length === 0) {
    return null;
  }

  return (
    <Card title={t("myroles.title")}>
      <Typography.Paragraph type="secondary">{t("myroles.intro", { hours: data.settings.maxHours })}</Typography.Paragraph>
      <Table<MyRole> rowKey="eligibilityId" dataSource={data.eligible} pagination={false} scroll={{ x: 560 }}
        columns={[
          { title: t("org.role"), dataIndex: "role", render: (v: string) => <Tag>{roleName(t, v)}</Tag> },
          { title: t("myroles.state"), render: (_, r) => r.activationId
            ? <Tag color="green">{t("myroles.active_until", { time: formatDateTime(r.activeUntil, prefs) })}</Tag>
            : r.requestId ? <Tag color="gold">{t("myroles.waiting", { time: formatDateTime(r.requestedAt, prefs) })}</Tag> : <Tag>{t("myroles.eligible")}</Tag> },
          { title: t("common.actions"), render: (_, r) => r.activationId
            ? <Button size="small" onClick={() => call.mutate({ path: `/me/v1/roles/activations/${r.activationId}/deactivate` })}>{t("myroles.deactivate")}</Button>
            : r.requestId ? <Button size="small" onClick={() => call.mutate({ path: `/me/v1/roles/activation-requests/${r.requestId}/withdraw` })}>{t("myroles.withdraw")}</Button>
            : <Button size="small" type="primary" onClick={() => setDraft({ id: r.eligibilityId, role: r.role, hours: Math.min(1, data.settings.maxHours), justification: "", approval: r.approvalRequired })}>{r.approvalRequired ? t("myroles.ask") : t("myroles.activate")}</Button> },
        ]} />
      <Modal open={draft !== null} title={t("myroles.activate_title", { role: draft ? roleName(t, draft.role) : "" })} onCancel={() => setDraft(null)} destroyOnClose
        okText={draft?.approval ? t("myroles.ask") : t("myroles.activate")} cancelText={t("common.cancel")}
        okButtonProps={{ loading: call.isPending, disabled: !draft || ((data.settings.requireJustification || draft.approval) && !draft.justification.trim()) }}
        onOk={() => draft && call.mutate({ path: `/me/v1/roles/${draft.id}/activate`, body: { hours: draft.hours, justification: draft.justification } })}>
        {draft && (
          <Form layout="vertical">
            {draft.approval && <Typography.Paragraph type="secondary">{t("myroles.approval_note")}</Typography.Paragraph>}
            <Form.Item label={t("myroles.hours")} htmlFor="mr-hours">
              <InputNumber id="mr-hours" min={1} max={data.settings.maxHours} value={draft.hours} onChange={(v) => setDraft({ ...draft, hours: v ?? 1 })} />
            </Form.Item>
            <Form.Item label={t("myroles.justification")} htmlFor="mr-why" extra={data.settings.requireMfa ? t("myroles.mfa_note") : undefined}>
              <Input.TextArea id="mr-why" rows={2} maxLength={500} value={draft.justification} onChange={(e) => setDraft({ ...draft, justification: e.target.value })} />
            </Form.Item>
          </Form>
        )}
      </Modal>
    </Card>
  );
}

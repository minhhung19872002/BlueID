import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Form, Input, Modal, Popconfirm, Space, Table, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";

interface ConsentRequest {
  id: string;
  application: string;
  publisher: string | null;
  scopes: string[];
  requestedBy: { userId: string; userPrincipalName: string | null };
  reason: string;
  requestedAt: string;
}

/** Contract 1.33 (docs/00 D73): people who may not consent themselves ask here; hidden when nobody waits. */
export function ConsentRequestsCard({ canWrite, prefs }: { canWrite: boolean; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["consent-requests"], queryFn: () => api<ConsentRequest[]>("/admin/v1/consent-requests?status=PENDING") });
  const [denying, setDenying] = useState<{ request: ConsentRequest; reason: string } | null>(null);
  const decide = useMutation({
    mutationFn: (x: { id: string; reason?: string }) => x.reason === undefined
      ? api<unknown>(`/admin/v1/consent-requests/${x.id}/approve`, { method: "POST" })
      : api<unknown>(`/admin/v1/consent-requests/${x.id}/deny`, { method: "POST", body: { reason: x.reason.trim() || null } }),
    onSuccess: () => setDenying(null),
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
    onSettled: () => Promise.all([qc.invalidateQueries({ queryKey: ["consent-requests"] }), qc.invalidateQueries({ queryKey: ["consents"] })]),
  });
  if (!list.data?.length) return null;
  return (
    <Card title={`${t("consent_requests.title")} (${list.data.length})`}>
      <Typography.Paragraph type="secondary">{t("consent_requests.help")}</Typography.Paragraph>
      <Table<ConsentRequest> rowKey="id" size="small" dataSource={list.data} pagination={{ pageSize: 20, hideOnSinglePage: true }} scroll={{ x: 760 }}
        columns={[
          { title: t("apps.name"), render: (_, r) => <Space direction="vertical" size={0}><bdi>{r.application}</bdi><Typography.Text type="secondary"><bdi>{r.publisher ?? "—"}</bdi></Typography.Text></Space> },
          { title: t("apps.scopes"), render: (_, r) => r.scopes.join(" ") },
          { title: t("consent_requests.who"), render: (_, r) => <bdi>{r.requestedBy.userPrincipalName ?? "—"}</bdi> },
          { title: t("license_requests.reason"), render: (_, r) => <>{r.reason}<div><Typography.Text type="secondary">{formatDateTime(r.requestedAt, prefs)}</Typography.Text></div></> },
          ...(canWrite ? [{
            title: t("common.actions"),
            render: (_: unknown, r: ConsentRequest) => (
              <Space wrap>
                <Popconfirm title={t("consent_requests.approve_confirm", { app: r.application })} onConfirm={() => decide.mutate({ id: r.id })} okText={t("license_requests.approve")} cancelText={t("common.cancel")}>
                  <Button size="small" type="primary">{t("license_requests.approve")}</Button>
                </Popconfirm>
                <Button size="small" danger onClick={() => setDenying({ request: r, reason: "" })}>{t("license_requests.deny")}</Button>
              </Space>
            ),
          }] : []),
        ]} />
      <Modal open={denying !== null} title={t("consent_requests.deny_title", { app: denying?.request.application ?? "" })} onCancel={() => setDenying(null)} destroyOnClose
        okText={t("license_requests.deny")} cancelText={t("common.cancel")} okButtonProps={{ danger: true, loading: decide.isPending }}
        onOk={() => denying && decide.mutate({ id: denying.request.id, reason: denying.reason })}>
        {denying && (
          <Form layout="vertical">
            <Form.Item label={t("license_requests.message_optional")} htmlFor="cr-reason">
              <Input.TextArea id="cr-reason" rows={3} maxLength={500} value={denying.reason} onChange={(e) => setDenying({ ...denying, reason: e.target.value })} />
            </Form.Item>
          </Form>
        )}
      </Modal>
    </Card>
  );
}

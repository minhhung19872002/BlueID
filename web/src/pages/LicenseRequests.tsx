import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Form, Input, Modal, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";

type Status = "PENDING" | "APPROVED" | "DENIED";
interface MyRequest { id: string; sku: string; reason: string; requestedAt: string; status: Status; decidedAt: string | null; decisionMessage: string | null }
interface Mine { requestable: { sku: string; product: string | null }[]; requests: MyRequest[] }
interface AdminRequest extends MyRequest { userId: string; userPrincipalName: string; displayName: string }

const color: Record<Status, string> = { PENDING: "gold", APPROVED: "green", DENIED: "red" };

/** Contract 1.46: licences the person may ask for, and their requests; hidden when there is neither. */
export function MyLicenseRequestsCard({ prefs }: { prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const mine = useQuery({ queryKey: ["me", "license-requests"], queryFn: () => api<Mine>("/me/v1/license-requests") });
  const [asking, setAsking] = useState<{ sku: string; reason: string } | null>(null);
  const ask = useMutation({
    mutationFn: (x: { sku: string; reason: string }) => api<unknown>("/me/v1/license-requests", { method: "POST", body: x }),
    onSuccess: () => { setAsking(null); void qc.invalidateQueries({ queryKey: ["me", "license-requests"] }); },
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  const requestable = mine.data?.requestable ?? [];
  const requests = mine.data?.requests ?? [];
  if (requestable.length === 0 && requests.length === 0) return null;

  return (
    <Card title={t("license_requests.mine")}>
      <Space direction="vertical" style={{ width: "100%" }}>
        {requestable.length > 0 && <Typography.Text type="secondary">{t("license_requests.help")}</Typography.Text>}
        <Space wrap>
          {requestable.map((r) => (
            <Button key={r.sku} onClick={() => setAsking({ sku: r.sku, reason: "" })}>{t("license_requests.ask", { sku: r.product ? `${r.product} (${r.sku})` : r.sku })}</Button>
          ))}
        </Space>
        {requests.length > 0 && (
          <Table<MyRequest> rowKey="id" dataSource={requests} pagination={false} scroll={{ x: 560 }}
            columns={[
              { title: "SKU", dataIndex: "sku", render: (v: string) => <Tag>{v}</Tag> },
              { title: t("license_requests.requested_at"), dataIndex: "requestedAt", render: (v: string) => formatDateTime(v, prefs) },
              { title: t("license_requests.status"), dataIndex: "status", render: (v: Status) => <Tag color={color[v]}>{t(`license_requests.status_${v}`)}</Tag> },
              { title: t("license_requests.message"), dataIndex: "decisionMessage", render: (v: string | null) => v ?? "—" },
            ]} />
        )}
      </Space>
      <Modal open={asking !== null} title={t("license_requests.ask", { sku: asking?.sku ?? "" })} onCancel={() => setAsking(null)} destroyOnClose
        okText={t("license_requests.send")} cancelText={t("common.cancel")} okButtonProps={{ loading: ask.isPending, disabled: !asking?.reason.trim() }}
        onOk={() => asking && ask.mutate(asking)}>
        {asking && (
          <Form layout="vertical">
            <Form.Item label={t("license_requests.reason")} htmlFor="lr-reason">
              <Input.TextArea id="lr-reason" rows={3} maxLength={500} value={asking.reason} onChange={(e) => setAsking({ ...asking, reason: e.target.value })} />
            </Form.Item>
          </Form>
        )}
      </Modal>
    </Card>
  );
}

/** Contract 1.46: waiting requests, under the licences of the organisation; hidden when none waits. */
export function PendingLicenseRequests({ prefs, canWrite }: { prefs: DisplayPrefs; canWrite: boolean }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["license-requests"], queryFn: () => api<AdminRequest[]>("/admin/v1/license-requests?status=PENDING") });
  const [deciding, setDeciding] = useState<{ request: AdminRequest; approve: boolean; text: string } | null>(null);
  const decide = useMutation({
    mutationFn: (x: { request: AdminRequest; approve: boolean; text: string }) =>
      api<unknown>(`/admin/v1/license-requests/${x.request.id}/${x.approve ? "approve" : "deny"}`, { method: "POST", body: { message: x.text } }),
    onSuccess: () => {
      setDeciding(null);
      void qc.invalidateQueries({ queryKey: ["license-requests"] });
      void qc.invalidateQueries({ queryKey: ["subscriptions"] });
    },
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  if (!list.data?.length) return null;

  return (
    <Space direction="vertical" style={{ width: "100%", marginBlockStart: 16 }}>
      <Typography.Title level={4} style={{ margin: 0 }}>{t("license_requests.pending")} ({list.data.length})</Typography.Title>
      <Table<AdminRequest> rowKey="id" dataSource={list.data} pagination={{ pageSize: 20, hideOnSinglePage: true }} scroll={{ x: 680 }}
        columns={[
          { title: t("user.upn"), render: (_, r) => <><div>{r.displayName}</div><Typography.Text type="secondary"><bdi>{r.userPrincipalName}</bdi></Typography.Text></> },
          { title: "SKU", dataIndex: "sku", render: (v: string) => <Tag>{v}</Tag> },
          { title: t("license_requests.reason"), render: (_, r) => <>{r.reason}<div><Typography.Text type="secondary">{formatDateTime(r.requestedAt, prefs)}</Typography.Text></div></> },
          ...(canWrite ? [{
            title: t("common.actions"), render: (_: unknown, r: AdminRequest) => (
              <Space wrap>
                <Button size="small" type="primary" onClick={() => setDeciding({ request: r, approve: true, text: "" })}>{t("license_requests.approve")}</Button>
                <Button size="small" danger onClick={() => setDeciding({ request: r, approve: false, text: "" })}>{t("license_requests.deny")}</Button>
              </Space>
            ),
          }] : []),
        ]} />
      <Modal open={deciding !== null} title={t(deciding?.approve ? "license_requests.approve_title" : "license_requests.deny_title", { name: deciding?.request.displayName ?? "", sku: deciding?.request.sku ?? "" })}
        onCancel={() => setDeciding(null)} destroyOnClose okText={t(deciding?.approve ? "license_requests.approve" : "license_requests.deny")} cancelText={t("common.cancel")}
        okButtonProps={{ loading: decide.isPending, danger: deciding?.approve === false }} onOk={() => deciding && decide.mutate(deciding)}>
        {deciding && (
          <Form layout="vertical">
            <Form.Item label={t("license_requests.message_optional")} htmlFor="lr-message">
              <Input.TextArea id="lr-message" rows={3} maxLength={500} value={deciding.text} onChange={(e) => setDeciding({ ...deciding, text: e.target.value })} />
            </Form.Item>
          </Form>
        )}
      </Modal>
    </Space>
  );
}

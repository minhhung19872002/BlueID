import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, Popconfirm, Space, Switch, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";

export interface SupportRequest {
  id: string;
  userPrincipalName: string | null;
  operatorName: string;
  reason: string;
  minutes: number;
  expiresAt: string;
  status: "PENDING" | "APPROVED" | "DENIED" | "EXPIRED";
  startedAt: string | null;
}

const color = { PENDING: "gold", APPROVED: "green", DENIED: "red", EXPIRED: "default", USED: "blue" } as const;

function RequestsTable({ rows, prefs, actions }: { rows: SupportRequest[]; prefs: DisplayPrefs; actions: (r: SupportRequest) => React.ReactNode }) {
  const { t } = useTranslation();
  return (
    <Table<SupportRequest> rowKey="id" size="small" dataSource={rows} pagination={{ pageSize: 10, hideOnSinglePage: true }} scroll={{ x: 860 }}
      columns={[
        { title: t("support_access.account"), dataIndex: "userPrincipalName", render: (v: string | null) => <bdi>{v ?? "—"}</bdi> },
        { title: t("support_access.operator"), dataIndex: "operatorName", render: (v: string) => <bdi>{v}</bdi> },
        { title: t("support_access.reason"), dataIndex: "reason" },
        { title: t("support_access.minutes"), dataIndex: "minutes" },
        { title: t("support_access.expires"), dataIndex: "expiresAt", render: (v: string) => formatDateTime(v, prefs) },
        { title: t("support_access.status"), render: (_, r) => { const s = r.startedAt ? "USED" : r.status; return <Tag color={color[s]}>{t(`support_access.status_${s}`)}</Tag>; } },
        { title: "", key: "actions", render: (_, r) => actions(r) },
      ]} />
  );
}

/** Contract 1.47 (docs/00 D125): the organisation approves support sessions of platform operators. */
export function SupportAccessCard({ canDecide, prefs }: { canDecide: boolean; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const policy = useQuery({ queryKey: ["policy", "support-access"], queryFn: () => api<{ approvalRequired: boolean }>("/admin/v1/policies/support-access") });
  const requests = useQuery({ queryKey: ["support-requests"], queryFn: () => api<SupportRequest[]>("/admin/v1/policies/support-access/requests") });
  const save = useMutation({
    mutationFn: (approvalRequired: boolean) => api<unknown>("/admin/v1/policies/support-access", { method: "PUT", body: { approvalRequired } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["policy", "support-access"] }),
    onError,
  });
  const decide = useMutation({
    mutationFn: (x: { id: string; approve: boolean }) => api<unknown>(`/admin/v1/policies/support-access/requests/${x.id}/${x.approve ? "approve" : "deny"}`, { method: "POST" }),
    onError,
    onSettled: () => qc.invalidateQueries({ queryKey: ["support-requests"] }),
  });

  return (
    <Card title={t("support_access.title")} loading={policy.isPending}>
      <Space direction="vertical" style={{ width: "100%" }}>
        <Typography.Text type="secondary">{t("support_access.help")}</Typography.Text>
        {policy.isError ? <Alert type="error" message={t("common.load_failed")} /> : (
          <Space>
            <Switch id="support-approval" checked={policy.data?.approvalRequired} disabled={!canDecide} loading={save.isPending} onChange={(v) => save.mutate(v)} />
            <label htmlFor="support-approval">{t("support_access.required")}</label>
          </Space>
        )}
        {!!requests.data?.length && (
          <>
            <Typography.Title level={5}>{t("support_access.requests")}</Typography.Title>
            <RequestsTable rows={requests.data} prefs={prefs} actions={(r) => canDecide && r.status === "PENDING" && (
              <Space>
                <Popconfirm title={t("support_access.approve_confirm", { operator: r.operatorName, account: r.userPrincipalName, minutes: r.minutes })}
                  okText={t("support_access.approve")} cancelText={t("common.cancel")} onConfirm={() => decide.mutate({ id: r.id, approve: true })}>
                  <Button size="small" type="primary">{t("support_access.approve")}</Button>
                </Popconfirm>
                <Button size="small" onClick={() => decide.mutate({ id: r.id, approve: false })}>{t("support_access.deny")}</Button>
              </Space>
            )} />
          </>
        )}
      </Space>
    </Card>
  );
}

/** The operator's side, on the page of the tenant: requests sent, and the approved ones to open. */
export function SentSupportRequests({ tenantId, prefs }: { tenantId: string; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const list = useQuery({ queryKey: ["tenant-support-requests", tenantId], queryFn: () => api<SupportRequest[]>(`/admin/v1/platform/tenants/${tenantId}/support-requests`) });
  const start = useMutation({
    mutationFn: (id: string) => api<{ url: string }>(`/admin/v1/platform/tenants/${tenantId}/support-requests/${id}/start`, { method: "POST" }),
    onSuccess: (r) => { window.location.assign(r.url); },
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  if (!list.data?.length) return null;
  return (
    <div style={{ marginBlockStart: 16 }}>
      <Typography.Title level={5}>{t("support_access.sent_list")}</Typography.Title>
      <RequestsTable rows={list.data} prefs={prefs} actions={(r) => r.status === "APPROVED" && !r.startedAt && (
        <Button size="small" type="primary" loading={start.isPending} onClick={() => start.mutate(r.id)}>{t("support_access.start")}</Button>
      )} />
    </div>
  );
}

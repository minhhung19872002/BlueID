import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Form, Input, Modal, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";
import { RefuseButton } from "./RefuseButton";

/** docs/00 D104: a package the person may ask for, or holds. */
interface MyPackage {
  id: string; name: string; description: string | null; groups: string[]; applications: string[]; approvalRequired: boolean; requireJustification: boolean;
  durationDays: number; assignmentId: string | null; status: string | null; expiresAt: string | null; waitingStep: number | null;
}
interface Approval { assignmentId: string; packageId: string; packageName: string; userId: string; userPrincipalName: string; displayName: string; justification: string | null; requestedAt: string; step: number; firstApprovedBy: string | null; firstNote: string | null }

/** "Request access" (packages) and "Requests to approve"; each part is hidden when empty. */
export function MyAccessPackagesCard({ prefs }: { prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const packages = useQuery({ queryKey: ["me", "access-packages"], queryFn: () => api<MyPackage[]>("/me/v1/access-packages") });
  const approvals = useQuery({ queryKey: ["me", "access-package-approvals"], queryFn: () => api<Approval[]>("/me/v1/access-package-approvals") });
  const [asking, setAsking] = useState<{ pkg: MyPackage; reason: string } | null>(null);
  const call = useMutation({
    mutationFn: (x: { path: string; body?: unknown }) => api<unknown>(x.path, { method: "POST", body: x.body ?? {} }),
    onSuccess: () => { setAsking(null); void qc.invalidateQueries({ queryKey: ["me"] }); },
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });

  // Nothing to show takes no room on the page.
  if (!packages.data?.length && !approvals.data?.length) return null;

  return (
    <>
      <Space direction="vertical" size="large" style={{ width: "100%" }}>
      {(packages.data?.length ?? 0) > 0 && (
        <Card title={t("packages.mine")}>
          <Table<MyPackage> rowKey="id" dataSource={packages.data} pagination={false} scroll={{ x: 680 }}
            columns={[
              { title: t("packages.name"), render: (_, p) => <><div>{p.name}</div>{p.description && <Typography.Text type="secondary">{p.description}</Typography.Text>}</> },
              { title: t("packages.contents"), render: (_, p) => <>{p.groups.map((g) => <Tag key={g}>{g}</Tag>)}{p.applications.map((a) => <Tag key={a} color="blue">{a}</Tag>)}</> },
              { title: t("packages.status"), render: (_, p) => p.status === "DELIVERED"
                ? <Tag color="green">{t("packages.held_until", { time: formatDateTime(p.expiresAt, prefs) })}</Tag>
                : p.status === "PENDING" ? <Tag color="gold">{p.waitingStep === 2 ? t("packages.step_two") : t("packages.status_pending")}</Tag>
                : <Typography.Text type="secondary">{p.approvalRequired ? t("packages.needs_approval", { days: p.durationDays }) : t("packages.days", { days: p.durationDays })}</Typography.Text> },
              { title: t("common.actions"), render: (_, p) => p.assignmentId
                ? <Button size="small" onClick={() => call.mutate({ path: `/me/v1/access-packages/assignments/${p.assignmentId}/end` })}>{p.status === "PENDING" ? t("packages.withdraw") : t("packages.give_up")}</Button>
                : <Button size="small" type="primary" onClick={() => setAsking({ pkg: p, reason: "" })}>{t("packages.request")}</Button> },
            ]} />
        </Card>
      )}
      {(approvals.data?.length ?? 0) > 0 && (
        <Card title={t("packages.to_approve")}>
          <Table<Approval> rowKey="assignmentId" dataSource={approvals.data} pagination={false} scroll={{ x: 680 }}
            columns={[
              { title: t("reviews.person"), render: (_, a) => <><div>{a.displayName}</div><Typography.Text type="secondary"><bdi>{a.userPrincipalName}</bdi></Typography.Text></> },
              { title: t("packages.name"), dataIndex: "packageName" },
              { title: t("packages.reason"), render: (_, a) => <>{a.justification ?? "—"}{a.step === 2 && <div>{t("packages.first_by", { name: a.firstApprovedBy ?? "—" })}{a.firstNote ? `: ${a.firstNote}` : ""}</div>}<div><Typography.Text type="secondary">{formatDateTime(a.requestedAt, prefs)}</Typography.Text></div></> },
              { title: t("reviews.decision"), render: (_, a) => (
                <Space wrap>
                  <Button size="small" type="primary" onClick={() => call.mutate({ path: `/me/v1/access-package-approvals/${a.assignmentId}`, body: { approve: true } })}>{t("reviews.approve")}</Button>
                  <RefuseButton label={t("reviews.deny")} disabled={call.isPending} onRefuse={(note) => call.mutate({ path: `/me/v1/access-package-approvals/${a.assignmentId}`, body: { approve: false, note } })} />
                </Space>
              ) },
            ]} />
        </Card>
      )}
      </Space>
      <Modal open={asking !== null} title={t("packages.request_title", { name: asking?.pkg.name ?? "" })} onCancel={() => setAsking(null)} destroyOnClose
        okText={t("packages.request")} cancelText={t("common.cancel")}
        okButtonProps={{ loading: call.isPending, disabled: !!asking?.pkg.requireJustification && !asking.reason.trim() }}
        onOk={() => asking && call.mutate({ path: `/me/v1/access-packages/${asking.pkg.id}/request`, body: { justification: asking.reason } })}>
        {asking && (
          <Form layout="vertical">
            <Form.Item label={t("packages.reason")} htmlFor="mp-reason" extra={asking.pkg.approvalRequired ? t("packages.request_help") : undefined}>
              <Input.TextArea id="mp-reason" rows={3} maxLength={500} value={asking.reason} onChange={(e) => setAsking({ ...asking, reason: e.target.value })} />
            </Form.Item>
          </Form>
        )}
      </Modal>
    </>
  );
}

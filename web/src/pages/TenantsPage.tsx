import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Input, Modal, Popconfirm, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { api, ApiFailure, type Tenant } from "../api/client";
import { TenantWizard } from "./TenantWizard";

/** Platform operators: every tenant of the service; a customer tenant can be suspended and resumed. */
export function TenantsPage() {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["tenants"], queryFn: () => api<Tenant[]>("/admin/v1/platform/tenants") });
  const [suspending, setSuspending] = useState<Tenant | null>(null);
  const [reason, setReason] = useState("");
  const [wizard, setWizard] = useState(false);
  const call = useMutation({
    mutationFn: (x: { id: string; action: "suspend" | "resume"; reason?: string }) =>
      api<Tenant>(`/admin/v1/platform/tenants/${x.id}/${x.action}`, { method: "POST", body: x.action === "suspend" ? { reason: x.reason || null } : undefined }),
    onSuccess: async (_, x) => {
      void message.success(t(x.action === "suspend" ? "tenants.suspended_done" : "tenants.resumed_done"));
      setSuspending(null);
      setReason("");
      await qc.invalidateQueries({ queryKey: ["tenants"] });
    },
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Space style={{ justifyContent: "space-between", width: "100%" }} wrap>
        <Typography.Title level={2} style={{ margin: 0 }}>{t("tenants.title")}</Typography.Title>
        <Button type="primary" onClick={() => setWizard(true)}>{t("tenants.new")}</Button>
      </Space>
      <TenantWizard open={wizard} onClose={() => setWizard(false)} />
      <Table<Tenant>
        rowKey="id"
        loading={list.isPending}
        dataSource={list.data ?? []}
        pagination={false}
        style={{ overflowX: "auto" }}
        columns={[
          { title: t("tenants.name"), dataIndex: "name", render: (v: string, row: Tenant) => <Link to={`/platform/tenants/${row.id}`}>{v}</Link> },
          { title: t("tenants.slug"), dataIndex: "slug" },
          { title: t("tenants.type"), dataIndex: "type", render: (v: Tenant["type"]) => <Tag>{t(`tenants.type_${v.toLowerCase()}`)}</Tag> },
          {
            title: t("tenants.status"),
            dataIndex: "status",
            render: (v: string) => <Tag color={v === "SUSPENDED" ? "red" : v === "TRIAL" ? "blue" : "green"}>{t(`tenants.status_${v.toLowerCase()}`)}</Tag>,
          },
          { title: t("tenants.domains"), dataIndex: "domains", render: (v: string[]) => v.join(", ") },
          { title: t("tenants.users"), dataIndex: "users" },
          { title: t("tenants.locale"), dataIndex: "defaultLocale" },
          {
            title: "",
            key: "actions",
            render: (_: unknown, row: Tenant) =>
              row.type === "PLATFORM" ? null : row.status === "SUSPENDED" ? (
                <Popconfirm title={t("tenants.resume_confirm")} onConfirm={() => call.mutate({ id: row.id, action: "resume" })} okText={t("common.yes")} cancelText={t("common.no")}>
                  <Button size="small">{t("tenants.resume")}</Button>
                </Popconfirm>
              ) : (
                <Button size="small" danger onClick={() => setSuspending(row)}>{t("tenants.suspend")}</Button>
              ),
          },
        ]}
      />
      <Modal
        open={suspending !== null}
        title={t("tenants.suspend_title", { name: suspending?.name ?? "" })}
        okText={t("tenants.suspend")}
        okButtonProps={{ danger: true, loading: call.isPending }}
        cancelText={t("common.no")}
        onOk={() => suspending && call.mutate({ id: suspending.id, action: "suspend", reason })}
        onCancel={() => { setSuspending(null); setReason(""); }}
      >
        <Typography.Paragraph>{t("tenants.suspend_explain")}</Typography.Paragraph>
        <Input maxLength={200} placeholder={t("tenants.reason")} value={reason} onChange={(e) => setReason(e.target.value)} aria-label={t("tenants.reason")} />
      </Modal>
    </Space>
  );
}

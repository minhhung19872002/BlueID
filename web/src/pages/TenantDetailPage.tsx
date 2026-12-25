import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, Checkbox, Descriptions, Form, Input, InputNumber, Modal, Select, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { Link, useParams } from "react-router-dom";
import {
  api, ApiFailure, download, type DirectoryUser, type Page, type PlatformCatalog, type ProductTenantStatus, type Subscription, type TenantAuditEntry,
  type TenantDetail,
} from "../api/client";
import { formatDateTime, fromDateTimeInput, toDateTimeInput, type DisplayPrefs } from "../format";
import { SentSupportRequests } from "./SupportAccess";

import { ScheduleChangeModal, ScheduledChanges } from "./SubscriptionChanges";

interface SubDraft { sku: string; seats: number; validTo: string | null; isTrial: boolean; existing: boolean }

/** Platform operators: one tenant (docs/00 D37–D41) — domains, people, subscriptions, products, history, support, the end. */
export function TenantDetailPage({ prefs }: { prefs: DisplayPrefs }) {
  const { id = "" } = useParams();
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const detail = useQuery({ queryKey: ["tenant", id], queryFn: () => api<TenantDetail>(`/admin/v1/platform/tenants/${id}`) });
  const products = useQuery({ queryKey: ["tenant-products", id], queryFn: () => api<ProductTenantStatus[]>(`/admin/v1/platform/tenants/${id}/products`) });
  const catalog = useQuery({ queryKey: ["platform-catalog"], queryFn: () => api<PlatformCatalog>("/admin/v1/platform/catalog") });
  const [sub, setSub] = useState<SubDraft | null>(null);
  const [support, setSupport] = useState<{ userId: string | null; reason: string; minutes: number } | null>(null);
  const [people, setPeople] = useState("");
  const [slug, setSlug] = useState<string | null>(null);
  const [deletion, setDeletion] = useState<{ graceDays: number; reason: string; confirmSlug: string } | null>(null);
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const refresh = async () => { await qc.invalidateQueries({ queryKey: ["tenant", id] }); await qc.invalidateQueries({ queryKey: ["tenants"] }); };
  const saveSub = useMutation({
    mutationFn: (s: SubDraft) => api<Subscription>(`/admin/v1/platform/tenants/${id}/subscriptions/${encodeURIComponent(s.sku)}`, {
      method: "PUT", body: { seats: s.seats, validTo: s.validTo, isTrial: s.isTrial },
    }),
    onSuccess: async () => { void message.success(t("guests.saved")); setSub(null); await refresh(); },
    onError,
  });
  const [changing, setChanging] = useState<Subscription | null>(null);
  const cancelChange = useMutation({
    mutationFn: (changeId: string) => api(`/admin/v1/platform/tenants/${id}/subscription-changes/${changeId}`, { method: "DELETE" }),
    onSuccess: refresh,
    onError,
  });
  const found = useQuery({
    queryKey: ["tenant-people", id, people],
    // The operator looks people up through the platform's directory view of this tenant (the export carries everyone).
    queryFn: () => api<Page<DirectoryUser>>(`/admin/v1/platform/tenants/${id}/users?search=${encodeURIComponent(people)}`),
    enabled: support !== null && people.length > 1,
  });
  const startSupport = useMutation({
    mutationFn: (s: { userId: string; reason: string; minutes: number }) =>
      api<{ url: string | null }>(`/admin/v1/platform/tenants/${id}/support-sessions`, { method: "POST", body: s }),
    // Same browser, same operator: the ticket opens the session here (docs/00 D41).
    // Contract 1.47: no url = the organisation decides first (docs/00 D125).
    onSuccess: async (r) => {
      if (r.url) { window.location.assign(r.url); return; }
      setSupport(null);
      void message.success(t("support_access.sent"));
      await qc.invalidateQueries({ queryKey: ["tenant-support-requests", id] });
    },
    onError,
  });
  const rename = useMutation({
    mutationFn: (x: string) => api<TenantDetail>(`/admin/v1/platform/tenants/${id}/slug`, { method: "PUT", body: { slug: x } }),
    onSuccess: async () => { setSlug(null); await refresh(); void message.success(t("tenants.slug_changed")); },
    onError,
  });
  const schedule = useMutation({
    mutationFn: (x: { graceDays: number; reason: string; confirmSlug: string }) => api<TenantDetail>(`/admin/v1/platform/tenants/${id}/deletion`, { method: "POST", body: x }),
    onSuccess: async () => { setDeletion(null); await refresh(); },
    onError,
  });
  const cancelDeletion = useMutation({
    mutationFn: () => api<TenantDetail>(`/admin/v1/platform/tenants/${id}/deletion`, { method: "DELETE" }),
    onSuccess: refresh,
    onError,
  });

  if (!detail.data) {
    return detail.isError ? <Alert type="error" message={t("common.load_failed")} /> : <Card loading />;
  }

  const d = detail.data;
  // The rule of the server (contract 1.80): the name is the first part of an address.
  const slugOk = /^(?!.*--)[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$/.test(slug ?? "");
  const auditColumns = [
    { title: t("tenants.when"), dataIndex: "at", render: (v: string) => formatDateTime(v, prefs) },
    { title: t("tenants.action"), dataIndex: "action", render: (v: string) => <Typography.Text code>{v}</Typography.Text> },
    { title: t("tenants.actor"), dataIndex: "actor", render: (v: string | null) => v ?? "—" },
    { title: t("tenants.detail"), dataIndex: "detail", render: (v: string | null) => <Typography.Text type="secondary" ellipsis style={{ maxWidth: 360 }}>{v ?? ""}</Typography.Text> },
  ];
  const customer = d.tenant.type !== "PLATFORM";

  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Link to="/platform/tenants">← {t("tenants.title")}</Link>
      <Typography.Title level={2}>{d.tenant.name}</Typography.Title>
      {d.deletionScheduledFor && (
        <Alert type="error" showIcon message={t("tenants.deletion_banner", { when: formatDateTime(d.deletionScheduledFor, prefs) })}
          action={<Button size="small" onClick={() => cancelDeletion.mutate()} loading={cancelDeletion.isPending}>{t("tenants.cancel_deletion")}</Button>} />
      )}
      {d.subscriptions.some((s) => s.expiresSoon) && <Alert type="warning" showIcon message={t("tenants.expiring_banner")} />}

      <Card title={t("tenants.overview")}>
        <Descriptions size="small" column={{ xs: 1, md: 2 }}>
          <Descriptions.Item label={t("tenants.slug")}>
            <Space size="small" wrap>
              {d.tenant.slug}
              <Button size="small" onClick={() => setSlug(d.tenant.slug)}>{t("tenants.slug_change")}</Button>
              {!!d.formerSlugs?.length && <Typography.Text type="secondary">{t("tenants.slug_former", { names: d.formerSlugs.join(", ") })}</Typography.Text>}
            </Space>
          </Descriptions.Item>
          <Descriptions.Item label={t("tenants.status")}><Tag color={d.tenant.status === "SUSPENDED" ? "red" : "green"}>{t(`tenants.status_${d.tenant.status.toLowerCase()}`)}</Tag></Descriptions.Item>
          <Descriptions.Item label={t("tenants.data_region")}>{d.tenant.dataRegion}</Descriptions.Item>
          <Descriptions.Item label={t("tenants.locale")}>{d.tenant.defaultLocale} · {d.tenant.defaultTimeZone}</Descriptions.Item>
          <Descriptions.Item label={t("tenants.members")}>{d.users.members}</Descriptions.Item>
          <Descriptions.Item label={t("tenants.guests")}>{d.users.guests}</Descriptions.Item>
          <Descriptions.Item label={t("tenants.disabled")}>{d.users.disabled}</Descriptions.Item>
        </Descriptions>
      </Card>

      <Card title={t("tenants.domains")}>
        <Table rowKey="domain" size="small" pagination={false} style={{ overflowX: "auto" }} dataSource={d.domains} columns={[
          { title: t("tenants.domain"), dataIndex: "domain", render: (v: string, r) => <>{v} {r.isDefault && <Tag>{t("tenants.default")}</Tag>}</> },
          { title: t("tenants.status"), dataIndex: "verified", render: (v: boolean) => <Tag color={v ? "green" : "orange"}>{v ? t("tenants.verified") : t("tenants.txt_pending")}</Tag> },
          { title: t("tenants.txt_value"), key: "txt", render: (_: unknown, r) => r.verified ? null : <Typography.Text code copyable>{r.txtValue}</Typography.Text> },
        ]} />
      </Card>

      <Card title={t("tenants.subscriptions")} extra={<Button onClick={() => setSub({ sku: "", seats: 10, validTo: null, isTrial: false, existing: false })}>{t("tenants.add_subscription")}</Button>}>
        {!customer && (
          <Alert type="info" showIcon style={{ marginBottom: 16 }} message={t("tenants.own_assign")}
            description={<Space wrap><Link to="/admin/users">{t("tenants.own_assign_users")}</Link><Link to="/admin/organisation">{t("tenants.own_assign_roles")}</Link></Space>} />
        )}
        <Table<Subscription> rowKey="sku" size="small" pagination={false} style={{ overflowX: "auto" }} dataSource={d.subscriptions} columns={[
          { title: "SKU", dataIndex: "sku", render: (v: string, r) => <>{v} {r.isTrial && <Tag color="blue">{t("tenants.trial")}</Tag>}</> },
          { title: t("tenants.seats"), key: "seats", render: (_: unknown, r) => `${r.used} / ${r.seats}` },
          { title: t("tenants.valid_to"), dataIndex: "validTo", render: (v: string | null, r) => <>{v ? formatDateTime(v, prefs) : t("tenants.no_end")} {r.expiresSoon && <Tag color="orange">{t("tenants.expires_soon")}</Tag>}</> },
          { title: t("tenants.status"), dataIndex: "status", render: (v: string) => <Tag color={v === "ACTIVE" ? "green" : "red"}>{t(`org.status_${v.toLowerCase()}`)}</Tag> },
          {
            title: t("sub_changes.column"), key: "changes",
            render: (_: unknown, r) => <ScheduledChanges subscription={r} prefs={prefs} cancelling={cancelChange.isPending} onCancel={(c) => cancelChange.mutate(c)} />,
          },
          {
            title: "", key: "edit",
            render: (_: unknown, r) => (
              <Space wrap>
                <Button size="small" onClick={() => setSub({ sku: r.sku, seats: r.seats, validTo: r.validTo, isTrial: !!r.isTrial, existing: true })}>{t("tenants.edit_renew")}</Button>
                <Button size="small" onClick={() => setChanging(r)}>{t("sub_changes.schedule")}</Button>
              </Space>
            ),
          },
        ]} />
      </Card>

      <Card title={t("tenants.products")} loading={products.isPending}>
        <Table<ProductTenantStatus> rowKey="resource" size="small" pagination={false} style={{ overflowX: "auto" }} dataSource={products.data ?? []} columns={[
          { title: t("tenants.product"), dataIndex: "name" },
          {
            title: t("tenants.status"), key: "state",
            render: (_: unknown, p) => p.state === "not_reported" ? <Tag>{t("tenants.not_reported")}</Tag>
              : <Tag color={p.provisioned ? "green" : "default"}>{p.provisioned ? t("tenants.provisioned") : t("tenants.not_provisioned")}</Tag>,
          },
          { title: t("tenants.active_users"), dataIndex: "activeUsers", render: (v: number | null) => v ?? "—" },
          { title: t("tenants.storage"), dataIndex: "storageBytes", render: (v: number | null) => v === null ? "—" : `${(v / 1024 / 1024).toFixed(1)} MB` },
        ]} />
      </Card>

      <Card title={t("tenants.suspension_history")}>
        <Table<TenantAuditEntry> rowKey={(r) => r.at + r.action} size="small" pagination={false} style={{ overflowX: "auto" }} dataSource={d.suspensions} columns={auditColumns} />
      </Card>

      <Card title={t("tenants.audit")}>
        <Table<TenantAuditEntry> rowKey={(r) => r.at + r.action + (r.actor ?? "")} size="small" pagination={{ pageSize: 10 }} style={{ overflowX: "auto" }} dataSource={d.audit} columns={auditColumns} />
      </Card>

      {customer && (
        <Card title={t("tenants.support_and_end")}>
          <Space wrap>
            <Button onClick={() => { setPeople(""); setSupport({ userId: null, reason: "", minutes: 30 }); }}>{t("tenants.support")}</Button>
            <Button onClick={() => void download(`/admin/v1/platform/tenants/${id}/export`, `blueid-tenant-${d.tenant.slug}.json`).catch(onError)}>{t("tenants.export")}</Button>
            {!d.deletionScheduledFor && <Button danger onClick={() => setDeletion({ graceDays: 30, reason: "", confirmSlug: "" })}>{t("tenants.delete")}</Button>}
          </Space>
          <SentSupportRequests tenantId={id} prefs={prefs} />
        </Card>
      )}

      <Modal open={sub !== null} title={sub?.existing ? t("tenants.edit_renew") : t("tenants.add_subscription")} okText={t("common.save")} cancelText={t("common.cancel")}
        okButtonProps={{ loading: saveSub.isPending, disabled: !sub?.sku || (sub.isTrial && !sub.validTo) }} onOk={() => sub && saveSub.mutate(sub)} onCancel={() => setSub(null)} destroyOnHidden>
        {sub && (
          <Form layout="vertical">
            <Form.Item label="SKU" htmlFor="sub-sku">
              <Select id="sub-sku" disabled={sub.existing} value={sub.sku || undefined} onChange={(v: string) => setSub({ ...sub, sku: v })}
                options={(catalog.data?.skus ?? []).map((s) => ({ value: s.sku, label: `${s.sku} — ${s.product}` }))} />
            </Form.Item>
            <Form.Item label={t("tenants.seats")} htmlFor="sub-seats"><InputNumber id="sub-seats" min={0} max={1000000} value={sub.seats} onChange={(v) => setSub({ ...sub, seats: v ?? 0 })} /></Form.Item>
            <Form.Item label={t("tenants.valid_to")} htmlFor="sub-to" extra={`${sub.isTrial ? t("tenants.trial_needs_end") : t("tenants.empty_no_end")} ${t("common.in_time_zone", { zone: prefs.timeZone })}`}>
              <Input id="sub-to" type="datetime-local" style={{ maxWidth: 260 }} value={sub.validTo ? toDateTimeInput(sub.validTo, prefs.timeZone) : ""}
                onChange={(e) => setSub({ ...sub, validTo: e.target.value ? fromDateTimeInput(e.target.value, prefs.timeZone) : null })} />
            </Form.Item>
            <Checkbox checked={sub.isTrial} onChange={(e) => setSub({ ...sub, isTrial: e.target.checked })}>{t("tenants.trial")}</Checkbox>
          </Form>
        )}
      </Modal>

      {changing && <ScheduleChangeModal prefs={prefs} tenantId={id!} subscription={changing} catalog={catalog.data} onClose={() => setChanging(null)}
        onSaved={async () => { setChanging(null); await refresh(); }} />}

      <Modal open={support !== null} title={t("tenants.support")} okText={t("tenants.support_start")} cancelText={t("common.cancel")}
        okButtonProps={{ loading: startSupport.isPending, disabled: !support?.userId || (support?.reason.trim().length ?? 0) < 10 }}
        onOk={() => support?.userId && startSupport.mutate({ userId: support.userId, reason: support.reason, minutes: support.minutes })} onCancel={() => setSupport(null)} destroyOnHidden>
        {support && (
          <Form layout="vertical">
            <Typography.Paragraph type="secondary">{t("tenants.support_explain")}</Typography.Paragraph>
            <Form.Item label={t("tenants.support_person")} htmlFor="sup-person">
              <Select id="sup-person" showSearch filterOption={false} onSearch={setPeople} value={support.userId ?? undefined} onChange={(v: string) => setSupport({ ...support, userId: v })}
                loading={found.isFetching} options={(found.data?.items ?? []).map((u) => ({ value: u.id, label: `${u.displayName} — ${u.userPrincipalName}` }))} />
            </Form.Item>
            <Form.Item label={t("tenants.reason")} htmlFor="sup-reason" required extra={t("tenants.support_reason_help")}>
              <Input.TextArea id="sup-reason" rows={2} maxLength={500} value={support.reason} onChange={(e) => setSupport({ ...support, reason: e.target.value })} />
            </Form.Item>
            <Form.Item label={t("tenants.support_minutes")} htmlFor="sup-min"><InputNumber id="sup-min" min={5} max={120} value={support.minutes} onChange={(v) => setSupport({ ...support, minutes: v ?? 30 })} /></Form.Item>
          </Form>
        )}
      </Modal>

      <Modal open={slug !== null} title={t("tenants.slug_change_title")} okText={t("common.save")} cancelText={t("common.cancel")}
        okButtonProps={{ loading: rename.isPending, disabled: !slugOk || slug === d.tenant.slug }}
        onOk={() => slug && rename.mutate(slug)} onCancel={() => setSlug(null)} destroyOnHidden>
        {slug !== null && (
          <Form layout="vertical">
            <Alert type="warning" showIcon message={t("tenants.slug_warning")} style={{ marginBottom: 16 }} />
            <Form.Item label={t("tenants.slug")} htmlFor="new-slug" required validateStatus={slug && !slugOk ? "error" : undefined} extra={t("tenants.slug_rule")}>
              <Input id="new-slug" maxLength={50} value={slug} onChange={(e) => setSlug(e.target.value.toLowerCase())} />
            </Form.Item>
          </Form>
        )}
      </Modal>

      <Modal open={deletion !== null} title={t("tenants.delete")} okText={t("tenants.delete_schedule")} cancelText={t("common.cancel")}
        okButtonProps={{ danger: true, loading: schedule.isPending, disabled: deletion?.confirmSlug !== d.tenant.slug || (deletion?.reason.trim().length ?? 0) < 5 }}
        onOk={() => deletion && schedule.mutate(deletion)} onCancel={() => setDeletion(null)} destroyOnHidden>
        {deletion && (
          <Form layout="vertical">
            <Alert type="warning" showIcon message={t("tenants.delete_explain")} style={{ marginBottom: 16 }} />
            <Form.Item label={t("tenants.grace_days")} htmlFor="del-days"><InputNumber id="del-days" min={7} max={90} value={deletion.graceDays} onChange={(v) => setDeletion({ ...deletion, graceDays: v ?? 30 })} /></Form.Item>
            <Form.Item label={t("tenants.reason")} htmlFor="del-reason" required><Input id="del-reason" maxLength={500} value={deletion.reason} onChange={(e) => setDeletion({ ...deletion, reason: e.target.value })} /></Form.Item>
            <Form.Item label={t("tenants.confirm_slug", { slug: d.tenant.slug })} htmlFor="del-slug" required>
              <Input id="del-slug" value={deletion.confirmSlug} onChange={(e) => setDeletion({ ...deletion, confirmSlug: e.target.value })} />
            </Form.Item>
          </Form>
        )}
      </Modal>

    </Space>
  );
}

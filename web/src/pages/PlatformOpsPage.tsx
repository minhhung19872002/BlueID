import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Alert, App, Button, Card, Descriptions, Form, Input, Modal, Popconfirm, Select, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type Me } from "../api/client";
import { formatDateTime, formatGigabytes, type DisplayPrefs } from "../format";
import { CatalogReviewsCard } from "./AppCatalog";
import { brokenRows, type AuditHealth, type BackgroundHealth, type BackgroundJob, type BackupHealth, type DiskHealth } from "./PlatformAlerts";

interface Resource { id: string; identifier: string; name: string; owner: string; eventEndpoint: string | null; eventsEnabled: boolean; clients: number }
interface Health { resourceId: string; identifier: string; name: string; pending: number; failed: number; deliveredLastHour: number; oldestPendingAt: string | null; lastError: string | null; state: "IDLE" | "OK" | "FAILING"; lastDeliveredAt: string | null }
interface MailHealth { state: "IDLE" | "OK" | "FAILING"; pending: number; failed: number; sent: number; returned: number; lastSentAt: string | null; oldestPendingAt: string | null; lastError: string | null }
/** docs/05 9: which product may call which on a user's behalf (Token Exchange), with which scopes of the callee. */
interface Rule { id: string; from: string; to: string; scopes: string[]; updatedAt: string }
interface Key { kid: string; algorithm: string; status: string; createdAt: string; activatedAt: string | null; retireAt: string | null; canBecomeActive: boolean }

/** PROMPT 6.8 platform administration: products, health of event delivery, signing keys. */
export function PlatformOpsPage({ me, prefs }: { me: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const resources = useQuery({ queryKey: ["platform", "resources"], queryFn: () => api<Resource[]>("/admin/v1/platform/resources") });
  const health = useQuery({ queryKey: ["platform", "health"], queryFn: () => api<Health[]>("/admin/v1/platform/event-health"), refetchInterval: 30_000 });
  const work = useQuery({ queryKey: ["platform", "background"], queryFn: () => api<BackgroundHealth>("/admin/v1/platform/background-health"), refetchInterval: 30_000 });
  const backup = useQuery({ queryKey: ["platform", "backup"], queryFn: () => api<BackupHealth>("/admin/v1/platform/backup-health") });
  const disk = useQuery({ queryKey: ["platform", "disk"], queryFn: () => api<DiskHealth>("/admin/v1/platform/disk-health"), refetchInterval: 30_000 });
  const mail = useQuery({ queryKey: ["platform", "mail"], queryFn: () => api<MailHealth>("/admin/v1/platform/mail-health"), refetchInterval: 30_000 });
  const keys = useQuery({ queryKey: ["platform", "keys"], queryFn: () => api<Key[]>("/admin/v1/platform/signing-keys") });
  const rotate = useMutation({
    mutationFn: (alg: string) => api<Key[]>(`/admin/v1/platform/signing-keys/${alg}/rotate`, { method: "POST" }),
    onSuccess: async () => { void message.success(t("platform.rotated")); await qc.invalidateQueries({ queryKey: ["platform", "keys"] }); },
    onError: (e) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  const audit = useQuery({ queryKey: ["platform", "audit"], queryFn: () => api<AuditHealth>("/admin/v1/platform/audit-health") });
  const acknowledge = useMutation({
    mutationFn: (rows: number[]) => api<AuditHealth>("/admin/v1/platform/audit-health/acknowledge", { method: "POST", body: { rows } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["platform", "audit"] }),
    onError: (e) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  const canRotate = me.permissions.includes("platform.keys.write");
  const canRules = me.permissions.includes("platform.apps.write");
  const rules = useQuery({ queryKey: ["platform", "exchange-rules"], queryFn: () => api<Rule[]>("/admin/v1/platform/exchange-rules"), enabled: canRules });
  const [rule, setRule] = useState<{ from: string; to: string; scopes: string } | null>(null);
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const saveRule = useMutation({
    mutationFn: (r: { from: string; to: string; scopes: string }) => api<Rule>("/admin/v1/platform/exchange-rules", {
      method: "PUT", body: { from: r.from, to: r.to, scopes: r.scopes.split(/\s+/).filter(Boolean) },
    }),
    onSuccess: async () => { setRule(null); await qc.invalidateQueries({ queryKey: ["platform", "exchange-rules"] }); },
    onError,
  });
  const removeRule = useMutation({
    mutationFn: (id: string) => api(`/admin/v1/platform/exchange-rules/${id}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["platform", "exchange-rules"] }),
    onError,
  });
  const products = (resources.data ?? []).map((r) => ({ value: r.identifier, label: `${r.name} — ${r.identifier}` }));
  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("platform.title")}</Typography.Title>
      <Card title={t("platform.health")}>
        <Table<Health> rowKey="resourceId" dataSource={health.data ?? []} loading={health.isPending} pagination={false} size="small" style={{ overflowX: "auto" }}
          columns={[
            { title: t("platform.product"), render: (_, h) => <Space direction="vertical" size={0}><bdi>{h.name}</bdi><Typography.Text type="secondary">{h.identifier}</Typography.Text></Space> },
            { title: t("guests.state"), render: (_, h) => <Tag color={h.state === "FAILING" ? "red" : h.state === "OK" ? "green" : "default"}>{t(`platform.state_${h.state}`)}</Tag> },
            { title: t("platform.pending"), render: (_, h) => <Tag color={h.pending > 0 ? "orange" : "green"}>{h.pending}</Tag> },
            { title: t("platform.failed"), render: (_, h) => <Tag color={h.failed > 0 ? "red" : "green"}>{h.failed}</Tag> },
            { title: t("platform.delivered_hour"), dataIndex: "deliveredLastHour" },
            { title: t("platform.last_delivered"), dataIndex: "lastDeliveredAt", render: (v: string | null) => (v ? formatDateTime(v, prefs) : "—") },
            { title: t("platform.oldest"), dataIndex: "oldestPendingAt", render: (v: string | null) => (v ? formatDateTime(v, prefs) : "—") },
            { title: t("platform.last_error"), dataIndex: "lastError", render: (v: string | null) => <Typography.Text type="secondary" ellipsis style={{ maxWidth: 240 }}>{v ?? "—"}</Typography.Text> },
          ]} />
      </Card>
      <Card title={t("platform.mail")} loading={mail.isPending}>
        {mail.data && (
          <Space direction="vertical" style={{ width: "100%" }}>
            <Alert showIcon type={mail.data.state === "FAILING" ? "error" : mail.data.state === "OK" ? "success" : "info"} message={t(`platform.mail_${mail.data.state}`)}
              description={mail.data.state === "FAILING" ? t("platform.mail_help") : undefined} />
            <Descriptions size="small" column={{ xs: 1, md: 2 }} items={[
              { key: "sent", label: t("platform.mail_sent"), children: mail.data.sent },
              { key: "failed", label: t("platform.mail_failed"), children: mail.data.failed },
              { key: "returned", label: t("platform.mail_returned"), children: mail.data.returned },
              { key: "pending", label: t("platform.pending"), children: mail.data.pending },
              { key: "last", label: t("platform.mail_last"), children: mail.data.lastSentAt ? formatDateTime(mail.data.lastSentAt, prefs) : "—" },
              { key: "error", label: t("platform.last_error"), children: <span style={{ overflowWrap: "anywhere" }}>{mail.data.lastError ?? "—"}</span> },
            ]} />
          </Space>
        )}
      </Card>
      <Card title={t("platform.work")} loading={work.isPending}>
        {work.data && (
          <Space direction="vertical" style={{ width: "100%" }}>
            <Alert showIcon type={work.data.state === "OK" ? "success" : "error"} message={t(`platform.work_${work.data.state}`)}
              description={work.data.state === "OK" ? undefined : t(`platform.work_help_${work.data.state}`)} />
            <Table<BackgroundJob> rowKey="name" dataSource={work.data.jobs} pagination={false} size="small" style={{ overflowX: "auto" }}
              columns={[
                { title: t("platform.job"), render: (_, j) => t(`platform.job_${j.name}`) },
                { title: t("guests.state"), render: (_, j) => <Tag color={j.late ? "red" : "green"}>{t(j.late ? "platform.job_late" : "platform.job_ok")}</Tag> },
                { title: t("platform.job_last_ok"), dataIndex: "lastOkAt", render: (v: string | null) => (v ? formatDateTime(v, prefs) : "—") },
                { title: t("platform.last_error"), render: (_, j) => (j.lastErrorAt ? `${formatDateTime(j.lastErrorAt, prefs)} — ${j.lastError}` : "—") },
              ]} />
          </Space>
        )}
      </Card>
      <Card title={t("platform.backup")} loading={backup.isPending}>
        {backup.data && (
          <Space direction="vertical" style={{ width: "100%" }}>
            <Alert showIcon type={backup.data.state === "OK" ? "success" : backup.data.state === "OFF" ? "info" : "error"} message={t(`platform.backup_${backup.data.state}`)}
              description={backup.data.state === "NONE" || backup.data.state === "LATE" ? t("platform.backup_help", { hours: backup.data.lateAfterHours }) : undefined} />
            {backup.data.offsiteState !== "OFF" && (
              <Alert showIcon type={{ OK: "success", NONE: "warning", LATE: "error" }[backup.data.offsiteState] as "success" | "warning" | "error"} message={t(`platform.offsite_${backup.data.offsiteState}`)}
                description={backup.data.offsiteState === "OK" ? undefined : t("platform.offsite_help")} />
            )}
            <Descriptions size="small" column={1} items={[
              { key: "last", label: t("platform.backup_last"), children: backup.data.lastBackupAt ? formatDateTime(backup.data.lastBackupAt, prefs) : "—" },
              { key: "offsite", label: t("platform.offsite_last"), children: backup.data.lastOffsiteAt ? formatDateTime(backup.data.lastOffsiteAt, prefs) : "—" },
            ]} />
          </Space>
        )}
      </Card>
      <Card title={t("platform.disk")} loading={disk.isPending}>
        {disk.data && (
          <Space direction="vertical" style={{ width: "100%" }}>
            <Alert showIcon type={disk.data.state === "OK" ? "success" : disk.data.state === "LOW" ? "error" : "info"}
              message={t(`platform.disk_${disk.data.state}`, { free: formatGigabytes(disk.data.freeBytes, prefs), total: formatGigabytes(disk.data.totalBytes, prefs) })}
              description={disk.data.state === "LOW" ? t("platform.disk_help") : undefined} />
            <Descriptions size="small" items={[{ key: "free", label: t("platform.disk_free"), children: `${formatGigabytes(disk.data.freeBytes, prefs)} / ${formatGigabytes(disk.data.totalBytes, prefs)}` }]} />
          </Space>
        )}
      </Card>
      <Card title={t("platform.audit_chain")} loading={audit.isPending}>
        {audit.data && (
          <Space direction="vertical" style={{ width: "100%" }}>
            <Alert showIcon type={audit.data.state === "OK" ? "success" : audit.data.state === "BROKEN" ? "error" : "info"}
              message={t(`platform.audit_${audit.data.state}`, { rows: brokenRows(audit.data) })} description={audit.data.state === "BROKEN" ? t("platform.audit_help") : undefined} />
            {audit.data.state === "BROKEN" && canRotate && (
              <Popconfirm title={t("platform.audit_ack_confirm")} onConfirm={() => acknowledge.mutate(audit.data.broken)}>
                <Button loading={acknowledge.isPending}>{t("platform.audit_ack")}</Button>
              </Popconfirm>
            )}
            <Descriptions size="small" items={[
              { key: "at", label: t("platform.audit_checked"), children: formatDateTime(audit.data.checkedAt, prefs) },
              { key: "rows", label: t("platform.audit_rows"), children: new Intl.NumberFormat(prefs.locale).format(audit.data.rows) },
            ]} />
          </Space>
        )}
      </Card>
      <Card title={t("platform.keys")}>
        <Table<Key> rowKey="kid" dataSource={keys.data ?? []} loading={keys.isPending} pagination={false} size="small" style={{ overflowX: "auto" }}
          columns={[
            { title: "kid", dataIndex: "kid", render: (v: string) => <Typography.Text code>{v}</Typography.Text> },
            { title: t("platform.algorithm"), dataIndex: "algorithm" },
            { title: t("guests.state"), dataIndex: "status", render: (v: string) => <Tag color={v === "ACTIVE" ? "green" : v === "NEXT" ? "blue" : "default"}>{t(`platform.key_${v.toLowerCase()}`)}</Tag> },
            { title: t("platform.created"), dataIndex: "createdAt", render: (v: string) => formatDateTime(v, prefs) },
            {
              title: t("common.actions"),
              render: (_, k) => k.status === "NEXT" && canRotate && (
                <Button size="small" disabled={!k.canBecomeActive} onClick={() => rotate.mutate(k.algorithm)} title={k.canBecomeActive ? undefined : t("platform.wait_48h")}>
                  {t("platform.rotate")}
                </Button>
              ),
            },
          ]} />
      </Card>
      <Card title={t("platform.resources")}>
        <Table<Resource> rowKey="id" dataSource={resources.data ?? []} loading={resources.isPending} pagination={false} size="small" style={{ overflowX: "auto" }}
          columns={[
            { title: t("platform.product"), render: (_, r) => <Space direction="vertical" size={0}><bdi>{r.name}</bdi><Typography.Text type="secondary">{r.identifier}</Typography.Text></Space> },
            { title: t("platform.owner"), dataIndex: "owner", render: (v: string) => <bdi>{v}</bdi> },
            { title: t("platform.events"), render: (_, r) => (r.eventsEnabled ? <Typography.Text type="secondary">{r.eventEndpoint ?? t("platform.poll_only")}</Typography.Text> : "—") },
            { title: t("platform.clients"), dataIndex: "clients" },
          ]} />
      </Card>
      {canRules && <CatalogReviewsCard prefs={prefs} />}
      {canRules && (
        <Card title={t("platform.exchange_rules")} extra={<Button onClick={() => setRule({ from: "", to: "", scopes: "" })}>{t("platform.exchange_add")}</Button>}>
          <Typography.Paragraph type="secondary">{t("platform.exchange_help")}</Typography.Paragraph>
          <Table<Rule> rowKey="id" dataSource={rules.data ?? []} loading={rules.isPending} pagination={false} size="small" style={{ overflowX: "auto" }}
            columns={[
              { title: t("platform.exchange_from"), dataIndex: "from", render: (v: string) => <Typography.Text code>{v}</Typography.Text> },
              { title: t("platform.exchange_to"), dataIndex: "to", render: (v: string) => <Typography.Text code>{v}</Typography.Text> },
              { title: t("platform.exchange_scopes"), dataIndex: "scopes", render: (v: string[]) => v.map((x) => <Tag key={x}>{x}</Tag>) },
              { title: t("platform.updated"), dataIndex: "updatedAt", render: (v: string) => formatDateTime(v, prefs) },
              {
                title: "", key: "x",
                render: (_, r) => (
                  <Space>
                    <Button size="small" onClick={() => setRule({ from: r.from, to: r.to, scopes: r.scopes.join(" ") })}>{t("platform.exchange_edit")}</Button>
                    <Popconfirm title={t("platform.exchange_remove_confirm")} onConfirm={() => removeRule.mutate(r.id)} okText={t("common.yes")} cancelText={t("common.no")}>
                      <Button size="small" danger>{t("platform.exchange_remove")}</Button>
                    </Popconfirm>
                  </Space>
                ),
              },
            ]} />
        </Card>
      )}
      <Modal open={rule !== null} title={t("platform.exchange_rules")} okText={t("common.save")} cancelText={t("common.cancel")}
        okButtonProps={{ loading: saveRule.isPending, disabled: !rule?.from || !rule?.to || rule.from === rule.to }} onOk={() => rule && saveRule.mutate(rule)}
        onCancel={() => setRule(null)} destroyOnHidden>
        {rule && (
          <Form layout="vertical">
            <Form.Item label={t("platform.exchange_from")} htmlFor="rule-from">
              <Select id="rule-from" showSearch optionFilterProp="label" value={rule.from || undefined} onChange={(v: string) => setRule({ ...rule, from: v })} options={products} />
            </Form.Item>
            <Form.Item label={t("platform.exchange_to")} htmlFor="rule-to">
              <Select id="rule-to" showSearch optionFilterProp="label" value={rule.to || undefined} onChange={(v: string) => setRule({ ...rule, to: v })} options={products} />
            </Form.Item>
            <Form.Item label={t("platform.exchange_scopes")} htmlFor="rule-scopes" extra={t("platform.exchange_scopes_help")}>
              <Input id="rule-scopes" value={rule.scopes} onChange={(e) => setRule({ ...rule, scopes: e.target.value })} />
            </Form.Item>
          </Form>
        )}
      </Modal>
    </Space>
  );
}

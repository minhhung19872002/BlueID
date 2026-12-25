import { useState } from "react";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Col, Descriptions, Input, InputNumber, Progress, Row, Select, Space, Statistic, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, download, type Me } from "../api/client";
import { failureText } from "../readable";
import { formatDateTime, type DisplayPrefs } from "../format";
import { expandIcon } from "../layout/a11y";

interface Overview {
  name: string;
  members: number;
  guests: number;
  disabled: number;
  groups: number;
  domains: number;
  verifiedDomains: number;
  mfaPercent: number;
  signInsLast7Days: number;
  failedSignInsLast7Days: number;
  expiringSecrets: number;
  licences: { sku: string; seats: number; used: number }[];
}

/** PROMPT 6.8: tenant overview. */
export function OverviewPage() {
  const { t } = useTranslation();
  const o = useQuery({ queryKey: ["overview"], queryFn: () => api<Overview>("/admin/v1/overview") });
  const d = o.data;
  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{d?.name ?? t("overview.title")}</Typography.Title>
      <Row gutter={[16, 16]}>
        {[
          ["overview.members", d?.members], ["overview.guests", d?.guests], ["overview.disabled", d?.disabled], ["overview.groups", d?.groups],
          ["overview.sign_ins", d?.signInsLast7Days], ["overview.failed", d?.failedSignInsLast7Days], ["overview.expiring", d?.expiringSecrets],
        ].map(([k, v]) => (
          <Col key={k as string} xs={12} lg={6}>
            <Card loading={o.isPending}><Statistic title={t(k as string)} value={(v as number | undefined) ?? 0} /></Card>
          </Col>
        ))}
        <Col xs={12} lg={6}>
          <Card loading={o.isPending}>
            <Typography.Text type="secondary">{t("overview.mfa")}</Typography.Text>
            <Progress aria-label={t("overview.mfa")} percent={d?.mfaPercent ?? 0} />
          </Card>
        </Col>
      </Row>
      <Card title={t("overview.licences")} loading={o.isPending}>
        <Table rowKey="sku" dataSource={d?.licences ?? []} pagination={false} style={{ overflowX: "auto" }}
          columns={[
            { title: t("overview.sku"), dataIndex: "sku" },
            { title: t("overview.used"), render: (_, l) => `${l.used} / ${l.seats}` },
            { title: "", render: (_, l) => <Progress aria-label={`${t("overview.used")}: ${l.sku}`} percent={l.seats === 0 ? 0 : Math.round((100 * l.used) / l.seats)} size="small" /> },
          ]} />
      </Card>
    </Space>
  );
}

interface SignInRow {
  id: number;
  occurredAt: string;
  userPrincipalName: string | null;
  displayName: string | null;
  result: string;
  failureCode: string | null;
  clientId: string | null;
  application: string | null;
  ip: string | null;
  userAgent: string | null;
  mfaUsed: boolean;
  conditionalAccess: unknown;
  risk: unknown;
}

/** PROMPT 6.8: sign-in logs, filtered, with details. Pages by id (newest first). */
export function SignInLogsPage({ me, prefs }: { me?: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const [result, setResult] = useState<string | undefined>();
  const [clientId, setClientId] = useState("");
  // Contract 1.40 (docs/00 D90): interactive (default), refreshes without the person, applications acting as themselves.
  const [kind, setKind] = useState("INTERACTIVE");
  // Contract 1.40 (docs/00 D88): how long the organisation keeps sign-in logs; CSV export of the filtered list.
  const retention = useQuery({ queryKey: ["sign-in-logs", "retention"], queryFn: () => api<{ days: number | null }>("/admin/v1/sign-in-logs/retention") });
  const saveRetention = useMutation({
    mutationFn: (days: number | null) => api("/admin/v1/sign-in-logs/retention", { method: "PUT", body: { days } }),
    onSuccess: () => { void message.success(t("common.saved")); return qc.invalidateQueries({ queryKey: ["sign-in-logs", "retention"] }); },
    onError,
  });
  const exportCsv = () => {
    const p = new URLSearchParams();
    if (result) p.set("result", result);
    if (clientId) p.set("clientId", clientId);
    p.set("kind", kind);
    void download(`/admin/v1/sign-in-logs/export.csv?${p}`, "sign-in-logs.csv").catch(onError);
  };
  const q = useInfiniteQuery({
    queryKey: ["sign-in-logs", result, clientId, kind],
    initialPageParam: null as number | null,
    queryFn: ({ pageParam }) => {
      const p = new URLSearchParams({ top: "50" });
      if (result) p.set("result", result);
      if (clientId) p.set("clientId", clientId);
      p.set("kind", kind);
      if (pageParam) p.set("before", String(pageParam));
      return api<SignInRow[]>(`/admin/v1/sign-in-logs?${p}`);
    },
    getNextPageParam: (last) => (last.length === 50 ? (last.at(-1)?.id ?? null) : null),
  });
  const rows = q.data?.pages.flat() ?? [];
  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("logs.sign_ins")}</Typography.Title>
      <Space wrap>
        <Select aria-label={t("logs.result")} allowClear placeholder={t("logs.result")} style={{ minWidth: 160 }} value={result} onChange={setResult}
          options={["SUCCESS", "FAILURE", "BLOCKED", "INTERRUPTED"].map((v) => ({ value: v, label: t(`logs.r_${v.toLowerCase()}`) }))} />
        <Input placeholder={t("logs.client")} value={clientId} onChange={(e) => setClientId(e.target.value)} allowClear style={{ width: 220 }} />
        <Select aria-label={t("logs.kind")} style={{ minWidth: 200 }} value={kind} onChange={setKind}
          options={["INTERACTIVE", "NON_INTERACTIVE", "APPLICATION", "ALL"].map((v) => ({ value: v, label: t(`logs.kind_${v.toLowerCase()}`) }))} />
        <Button onClick={exportCsv}>{t("logs.export_csv")}</Button>
        {retention.data && (
          <Select aria-label={t("logs.retention")} style={{ minWidth: 220 }} value={retention.data.days ?? 0}
            disabled={!me?.permissions.includes("policies.write")} loading={saveRetention.isPending}
            onChange={(v: number) => saveRetention.mutate(v === 0 ? null : v)}
            options={[0, 30, 90, 180, 365, 730].map((d) => ({ value: d, label: d === 0 ? t("logs.retention_forever") : t("logs.retention_days", { count: d }) }))} />
        )}
      </Space>
      <Table<SignInRow>
        rowKey="id" dataSource={rows} loading={q.isPending} pagination={false} style={{ overflowX: "auto" }} size="small"
        expandable={{ expandIcon: expandIcon(t), expandedRowRender: (r) => <pre style={{ whiteSpace: "pre-wrap", margin: 0 }}>{JSON.stringify({ failureCode: r.failureCode, conditionalAccess: r.conditionalAccess, risk: r.risk, userAgent: r.userAgent }, null, 2)}</pre> }}
        columns={[
          { title: t("activity.when"), dataIndex: "occurredAt", render: (v: string) => formatDateTime(v, prefs) },
          { title: t("logs.user"), render: (_, r) => <bdi>{r.userPrincipalName ?? "—"}</bdi> },
          { title: t("logs.result"), render: (_, r) => <Tag color={r.result === "SUCCESS" ? "green" : r.result === "INTERRUPTED" ? "orange" : "red"}>{t(`logs.r_${r.result.toLowerCase()}`)}{r.failureCode ? ` · ${failureText(t, r.failureCode)}` : ""}</Tag> },
          { title: t("activity.app"), render: (_, r) => r.application ?? r.clientId ?? t("activity.portal") },
          { title: "MFA", dataIndex: "mfaUsed", render: (v: boolean) => (v ? <Tag color="blue">MFA</Tag> : "—") },
          { title: t("session.ip"), dataIndex: "ip", render: (v: string | null) => v ?? "—" },
        ]} />
      {q.hasNextPage && <Button onClick={() => void q.fetchNextPage()} loading={q.isFetchingNextPage}>{t("common.load_more")}</Button>}
    </Space>
  );
}

interface AuditRow {
  id: number;
  occurredAt: string;
  actorName: string | null;
  ip: string | null;
  action: string;
  result: string;
  entity: string | null;
  entityId: string | null;
  oldValue: unknown;
  newValue: unknown;
}

/** PROMPT 6.8: audit log (hash-chained), filtered by action prefix. */
export function AuditPage({ prefs }: { prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const [action, setAction] = useState("");
  const q = useInfiniteQuery({
    queryKey: ["audit-logs", action],
    initialPageParam: null as number | null,
    queryFn: ({ pageParam }) => {
      const p = new URLSearchParams({ top: "50" });
      if (action) p.set("action", action);
      if (pageParam) p.set("before", String(pageParam));
      return api<AuditRow[]>(`/admin/v1/audit-logs?${p}`);
    },
    getNextPageParam: (last) => (last.length === 50 ? (last.at(-1)?.id ?? null) : null),
  });
  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("logs.audit")}</Typography.Title>
      <Space wrap>
        <Input placeholder={t("logs.action_prefix")} value={action} onChange={(e) => setAction(e.target.value.trim())} allowClear style={{ maxWidth: 320 }} />
        <Button onClick={() => void download(`/admin/v1/audit-logs/export.csv${action ? `?action=${encodeURIComponent(action)}` : ""}`, "audit-logs.csv")
          .catch((e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")))}>{t("logs.export_csv")}</Button>
      </Space>
      <Table<AuditRow>
        rowKey="id" dataSource={q.data?.pages.flat() ?? []} loading={q.isPending} pagination={false} style={{ overflowX: "auto" }} size="small"
        expandable={{ expandIcon: expandIcon(t), expandedRowRender: (r) => <pre style={{ whiteSpace: "pre-wrap", margin: 0 }}>{JSON.stringify({ before: r.oldValue, after: r.newValue }, null, 2)}</pre> }}
        columns={[
          { title: t("activity.when"), dataIndex: "occurredAt", render: (v: string) => formatDateTime(v, prefs) },
          { title: t("logs.actor"), render: (_, r) => <bdi>{r.actorName ?? "—"}</bdi> },
          { title: t("logs.action"), dataIndex: "action", render: (v: string) => <Typography.Text code>{v}</Typography.Text> },
          { title: t("logs.object"), render: (_, r) => (r.entity ? `${r.entity} ${r.entityId ?? ""}` : "—") },
          { title: t("session.ip"), dataIndex: "ip", render: (v: string | null) => v ?? "—" },
        ]} />
      {q.hasNextPage && <Button onClick={() => void q.fetchNextPage()} loading={q.isFetchingNextPage}>{t("common.load_more")}</Button>}
    </Space>
  );
}

interface Person {
  id: string;
  userPrincipalName: string;
  displayName: string;
  lastSignInAt: string | null;
}

interface AppUsage { clientId: string; name: string | null; kind: "oidc" | "saml"; people: number; lastUsedAt: string | null; lastOwnUseAt: string | null; refused: number }
interface MethodsReport { members: number; phishingResistant: number; none: number; methods: { method: string; people: number; usedRecently: number }[] }

/** PROMPT 6.8: reports — MFA coverage, inactive accounts, many failed sign-ins, secrets about to expire. */
export function ReportsPage({ me, prefs }: { me: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const [days, setDays] = useState(90);
  const can = (p: string) => me.permissions.includes(p);
  const coverage = useQuery({ queryKey: ["report", "mfa"], queryFn: () => api<{ members: number; withMfa: number; percent: number; required: boolean; without: Person[] }>("/admin/v1/reports/mfa-coverage") });
  const inactive = useQuery({ queryKey: ["report", "inactive", days], queryFn: () => api<Person[]>(`/admin/v1/reports/inactive-users?days=${days}`) });
  const failed = useQuery({ queryKey: ["report", "failed"], queryFn: () => api<{ userId: string | null; userPrincipalName: string | null; failures: number; last: string; distinctIps: number }[]>("/admin/v1/reports/failed-sign-ins") });
  const secrets = useQuery({ queryKey: ["report", "secrets"], queryFn: () => api<{ applicationId: string; clientId: string; name: string; expiresAt: string; expired: boolean; kind: string }[]>("/admin/v1/reports/expiring-secrets"), enabled: can("apps.read") });
  const [period, setPeriod] = useState(30);
  const usage = useQuery({ queryKey: ["report", "usage", period], queryFn: () => api<AppUsage[]>(`/admin/v1/reports/application-usage?days=${period}`) });
  const methods = useQuery({ queryKey: ["report", "methods"], queryFn: () => api<MethodsReport>("/admin/v1/reports/authentication-methods") });
  const people = (rows: Person[] | undefined, loading: boolean) => (
    <Table<Person> rowKey="id" dataSource={rows ?? []} loading={loading} size="small" pagination={{ pageSize: 20 }} style={{ overflowX: "auto" }}
      columns={[
        { title: t("logs.user"), render: (_, p) => <Space direction="vertical" size={0}><bdi>{p.displayName}</bdi><Typography.Text type="secondary"><bdi>{p.userPrincipalName}</bdi></Typography.Text></Space> },
        { title: t("guests.last_sign_in"), dataIndex: "lastSignInAt", render: (v: string | null) => (v ? formatDateTime(v, prefs) : t("reports.never")) },
      ]} />
  );
  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("reports.title")}</Typography.Title>
      <Card title={t("reports.mfa")} loading={coverage.isPending}>
        <Descriptions size="small" column={{ xs: 1, md: 3 }} items={[
          { key: "m", label: t("overview.members"), children: coverage.data?.members },
          { key: "w", label: t("reports.with_mfa"), children: coverage.data?.withMfa },
          { key: "r", label: t("reports.required"), children: coverage.data?.required ? t("common.yes") : t("common.no") },
        ]} />
        <Progress aria-label={t("reports.mfa")} percent={coverage.data?.percent ?? 0} />
        {people(coverage.data?.without, coverage.isPending)}
      </Card>
      <Card title={t("reports.methods")} loading={methods.isPending}>
        <Descriptions size="small" column={{ xs: 1, md: 3 }} items={[
          { key: "m", label: t("overview.members"), children: methods.data?.members },
          { key: "p", label: t("reports.phishing_resistant"), children: methods.data?.phishingResistant },
          { key: "n", label: t("reports.no_method"), children: methods.data?.none },
        ]} />
        <Table rowKey="method" dataSource={methods.data?.methods ?? []} size="small" pagination={false} style={{ overflowX: "auto" }}
          columns={[
            { title: t("reports.method"), dataIndex: "method", render: (v: string) => t(`reports.method_${v}`) },
            { title: t("reports.people"), dataIndex: "people" },
            { title: t("reports.used_recently"), dataIndex: "usedRecently" },
          ]} />
      </Card>
      <Card title={t("reports.usage")} extra={<Space><span>{t("reports.period")}</span><InputNumber aria-label={t("reports.period")} min={1} max={90} value={period} onChange={(v) => setPeriod(v ?? 30)} /></Space>}>
        <Typography.Paragraph type="secondary">{t("reports.usage_help")}</Typography.Paragraph>
        <Table<AppUsage> rowKey="clientId" dataSource={usage.data ?? []} loading={usage.isPending} size="small" pagination={{ pageSize: 20, hideOnSinglePage: true }} style={{ overflowX: "auto" }}
          columns={[
            { title: t("apps.name"), render: (_, a) => <Space direction="vertical" size={0}><Space wrap><bdi>{a.name ?? "—"}</bdi>{a.kind === "saml" && <Tag>SAML</Tag>}</Space><Typography.Text code style={{ overflowWrap: "anywhere" }}>{a.clientId}</Typography.Text></Space> },
            { title: t("reports.people"), dataIndex: "people" },
            { title: t("reports.last_used"), render: (_, a) => (a.lastUsedAt ? formatDateTime(a.lastUsedAt, prefs) : a.lastOwnUseAt ? t("reports.own_use", { at: formatDateTime(a.lastOwnUseAt, prefs) }) : t("reports.not_used")) },
            { title: t("reports.refused"), dataIndex: "refused" },
          ]} />
      </Card>
      <Card title={t("reports.inactive")} extra={<Space><span>{t("reports.days")}</span><InputNumber aria-label={t("reports.days")} min={1} max={3650} value={days} onChange={(v) => setDays(v ?? 90)} /></Space>}>
        {people(inactive.data, inactive.isPending)}
      </Card>
      <Card title={t("reports.failed")}>
        <Table rowKey={(r) => `${r.userId ?? ""}${r.userPrincipalName ?? ""}${r.last}`} dataSource={failed.data ?? []} loading={failed.isPending} size="small" pagination={false} style={{ overflowX: "auto" }}
          columns={[
            { title: t("logs.user"), render: (_, r) => <bdi>{r.userPrincipalName ?? t("reports.unknown_name")}</bdi> },
            { title: t("reports.failures"), dataIndex: "failures" },
            { title: t("reports.ips"), dataIndex: "distinctIps" },
            { title: t("reports.last"), dataIndex: "last", render: (v: string) => formatDateTime(v, prefs) },
          ]} />
      </Card>
      {can("apps.read") && (
        <Card title={t("reports.secrets")}>
          <Table rowKey={(a) => a.kind + a.applicationId + a.clientId} dataSource={secrets.data ?? []} loading={secrets.isPending} size="small" pagination={false} style={{ overflowX: "auto" }}
            columns={[
              { title: t("apps.name"), render: (_, a) => <Space direction="vertical" size={0}><bdi>{a.name}</bdi><Typography.Text code>{a.clientId}</Typography.Text></Space> },
              { title: t("reports.secret_kind"), render: (_, a) => <Tag>{t(`reports.kind_${a.kind}`)}</Tag> },
              { title: t("apps.secret_until"), render: (_, a) => <Tag color={a.expired ? "red" : "orange"}>{formatDateTime(a.expiresAt, prefs)}</Tag> },
            ]} />
        </Card>
      )}
    </Space>
  );
}

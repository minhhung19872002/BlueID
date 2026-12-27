import { useState } from "react";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, Checkbox, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Tooltip, Typography } from "antd";
import { permissionName, roleName } from "../readable";
import { formatDateTime, type DisplayPrefs } from "../format";
import { useTranslation } from "react-i18next";
import {
  api, ApiFailure, type AdminRoleAssignment, type AppRoleAssignment, type DirectoryUser, type Domain, type Group, type Me, type OrgUnit, type Page,
  type Resource, type Subscription,
} from "../api/client";
import { OrgUnitsCard } from "./OrgUnitsCard";
import { RefuseButton } from "./RefuseButton";
import { ScheduledChanges } from "./SubscriptionChanges";
import { LicenseRequestPolicyForm, PendingLicenseRequests } from "./LicenseRequests";

/** docs/00 D100: one entry of /admin/v1/admin-roles (custom = the organisation's own role). */
interface RoleDefinition { code: string; source: string; displayName: string; description: string; permissions: string[]; custom: boolean }

/** docs/00 D102: a person who may activate an admin role just in time. */
interface RoleEligibility { id: string; role: string; userId: string; userPrincipalName: string | null; scope: "TENANT" | "ORG_UNIT"; orgUnitId: string | null; expiresAt: string | null; approvalRequired: boolean }
/** Contract 1.63 (docs/00 D141): someone waits for an administrator to let them activate a role. */
interface ActivationRequest { id: string; role: string; scope: "TENANT" | "ORG_UNIT"; orgUnitId: string | null; userPrincipalName: string; displayName: string; hours: number; justification: string; requestedAt: string; mine: boolean }
interface ActivationSettings { maxHours: number; requireMfa: boolean; requireJustification: boolean }

/** Contract 1.45: an assignment that gives its person nothing now. */
interface LicenseError { userId: string; userPrincipalName: string; displayName: string; sku: string; groupId: string | null; groupName: string | null; code: string; since: string }

const adminRoles = ["GLOBAL_ADMIN", "USER_ADMIN", "GROUPS_ADMIN", "HELPDESK_ADMIN", "SECURITY_ADMIN", "SECURITY_READER", "APP_ADMIN", "BILLING_ADMIN", "AUDIT_READER", "GUEST_INVITER",
  "ATTRIBUTE_ASSIGNMENT_ADMIN", "ATTRIBUTE_ASSIGNMENT_READER", "LIFECYCLE_WORKFLOWS_ADMIN",
  "MAIL_ADMIN", "CHAT_ADMIN", "DRIVE_ADMIN", "OFFICE_ADMIN"];

/** Organisation settings: domains (TXT verification), org units, licences, administrator and application roles. */
export function OrganisationPage({ me, prefs }: { me: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const can = (p: string) => me.permissions.includes(p);
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const call = useMutation({
    mutationFn: (x: { path: string; method: string; body?: unknown; key: string }) => api<unknown>(x.path, { method: x.method, body: x.body }),
    onSuccess: (_, x) => qc.invalidateQueries({ queryKey: [x.key] }),
    onError,
  });

  const domains = useQuery({ queryKey: ["domains"], queryFn: () => api<Domain[]>("/admin/v1/domains") });
  const units = useQuery({ queryKey: ["org-units"], queryFn: () => api<OrgUnit[]>("/admin/v1/org-units") });
  const subs = useQuery({ queryKey: ["subscriptions"], queryFn: () => api<Subscription[]>("/admin/v1/subscriptions"), enabled: can("licenses.read") });
  const licenseErrors = useInfiniteQuery({
    queryKey: ["license-errors"],
    queryFn: ({ pageParam }) => api<Page<LicenseError>>(`/admin/v1/license-errors?top=20&count=true${pageParam ? `&cursor=${encodeURIComponent(pageParam)}` : ""}`),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextCursor,
    enabled: can("licenses.read"),
  });
  const failing = licenseErrors.data?.pages.flatMap((p) => p.items) ?? [];
  const roles = useQuery({ queryKey: ["admin-roles"], queryFn: () => api<AdminRoleAssignment[]>("/admin/v1/admin-role-assignments"), enabled: can("roles.read") });
  const resources = useQuery({ queryKey: ["resources"], queryFn: () => api<Resource[]>("/admin/v1/resources"), enabled: can("directory.groups.read") });
  const appRoles = useQuery({ queryKey: ["app-roles"], queryFn: () => api<AppRoleAssignment[]>("/admin/v1/app-role-assignments"), enabled: can("directory.groups.read") });
  const [domain, setDomain] = useState("");
  const { modal } = App.useApp();
  const addDomain = (name: string, confirmMixedScript = false) => call.mutate({ path: "/admin/v1/domains", method: "POST", body: { domain: name, confirmMixedScript }, key: "domains" }, {
    onError: (e) => {
      // A name of mixed alphabets is refused until somebody has read the warning.
      if (e instanceof ApiFailure && e.errors.some((x) => x.code === "mixed_script_domain")) {
        modal.confirm({ title: name, content: e.message, okText: t("org.add_domain"), cancelText: t("common.cancel"), onOk: () => addDomain(name, true) });
      }
    },
  });
  const [platformName, setPlatformName] = useState("");
  const platform = useQuery({ queryKey: ["domains", "platform"], queryFn: () => api<{ suffix: string | null; max: number; used: number }>("/admin/v1/domains/platform") });
  const [q, setQ] = useState("");
  const users = useQuery({ queryKey: ["users", "pick", q], queryFn: () => api<Page<DirectoryUser>>(`/admin/v1/users?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 });
  const groups = useQuery({ queryKey: ["groups", "pick", q], queryFn: () => api<Page<Group>>(`/admin/v1/groups?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 && can("directory.groups.read") });
  const catalog = useQuery({ queryKey: ["custom-roles", "catalog"], queryFn: () => api<RoleDefinition[]>("/admin/v1/admin-roles"), enabled: can("roles.read") });
  const customRoles = (catalog.data ?? []).filter((r) => r.custom);
  const assignable = useQuery({ queryKey: ["custom-roles", "permissions"], queryFn: () => api<string[]>("/admin/v1/custom-admin-roles/permissions"), enabled: can("roles.read") });
  const [roleDraft, setRoleDraft] = useState<{ code?: string; name: string; description: string; permissions: string[] } | null>(null);
  // The list says what each role may do; an own role shows the description it was given.
  const roleOption = (o: { value?: string | number | null; label?: React.ReactNode }) => (
    <><div>{o.label}</div><Typography.Text type="secondary" style={{ whiteSpace: "normal", fontSize: 12 }}>{customRoles.find((r) => r.code === o.value)?.description ?? t(`role_about.${o.value}`, { defaultValue: "" })}</Typography.Text></>
  );
  const roleLabel = (code: string) => customRoles.find((r) => r.code === code)?.displayName ?? roleName(t, code);
  const eligibilities = useQuery({ queryKey: ["role-eligibilities"], queryFn: () => api<RoleEligibility[]>("/admin/v1/admin-role-eligibilities"), enabled: can("roles.read") });
  const activation = useQuery({ queryKey: ["role-activation-settings"], queryFn: () => api<ActivationSettings>("/admin/v1/role-activation-settings"), enabled: can("roles.read") });
  const activationRequests = useQuery({ queryKey: ["role-activation-requests"], queryFn: () => api<ActivationRequest[]>("/admin/v1/role-activation-requests"), enabled: can("roles.read") });
  const [eligApproval, setEligApproval] = useState(false);
  const [eligUser, setEligUser] = useState<string | null>(null);
  const [eligRole, setEligRole] = useState<string>("USER_ADMIN");
  const [eligUnit, setEligUnit] = useState<string | null>(null);
  const [roleUser, setRoleUser] = useState<string | null>(null);
  const [role, setRole] = useState<string>("USER_ADMIN");
  const [roleUnit, setRoleUnit] = useState<string | null>(null);
  const [appRes, setAppRes] = useState<string | null>(null);
  const [appRole, setAppRole] = useState<string | null>(null);
  const [appHolder, setAppHolder] = useState<string | null>(null);

  // Contract 1.86: only groups made for it can hold admin roles.
  const roleAssignable = useQuery({ queryKey: ["groups", "role-assignable"], queryFn: () => api<Page<Group>>(`/admin/v1/groups?top=100&filter=${encodeURIComponent("isAssignableToRole eq true")}`), enabled: can("roles.write") });
  const roleGroups = (roleAssignable.data?.items ?? []).map((g) => ({ value: `group:${g.id}`, label: g.displayName }));

  const unitName = (id: string | null) => (units.data ?? []).find((u) => u.id === id)?.name ?? "—";
  const people = (users.data?.items ?? []).map((u) => ({ value: `user:${u.id}`, label: `${u.displayName} (${u.userPrincipalName})` }));

  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("org.title")}</Typography.Title>
      <Card title={t("org.domains")}>
        <Table<Domain>
          rowKey="id" dataSource={domains.data ?? []} pagination={false} style={{ overflowX: "auto" }} loading={domains.isPending}
          columns={[
            { title: t("org.domain"), dataIndex: "unicodeName", render: (v: string, d) => <Space wrap><bdi>{v}</bdi>{d.isDefault && <Tag color="blue">{t("org.default")}</Tag>}{d.isFallback && <Tag>{t("org.fallback")}</Tag>}</Space> },
            { title: t("org.status"), dataIndex: "verified", render: (v: boolean) => <Tag color={v ? "green" : "orange"}>{v ? t("org.verified") : t("org.unverified")}</Tag> },
            {
              title: <Tooltip title={t("org.mail_help")}>{t("org.mail")}</Tooltip>,
              render: (_, d) => {
                const mail = d.supportedServices.includes("email");
                return (
                  <Switch
                    size="small" checked={mail} aria-label={`${t("org.mail")}: ${d.unicodeName}`} disabled={!can("tenant.domains.write")}
                    onChange={(on) => call.mutate({ path: `/admin/v1/domains/${d.id}`, method: "PATCH", body: { supportedServices: on ? ["email"] : [] }, key: "domains" })}
                  />
                );
              },
            },
            {
              title: t("org.txt"),
              render: (_, d) => (d.verified ? "—" : <Typography.Text code copyable>{d.verificationRecord}</Typography.Text>),
            },
            {
              title: t("common.actions"),
              render: (_, d) => can("tenant.domains.write") && (
                <Space wrap>
                  {!d.verified && <Button size="small" onClick={() => call.mutate({ path: `/admin/v1/domains/${d.id}/verify`, method: "POST", key: "domains" })}>{t("org.verify")}</Button>}
                  {d.verified && !d.isDefault && <Button size="small" onClick={() => call.mutate({ path: `/admin/v1/domains/${d.id}/default`, method: "POST", key: "domains" })}>{t("org.make_default")}</Button>}
                  {d.isPlatform && !d.isFallback && <Button size="small" onClick={() => call.mutate({ path: `/admin/v1/domains/${d.id}/fallback`, method: "POST", key: "domains" })}>{t("org.make_fallback")}</Button>}
                  {!d.isFallback && (!d.isDefault || (domains.data ?? []).some((x) => x.isFallback)) && (
                    <Popconfirm title={t(d.isDefault ? "org.remove_default_domain" : "org.remove_domain")} onConfirm={() => call.mutate({ path: `/admin/v1/domains/${d.id}${d.isDefault ? "?useFallback=true" : ""}`, method: "DELETE", key: "domains" })} okText={t("common.yes")} cancelText={t("common.no")}>
                      <Button size="small" danger>{t("common.remove")}</Button>
                    </Popconfirm>
                  )}
                </Space>
              ),
            },
          ]}
        />
        {can("tenant.domains.write") && (
          <Space direction="vertical" style={{ marginBlockStart: 12 }}>
            <Typography.Text type="secondary">{t("org.txt_help")}</Typography.Text>
            <Space.Compact>
              <Input aria-label={t("org.add_domain")} placeholder="example.vn" value={domain} onChange={(e) => setDomain(e.target.value)} />
              <Button disabled={!domain.trim()} onClick={() => { addDomain(domain.trim()); setDomain(""); }}>{t("org.add_domain")}</Button>
            </Space.Compact>
            {platform.data?.suffix && platform.data.used < platform.data.max && (
              <Space.Compact>
                <Input aria-label={t("org.platform_name")} placeholder={t("org.platform_name")} suffix={`.${platform.data.suffix}`} value={platformName} onChange={(e) => setPlatformName(e.target.value)} />
                <Button disabled={!platformName.trim()} onClick={() => { call.mutate({ path: "/admin/v1/domains/platform", method: "POST", body: { name: platformName.trim() }, key: "domains" }); setPlatformName(""); }}>{t("org.add_platform")}</Button>
              </Space.Compact>
            )}
          </Space>
        )}
      </Card>

      <OrgUnitsCard canWrite={can("directory.org_units.write")} />

      {can("licenses.read") && (
        <Card title={t("org.licenses")}>
          {(subs.data ?? []).some((s) => s.expiresSoon) && <Alert type="warning" showIcon style={{ marginBottom: 16 }} message={t("org.subscription_expiring")} />}
          <Table<Subscription> rowKey="sku" loading={subs.isPending} dataSource={subs.data ?? []} pagination={false} style={{ overflowX: "auto" }}
            columns={[
              { title: "SKU", dataIndex: "sku", render: (v: string) => <Tag>{v}</Tag> },
              { title: t("org.product"), dataIndex: "resource", render: (v: string | null) => v ?? "—" },
              { title: t("org.seats"), render: (_, s) => `${s.used} / ${s.seats}` },
              {
                title: t("org.valid_to"), dataIndex: "validTo",
                render: (v: string | null, s) => <>{v ? formatDateTime(v, prefs) : "—"} {s.isTrial && <Tag color="blue">{t("tenants.trial")}</Tag>} {s.expiresSoon && <Tag color="orange">{t("tenants.expires_soon")}</Tag>}</>,
              },
              { title: t("sub_changes.column"), key: "changes", render: (_, s) => <ScheduledChanges subscription={s} prefs={prefs} /> },
              { title: t("org.status"), dataIndex: "status", render: (v: string) => <Tag color={v === "ACTIVE" ? "green" : "red"}>{t(`org.status_${v.toLowerCase()}`)}</Tag> },
            ]} />
          <PendingLicenseRequests prefs={prefs} canWrite={can("licenses.write")} />
          {can("policies.read") && <LicenseRequestPolicyForm canWrite={can("policies.write")} />}
          {failing.length > 0 && (
            <Space direction="vertical" style={{ width: "100%", marginBlockStart: 16 }}>
              <Typography.Title level={4} style={{ margin: 0 }}>{t("org.license_errors")} ({licenseErrors.data?.pages[0]?.count})</Typography.Title>
              <Typography.Text type="secondary">{t("org.license_errors_help")}</Typography.Text>
              <Table<LicenseError> rowKey={(e) => `${e.userId} ${e.sku} ${e.groupId}`} dataSource={failing} pagination={false} style={{ overflowX: "auto" }}
                columns={[
                  { title: t("user.upn"), dataIndex: "userPrincipalName", render: (v: string) => <bdi>{v}</bdi> },
                  { title: "SKU", dataIndex: "sku", render: (v: string) => <Tag>{v}</Tag> },
                  { title: t("org.license_error_via"), render: (_, e) => e.groupName ?? t("org.license_error_direct") },
                  { title: t("org.license_error_reason"), dataIndex: "code", render: (v: string) => t(`org.license_error.${v}`) },
                  { title: t("org.license_error_since"), dataIndex: "since", render: (v: string) => formatDateTime(v, prefs) },
                ]} />
              {licenseErrors.hasNextPage && <Button loading={licenseErrors.isFetchingNextPage} onClick={() => void licenseErrors.fetchNextPage()}>{t("common.load_more")}</Button>}
            </Space>
          )}
        </Card>
      )}

      {can("roles.read") && (
        <Card title={t("org.admin_roles")}>
          <Table<AdminRoleAssignment> rowKey="id" dataSource={roles.data ?? []} pagination={false} style={{ overflowX: "auto" }}
            columns={[
              { title: t("org.role"), render: (_, r) => <><Tag>{roleLabel(r.role)}</Tag>{r.expiresAt && <Tag color="gold">{t("org.active_until", { time: formatDateTime(r.expiresAt, prefs) })}</Tag>}</> },
              { title: t("org.role_holder"), render: (_, r) => (r.userId ? <><bdi>{r.userPrincipalName ?? "—"}</bdi>{r.groupId && <> <Tag>{t("org.role_through_group", { group: r.groupName ?? "—" })}</Tag></>}{r.partnershipId && <> <Tag>{t("org.role_through_partner", { partner: r.partnerName ?? "—" })}</Tag></>}</> : <Tag color="blue">{r.groupName ?? "—"}</Tag>) },
              { title: t("org.scope"), render: (_, r) => (r.scope === "TENANT" ? t("org.scope_tenant") : unitName(r.orgUnitId)) },
              {
                title: t("common.actions"),
                render: (_, r) => can("roles.write") && !(r.userId && r.groupId) && !r.partnershipId && (
                  <Popconfirm title={t("org.remove_role")} onConfirm={() => call.mutate({ path: `/admin/v1/admin-role-assignments/${r.id}`, method: "DELETE", key: "admin-roles" })} okText={t("common.yes")} cancelText={t("common.no")}>
                    <Button size="small" danger>{t("common.remove")}</Button>
                  </Popconfirm>
                ),
              },
            ]} />
          {can("roles.write") && (
            <Space wrap style={{ marginBlockStart: 12 }}>
              <Select aria-label={t("org.pick_role_holder")} showSearch filterOption={false} onSearch={setQ} style={{ minWidth: 260 }} placeholder={t("org.pick_role_holder")} value={roleUser ?? undefined}
                onChange={setRoleUser} options={[...people, ...roleGroups]} />
              <Select aria-label={t("org.role")} style={{ minWidth: 200 }} value={role} onChange={setRole} popupMatchSelectWidth={320} optionRender={roleOption} options={[...adminRoles.map((r) => ({ value: r, label: roleName(t, r) })), ...customRoles.map((r) => ({ value: r.code, label: r.displayName }))]} />
              <Select aria-label={t("org.scope_tenant")} allowClear style={{ minWidth: 200 }} placeholder={t("org.scope_tenant")} value={roleUnit ?? undefined} onChange={(v) => setRoleUnit(v ?? null)}
                options={(units.data ?? []).map((u) => ({ value: u.id, label: u.name }))} />
              <Button disabled={!roleUser} onClick={() => call.mutate({
                path: "/admin/v1/admin-role-assignments", method: "POST", key: "admin-roles",
                body: { [roleUser!.startsWith("group:") ? "groupId" : "userId"]: roleUser!.split(":")[1], role, scope: roleUnit ? "ORG_UNIT" : "TENANT", orgUnitId: roleUnit },
              })}>{t("common.add")}</Button>
            </Space>
          )}
        </Card>
      )}

      {can("roles.read") && (
        <Card title={t("org.eligible_roles")}>
          <Typography.Paragraph type="secondary">{t("org.eligible_roles_intro")}</Typography.Paragraph>
          {activation.data && (
            <Space wrap style={{ marginBlockEnd: 12 }}>
              <label htmlFor="act-hours">{t("org.activation_max_hours")}</label>
              <InputNumber id="act-hours" min={1} max={24} value={activation.data.maxHours} disabled={!can("roles.write")}
                onChange={(v) => v && call.mutate({ path: "/admin/v1/role-activation-settings", method: "PUT", key: "role-activation-settings", body: { ...activation.data, maxHours: v } })} />
              <Checkbox checked={activation.data.requireMfa} disabled={!can("roles.write")}
                onChange={(e) => call.mutate({ path: "/admin/v1/role-activation-settings", method: "PUT", key: "role-activation-settings", body: { ...activation.data, requireMfa: e.target.checked } })}>
                {t("org.activation_require_mfa")}</Checkbox>
              <Checkbox checked={activation.data.requireJustification} disabled={!can("roles.write")}
                onChange={(e) => call.mutate({ path: "/admin/v1/role-activation-settings", method: "PUT", key: "role-activation-settings", body: { ...activation.data, requireJustification: e.target.checked } })}>
                {t("org.activation_require_reason")}</Checkbox>
            </Space>
          )}
          {(activationRequests.data?.length ?? 0) > 0 && (
            <Table<ActivationRequest> rowKey="id" dataSource={activationRequests.data} pagination={false} scroll={{ x: 640 }} style={{ marginBlockEnd: 16 }}
              columns={[
                { title: t("org.activation_requests"), render: (_, r) => <><div>{r.displayName}</div><Typography.Text type="secondary"><bdi>{r.userPrincipalName}</bdi></Typography.Text></> },
                { title: t("org.role"), render: (_, r) => <><div>{t("org.activation_ask", { role: roleLabel(r.role), hours: r.hours })}</div><Typography.Text type="secondary">{r.scope === "TENANT" ? t("org.scope_tenant") : unitName(r.orgUnitId)} · {formatDateTime(r.requestedAt, prefs)}</Typography.Text></> },
                { title: t("packages.reason"), dataIndex: "justification" },
                { title: t("common.actions"), render: (_, r) => r.mine ? <Typography.Text type="secondary">{t("org.own_request")}</Typography.Text> : can("roles.write") && (
                  <Space wrap>
                    <Button size="small" type="primary" disabled={call.isPending} onClick={() => call.mutate({ path: `/admin/v1/role-activation-requests/${r.id}/approve`, method: "POST", key: "role-activation-requests", body: {} }, { onSuccess: () => void qc.invalidateQueries({ queryKey: ["admin-roles"] }) })}>{t("org.approve")}</Button>
                    <RefuseButton label={t("org.deny")} disabled={call.isPending} onRefuse={(note) => call.mutate({ path: `/admin/v1/role-activation-requests/${r.id}/deny`, method: "POST", key: "role-activation-requests", body: { note } })} />
                  </Space>
                ) },
              ]} />
          )}
          <Table<RoleEligibility> rowKey="id" dataSource={eligibilities.data ?? []} pagination={false} scroll={{ x: 640 }}
            columns={[
              { title: t("org.role"), dataIndex: "role", render: (v: string) => <Tag>{roleLabel(v)}</Tag> },
              { title: t("user.upn"), dataIndex: "userPrincipalName", render: (v: string | null) => (v ? <bdi>{v}</bdi> : "—") },
              { title: t("org.scope"), render: (_, r) => (r.scope === "TENANT" ? t("org.scope_tenant") : unitName(r.orgUnitId)) },
              { title: t("org.needs_approval"), render: (_, r) => <Switch size="small" checked={r.approvalRequired} disabled={!can("roles.write")}
                aria-label={t("org.needs_approval_for", { person: r.userPrincipalName ?? "—", role: roleLabel(r.role) })}
                onChange={(v) => call.mutate({ path: `/admin/v1/admin-role-eligibilities/${r.id}/approval`, method: "PUT", key: "role-eligibilities", body: { approvalRequired: v } })} /> },
              {
                title: t("common.actions"),
                render: (_, r) => can("roles.write") && (
                  <Popconfirm title={t("org.remove_eligibility")} onConfirm={() => call.mutate({ path: `/admin/v1/admin-role-eligibilities/${r.id}`, method: "DELETE", key: "role-eligibilities" })} okText={t("common.yes")} cancelText={t("common.no")}>
                    <Button size="small" danger>{t("common.remove")}</Button>
                  </Popconfirm>
                ),
              },
            ]} />
          {can("roles.write") && (
            <Space wrap style={{ marginBlockStart: 12 }}>
              <Select aria-label={t("org.pick_person")} showSearch filterOption={false} onSearch={setQ} style={{ minWidth: 260 }} placeholder={t("org.pick_person")} value={eligUser ?? undefined}
                onChange={setEligUser} options={people} />
              <Select aria-label={t("org.role")} style={{ minWidth: 200 }} value={eligRole} onChange={setEligRole} popupMatchSelectWidth={320} optionRender={roleOption} options={[...adminRoles.map((r) => ({ value: r, label: roleName(t, r) })), ...customRoles.map((r) => ({ value: r.code, label: r.displayName }))]} />
              <Select aria-label={t("org.scope_tenant")} allowClear style={{ minWidth: 200 }} placeholder={t("org.scope_tenant")} value={eligUnit ?? undefined} onChange={(v) => setEligUnit(v ?? null)}
                options={(units.data ?? []).map((u) => ({ value: u.id, label: u.name }))} />
              <Checkbox checked={eligApproval} onChange={(e) => setEligApproval(e.target.checked)}>{t("org.needs_approval")}</Checkbox>
              <Button disabled={!eligUser} onClick={() => call.mutate({
                path: "/admin/v1/admin-role-eligibilities", method: "POST", key: "role-eligibilities",
                body: { userId: eligUser!.split(":")[1], role: eligRole, scope: eligUnit ? "ORG_UNIT" : "TENANT", orgUnitId: eligUnit, approvalRequired: eligApproval },
              })}>{t("org.add_eligible")}</Button>
            </Space>
          )}
        </Card>
      )}

      {can("roles.read") && (
        <Card title={t("org.custom_roles")} extra={can("roles.write") && <Button onClick={() => setRoleDraft({ name: "", description: "", permissions: [] })}>{t("org.new_custom_role")}</Button>}>
          <Typography.Paragraph type="secondary">{t("org.custom_roles_intro")}</Typography.Paragraph>
          <Table<RoleDefinition> rowKey="code" dataSource={customRoles} pagination={false} scroll={{ x: 640 }}
            columns={[
              { title: t("org.role"), render: (_, r) => <><div>{r.displayName}</div>{r.description && <Typography.Text type="secondary">{r.description}</Typography.Text>}</> },
              { title: t("org.permissions"), dataIndex: "permissions", render: (v: string[]) => v.map((p) => <Tag key={p} title={p}>{permissionName(t, p)}</Tag>) },
              {
                title: t("common.actions"),
                render: (_, r) => can("roles.write") && (
                  <Space wrap>
                    <Button size="small" onClick={() => setRoleDraft({ code: r.code, name: r.displayName, description: r.description, permissions: r.permissions })}>{t("common.edit")}</Button>
                    <Popconfirm title={t("org.delete_custom_role")} onConfirm={() => call.mutate({ path: `/admin/v1/custom-admin-roles/${r.code}`, method: "DELETE", key: "custom-roles" })} okText={t("common.yes")} cancelText={t("common.no")}>
                      <Button size="small" danger>{t("common.remove")}</Button>
                    </Popconfirm>
                  </Space>
                ),
              },
            ]} />
        </Card>
      )}

      <Modal open={roleDraft !== null} title={roleDraft?.code ? t("common.edit") : t("org.new_custom_role")} onCancel={() => setRoleDraft(null)} destroyOnClose
        okText={t("common.save")} cancelText={t("common.cancel")} okButtonProps={{ disabled: !roleDraft?.name || !roleDraft.permissions.length, loading: call.isPending }}
        onOk={() => roleDraft && call.mutate({
          path: roleDraft.code ? `/admin/v1/custom-admin-roles/${roleDraft.code}` : "/admin/v1/custom-admin-roles", method: roleDraft.code ? "PUT" : "POST", key: "custom-roles",
          body: { name: roleDraft.name, description: roleDraft.description, permissions: roleDraft.permissions },
        }, { onSuccess: () => setRoleDraft(null) })}>
        {roleDraft && (
          <Form layout="vertical">
            <Form.Item label={t("org.role_name")} htmlFor="cr-name"><Input id="cr-name" maxLength={200} value={roleDraft.name} onChange={(e) => setRoleDraft({ ...roleDraft, name: e.target.value })} /></Form.Item>
            <Form.Item label={t("org.role_description")} htmlFor="cr-desc"><Input.TextArea id="cr-desc" maxLength={1000} rows={2} value={roleDraft.description} onChange={(e) => setRoleDraft({ ...roleDraft, description: e.target.value })} /></Form.Item>
            <Form.Item label={t("org.permissions")} extra={t("org.custom_roles_help")}>
              <Checkbox.Group value={roleDraft.permissions} onChange={(v) => setRoleDraft({ ...roleDraft, permissions: v as string[] })}
                options={(assignable.data ?? []).map((p) => ({ value: p, label: permissionName(t, p) }))} />
            </Form.Item>
          </Form>
        )}
      </Modal>

      {can("directory.groups.read") && (
        <Card title={t("org.app_roles")}>
          <Table<AppRoleAssignment> rowKey="id" dataSource={appRoles.data ?? []} pagination={false} style={{ overflowX: "auto" }}
            columns={[
              { title: t("org.product"), dataIndex: "resourceId", render: (v: string) => resources.data?.find((r) => r.id === v)?.name ?? v },
              { title: t("org.role"), dataIndex: "role", render: (v: string) => <Tag>{v}</Tag> },
              { title: t("org.holder"), dataIndex: "principalName", render: (v: string | null) => v ?? "—" },
              {
                title: t("common.actions"),
                render: (_, a) => can("apps.roles.write") && (
                  <Button size="small" danger onClick={() => call.mutate({
                    path: "/admin/v1/app-role-assignments/remove", method: "POST", key: "app-roles",
                    body: { resourceId: a.resourceId, role: a.role, userId: a.userId, groupId: a.groupId, applicationId: a.applicationId },
                  })}>{t("common.remove")}</Button>
                ),
              },
            ]} />
          {can("apps.roles.write") && (
            <Space wrap style={{ marginBlockStart: 12 }}>
              <Select aria-label={t("org.product")} style={{ minWidth: 200 }} placeholder={t("org.product")} value={appRes ?? undefined} onChange={(v) => { setAppRes(v); setAppRole(null); }}
                options={(resources.data ?? []).filter((r) => r.appRoles.length > 0).map((r) => ({ value: r.id, label: r.name }))} />
              <Select aria-label={t("org.role")} style={{ minWidth: 200 }} placeholder={t("org.role")} value={appRole ?? undefined} onChange={setAppRole}
                options={(resources.data?.find((r) => r.id === appRes)?.appRoles ?? []).map((r) => ({ value: r.value, label: `${r.displayName} (${r.value})` }))} />
              <Select aria-label={t("org.pick_holder")} showSearch filterOption={false} onSearch={setQ} style={{ minWidth: 260 }} placeholder={t("org.pick_holder")} value={appHolder ?? undefined} onChange={setAppHolder}
                options={[...people, ...(groups.data?.items ?? []).map((g) => ({ value: `group:${g.id}`, label: `${t("groups.group")}: ${g.displayName}` }))]} />
              <Button disabled={!appRes || !appRole || !appHolder} onClick={() => {
                const [kind, id] = appHolder!.split(":");
                call.mutate({ path: "/admin/v1/app-role-assignments", method: "POST", key: "app-roles",
                  body: { resourceId: appRes, role: appRole, userId: kind === "user" ? id : null, groupId: kind === "group" ? id : null } });
              }}>{t("common.add")}</Button>
            </Space>
          )}
        </Card>
      )}
    </Space>
  );
}

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, Input, Popconfirm, Select, Space, Switch, Table, Tag, Tooltip, Tree, Typography } from "antd";
import { formatDateTime, type DisplayPrefs } from "../format";
import { useTranslation } from "react-i18next";
import {
  api, ApiFailure, type AdminRoleAssignment, type AppRoleAssignment, type DirectoryUser, type Domain, type Group, type Me, type OrgUnit, type Page,
  type Resource, type Subscription,
} from "../api/client";

interface TreeNode {
  key: string;
  title: string;
  children: TreeNode[];
}

const adminRoles = ["GLOBAL_ADMIN", "USER_ADMIN", "GROUPS_ADMIN", "HELPDESK_ADMIN", "SECURITY_ADMIN", "SECURITY_READER", "APP_ADMIN", "BILLING_ADMIN", "AUDIT_READER", "GUEST_INVITER",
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
  const roles = useQuery({ queryKey: ["admin-roles"], queryFn: () => api<AdminRoleAssignment[]>("/admin/v1/admin-role-assignments"), enabled: can("roles.read") });
  const resources = useQuery({ queryKey: ["resources"], queryFn: () => api<Resource[]>("/admin/v1/resources"), enabled: can("directory.groups.read") });
  const appRoles = useQuery({ queryKey: ["app-roles"], queryFn: () => api<AppRoleAssignment[]>("/admin/v1/app-role-assignments"), enabled: can("directory.groups.read") });
  const [domain, setDomain] = useState("");
  const [unit, setUnit] = useState("");
  const [unitParent, setUnitParent] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const users = useQuery({ queryKey: ["users", "pick", q], queryFn: () => api<Page<DirectoryUser>>(`/admin/v1/users?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 });
  const groups = useQuery({ queryKey: ["groups", "pick", q], queryFn: () => api<Page<Group>>(`/admin/v1/groups?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 && can("directory.groups.read") });
  const [roleUser, setRoleUser] = useState<string | null>(null);
  const [role, setRole] = useState<string>("USER_ADMIN");
  const [roleUnit, setRoleUnit] = useState<string | null>(null);
  const [appRes, setAppRes] = useState<string | null>(null);
  const [appRole, setAppRole] = useState<string | null>(null);
  const [appHolder, setAppHolder] = useState<string | null>(null);

  const tree = (parent: string | null): TreeNode[] =>
    (units.data ?? []).filter((u) => u.parentId === parent).map((u) => ({ key: u.id, title: u.name, children: tree(u.id) }));
  const unitName = (id: string | null) => (units.data ?? []).find((u) => u.id === id)?.name ?? "—";
  const people = (users.data?.items ?? []).map((u) => ({ value: `user:${u.id}`, label: `${u.displayName} (${u.userPrincipalName})` }));

  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("org.title")}</Typography.Title>
      <Card title={t("org.domains")}>
        <Table<Domain>
          rowKey="id" dataSource={domains.data ?? []} pagination={false} style={{ overflowX: "auto" }} loading={domains.isPending}
          columns={[
            { title: t("org.domain"), dataIndex: "unicodeName", render: (v: string, d) => <Space wrap><bdi>{v}</bdi>{d.isDefault && <Tag color="blue">{t("org.default")}</Tag>}</Space> },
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
                  {!d.isDefault && (
                    <Popconfirm title={t("org.remove_domain")} onConfirm={() => call.mutate({ path: `/admin/v1/domains/${d.id}`, method: "DELETE", key: "domains" })} okText={t("common.yes")} cancelText={t("common.no")}>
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
              <Button onClick={() => { call.mutate({ path: "/admin/v1/domains", method: "POST", body: { domain }, key: "domains" }); setDomain(""); }}>{t("org.add_domain")}</Button>
            </Space.Compact>
          </Space>
        )}
      </Card>

      <Card title={t("org.units")}>
        <Tree treeData={tree(null)} defaultExpandAll selectable={false} />
        {can("directory.org_units.write") && (
          <Space wrap style={{ marginBlockStart: 12 }}>
            <Select aria-label={t("org.parent")} allowClear placeholder={t("org.parent")} style={{ minWidth: 200 }} value={unitParent ?? undefined} onChange={(v) => setUnitParent(v ?? null)}
              options={(units.data ?? []).map((u) => ({ value: u.id, label: u.name }))} />
            <Space.Compact>
              <Input aria-label={t("org.add_unit")} placeholder={t("org.add_unit")} value={unit} onChange={(e) => setUnit(e.target.value)} />
              <Button onClick={() => { call.mutate({ path: "/admin/v1/org-units", method: "POST", body: { name: unit, parentId: unitParent }, key: "org-units" }); setUnit(""); }}>{t("common.add")}</Button>
            </Space.Compact>
          </Space>
        )}
      </Card>

      {can("licenses.read") && (
        <Card title={t("org.licenses")}>
          {(subs.data ?? []).some((s) => s.expiresSoon) && <Alert type="warning" showIcon style={{ marginBottom: 16 }} message={t("org.subscription_expiring")} />}
          <Table<Subscription> rowKey="sku" dataSource={subs.data ?? []} pagination={false} style={{ overflowX: "auto" }}
            columns={[
              { title: "SKU", dataIndex: "sku", render: (v: string) => <Tag>{v}</Tag> },
              { title: t("org.product"), dataIndex: "resource", render: (v: string | null) => v ?? "—" },
              { title: t("org.seats"), render: (_, s) => `${s.used} / ${s.seats}` },
              {
                title: t("org.valid_to"), dataIndex: "validTo",
                render: (v: string | null, s) => <>{v ? formatDateTime(v, prefs) : "—"} {s.isTrial && <Tag color="blue">{t("tenants.trial")}</Tag>} {s.expiresSoon && <Tag color="orange">{t("tenants.expires_soon")}</Tag>}</>,
              },
              { title: t("org.status"), dataIndex: "status" },
            ]} />
        </Card>
      )}

      {can("roles.read") && (
        <Card title={t("org.admin_roles")}>
          <Table<AdminRoleAssignment> rowKey="id" dataSource={roles.data ?? []} pagination={false} style={{ overflowX: "auto" }}
            columns={[
              { title: t("org.role"), dataIndex: "role", render: (v: string) => <Tag>{v}</Tag> },
              { title: t("user.upn"), dataIndex: "userPrincipalName", render: (v: string | null) => (v ? <bdi>{v}</bdi> : "—") },
              { title: t("org.scope"), render: (_, r) => (r.scope === "TENANT" ? t("org.scope_tenant") : unitName(r.orgUnitId)) },
              {
                title: t("common.actions"),
                render: (_, r) => can("roles.write") && (
                  <Popconfirm title={t("org.remove_role")} onConfirm={() => call.mutate({ path: `/admin/v1/admin-role-assignments/${r.id}`, method: "DELETE", key: "admin-roles" })} okText={t("common.yes")} cancelText={t("common.no")}>
                    <Button size="small" danger>{t("common.remove")}</Button>
                  </Popconfirm>
                ),
              },
            ]} />
          {can("roles.write") && (
            <Space wrap style={{ marginBlockStart: 12 }}>
              <Select aria-label={t("org.pick_person")} showSearch filterOption={false} onSearch={setQ} style={{ minWidth: 260 }} placeholder={t("org.pick_person")} value={roleUser ?? undefined}
                onChange={setRoleUser} options={people} />
              <Select aria-label={t("org.role")} style={{ minWidth: 200 }} value={role} onChange={setRole} options={adminRoles.map((r) => ({ value: r, label: r }))} />
              <Select aria-label={t("org.scope_tenant")} allowClear style={{ minWidth: 200 }} placeholder={t("org.scope_tenant")} value={roleUnit ?? undefined} onChange={(v) => setRoleUnit(v ?? null)}
                options={(units.data ?? []).map((u) => ({ value: u.id, label: u.name }))} />
              <Button disabled={!roleUser} onClick={() => call.mutate({
                path: "/admin/v1/admin-role-assignments", method: "POST", key: "admin-roles",
                body: { userId: roleUser!.split(":")[1], role, scope: roleUnit ? "ORG_UNIT" : "TENANT", orgUnitId: roleUnit },
              })}>{t("common.add")}</Button>
            </Space>
          )}
        </Card>
      )}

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

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Checkbox, Descriptions, Drawer, Form, Input, List, Popconfirm, Select, Space, Tag, Typography } from "antd";
import { ServicePlanChoices } from "../ServicePlanChoices";
import { PageTabs } from "../PageTabs";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type DirectoryUser, type Group, type License, type Me, type OrgUnit, type Page, type Subscription } from "../api/client";
import { deviceName } from "../readable";
import { formatDateTime, type DisplayPrefs } from "../format";
import { ExtensionValuesForm, SecurityAttributeValues } from "./ExtensionAttributes";

interface ProfileForm {
  displayName: string;
  givenName: string;
  familyName: string;
  jobTitle: string;
  department: string;
  office: string;
  mobilePhone: string;
  businessPhone: string;
  employeeId: string;
  usageLocation: string;
  employeeHireDate: string;
  employeeLeaveDate: string;
}

/** One person: profile, addresses, place in the organisation, groups, licences, security actions. */
export function UserDrawer({ id, me, prefs, onClose }: { id: string; me: Me; prefs: DisplayPrefs; onClose: () => void }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const canWrite = me.permissions.includes("directory.users.write");
  const canSecurity = me.permissions.includes("directory.users.security");
  const canLicenses = me.permissions.includes("licenses.write");
  const user = useQuery({ queryKey: ["user", id], queryFn: () => api<DirectoryUser>(`/admin/v1/users/${id}`) });
  const groups = useQuery({ queryKey: ["user", id, "groups"], queryFn: () => api<Group[]>(`/admin/v1/users/${id}/member-of`) });
  const licenses = useQuery({ queryKey: ["user", id, "licenses"], queryFn: () => api<License[]>(`/admin/v1/users/${id}/licenses`) });
  const units = useQuery({ queryKey: ["org-units"], queryFn: () => api<OrgUnit[]>("/admin/v1/org-units") });
  // docs/13 rows 2d, 6c (contract 1.40): the browsers the person signed in from; a lost laptop is forgotten here.
  const devices = useQuery({
    queryKey: ["user", id, "devices"],
    queryFn: () => api<{ id: string; lastSeenAt: string; ip: string | null; userAgent: string | null; rememberedUntil: string | null }[]>(`/admin/v1/users/${id}/devices`),
    enabled: canSecurity,
  });
  // docs/00 D165 (contract 1.82): a wrong or missing mailbox shows here, not only when the person asks where the reset link is.
  const mailProblems = useQuery({
    queryKey: ["user", id, "mail-problems"],
    queryFn: () => api<{ address: string; state: string; at: string; reason: string | null }[]>(`/admin/v1/users/${id}/mail-problems`),
    enabled: canSecurity,
  });
  // docs/00 D91 (docs/13 row 5h): temporary access pass — the code is in the create answer only.
  const pass = useQuery({
    queryKey: ["user", id, "access-pass"],
    queryFn: () => api<{ createdAt: string; startsAt: string; expiresAt: string; oneTime: boolean; usedAt: string | null; usable: boolean } | null>(`/admin/v1/users/${id}/access-pass`),
    enabled: canSecurity,
  });
  const [passMinutes, setPassMinutes] = useState(60);
  const [passOneTime, setPassOneTime] = useState(true);
  const [passCode, setPassCode] = useState<string | null>(null);
  const createPass = useMutation({
    mutationFn: () => api<{ code: string }>(`/admin/v1/users/${id}/access-pass`, { method: "POST", body: { lifetimeMinutes: passMinutes, oneTime: passOneTime } }),
    onSuccess: async (r) => { setPassCode(r.code); await qc.invalidateQueries({ queryKey: ["user", id, "access-pass"] }); },
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  // docs/00 D94 (docs/13 row 5j): a hardware OATH token, proved by the code it shows now.
  const [oath, setOath] = useState({ serial: "", secret: "", period: 30, digits: 6, code: "" });
  const importOath = useMutation({
    mutationFn: () => api(`/admin/v1/users/${id}/oath-tokens`, { method: "POST", body: oath }),
    onSuccess: () => { setOath({ serial: "", secret: "", period: 30, digits: 6, code: "" }); void message.success(t("user.oath_added")); },
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  const subs = useQuery({ queryKey: ["subscriptions"], queryFn: () => api<Subscription[]>("/admin/v1/subscriptions"), enabled: canLicenses });
  const [managerSearch, setManagerSearch] = useState("");
  const candidates = useQuery({
    queryKey: ["users", "pick", managerSearch],
    queryFn: () => api<Page<DirectoryUser>>(`/admin/v1/users?top=20&search=${encodeURIComponent(managerSearch)}`),
    enabled: managerSearch.length > 0,
  });
  const managerId = user.data?.managerId;
  const manager = useQuery({ queryKey: ["user", id, "manager", managerId], queryFn: () => api<DirectoryUser>(`/admin/v1/users/${id}/manager`), enabled: !!managerId, retry: false });
  const reports = useQuery({ queryKey: ["user", id, "direct-reports"], queryFn: () => api<DirectoryUser[]>(`/admin/v1/users/${id}/direct-reports`) });
  const [alias, setAlias] = useState("");
  const [newName, setNewName] = useState("");
  const [password, setPassword] = useState("");
  const done = async () => {
    void message.success(t("common.saved"));
    await qc.invalidateQueries({ queryKey: ["user", id] });
    await qc.invalidateQueries({ queryKey: ["users"] });
  };
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const call = useMutation({ mutationFn: (x: { path: string; method: string; body?: unknown }) => api<unknown>(x.path, { method: x.method, body: x.body }), onSuccess: done, onError });
  const send = (path: string, method: string, body?: unknown) => call.mutate({ path: `/admin/v1/users/${id}${path}`, method, body });

  const u = user.data;
  return (
    <Drawer open width={640} onClose={onClose} title={u?.displayName ?? "…"} destroyOnClose>
      {u && (
        <PageTabs
          items={[
            {
              key: "profile",
              label: t("user.tab_profile"),
              children: (
                <Form<ProfileForm>
                  layout="vertical"
                  disabled={!canWrite}
                  initialValues={{ ...u, displayName: u.displayName } as unknown as ProfileForm}
                  onFinish={(v) => send("", "PATCH", Object.fromEntries(Object.entries(v).map(([k, x]) => [k, x ?? ""])))}
                >
                  {(["displayName", "givenName", "familyName", "jobTitle", "department", "office", "mobilePhone", "businessPhone", "employeeId", "usageLocation"] as const).map((f) => (
                    <Form.Item key={f} name={f} label={t(`user.${f}`)}>
                      <Input maxLength={f === "usageLocation" ? 2 : 256} />
                    </Form.Item>
                  ))}
                  {/* docs/00 D115: the dates joiner and leaver lifecycle workflows count from. */}
                  {(["employeeHireDate", "employeeLeaveDate"] as const).map((f) => (
                    <Form.Item key={f} name={f} label={t(`user.${f}`)}>
                      <Input type="date" />
                    </Form.Item>
                  ))}
                  <Button type="primary" htmlType="submit" loading={call.isPending}>{t("common.save")}</Button>
                </Form>
              ),
            },
            {
              key: "extensions",
              label: t("ext.title"),
              children: (
                <Space direction="vertical" size="large" style={{ width: "100%" }}>
                  <ExtensionValuesForm values={u.extensions} disabled={!canWrite} saving={call.isPending} onSave={(extensions) => send("", "PATCH", { extensions })} />
                  {/* docs/00 D110: only for the attribute roles; one tab with the extension values keeps the tab row from overflowing. */}
                  {me.permissions.includes("directory.security_attributes.read") && (
                    <>
                      <Typography.Title level={5}>{t("csa.title")}</Typography.Title>
                      <SecurityAttributeValues userId={u.id} canWrite={me.permissions.includes("directory.security_attributes.write")} />
                    </>
                  )}
                </Space>
              ),
            },
            {
              key: "addresses",
              label: t("user.tab_addresses"),
              children: (
                <Space direction="vertical" style={{ width: "100%" }}>
                  {(mailProblems.data ?? []).length > 0 && (
                    <Alert showIcon type="warning" message={t("user.mail_problems")} style={{ overflowWrap: "anywhere" }}
                      description={mailProblems.data?.map((p) => (
                        <div key={p.address}>{t("user.mail_problem_row", { address: p.address, at: formatDateTime(p.at, prefs), reason: p.reason ?? "—" })}</div>
                      ))} />
                  )}
                  <List
                    dataSource={u.addresses}
                    renderItem={(a) => (
                      <List.Item actions={a.type === "ALIAS" && canWrite ? [
                        <Button key="rm" size="small" danger onClick={() => send(`/aliases/${encodeURIComponent(a.address)}`, "DELETE")}>{t("common.remove")}</Button>,
                      ] : []}>
                        <bdi>{a.address}</bdi> {a.type === "PRIMARY" && <Tag color="blue">{t("user.primary")}</Tag>}
                      </List.Item>
                    )}
                  />
                  {canWrite && (
                    <>
                      <Space.Compact style={{ width: "100%" }}>
                        <Input aria-label={t("user.add_alias")} placeholder={t("user.add_alias")} value={alias} onChange={(e) => setAlias(e.target.value)} />
                        <Button onClick={() => { send("/aliases", "POST", { address: alias }); setAlias(""); }}>{t("common.add")}</Button>
                      </Space.Compact>
                      <Typography.Text type="secondary">{t("user.rename_help")}</Typography.Text>
                      <Space.Compact style={{ width: "100%" }}>
                        <Input aria-label={t("user.rename")} placeholder={t("user.rename")} value={newName} onChange={(e) => setNewName(e.target.value)} />
                        <Button onClick={() => send("/rename", "POST", { userPrincipalName: newName })}>{t("user.rename")}</Button>
                      </Space.Compact>
                    </>
                  )}
                </Space>
              ),
            },
            {
              key: "org",
              label: t("user.tab_org"),
              children: (
                <Form layout="vertical" disabled={!canWrite}>
                  <Form.Item label={t("user.manager")}>
                    <Select aria-label={t("user.manager")}
                      showSearch
                      allowClear
                      filterOption={false}
                      onSearch={setManagerSearch}
                      value={u.managerId ?? undefined}
                      placeholder={t("user.manager_pick")}
                      options={[
                        ...(u.managerId ? [{ value: u.managerId, label: manager.data ? `${manager.data.displayName} (${manager.data.userPrincipalName})` : t("user.current_manager") }] : []),
                        ...(candidates.data?.items ?? []).filter((c) => c.id !== u.id && c.id !== u.managerId).map((c) => ({ value: c.id, label: `${c.displayName} (${c.userPrincipalName})` })),
                      ]}
                      onChange={(v) => send("/manager", "PUT", { managerId: v ?? null })}
                    />
                  </Form.Item>
                  {(reports.data ?? []).length > 0 && (
                    <Form.Item label={t("user.direct_reports", { count: reports.data!.length })}>
                      <ul style={{ margin: 0, paddingInlineStart: 20, maxHeight: 240, overflowY: "auto", overflowWrap: "anywhere" }} tabIndex={0} aria-label={t("user.direct_reports", { count: reports.data!.length })}>
                        {reports.data!.map((r) => <li key={r.id}>{r.displayName} ({r.userPrincipalName})</li>)}
                      </ul>
                    </Form.Item>
                  )}
                  <Form.Item label={t("user.org_unit")}>
                    <Select aria-label={t("user.org_unit")}
                      allowClear
                      value={u.orgUnitId ?? undefined}
                      options={(units.data ?? []).map((o) => ({ value: o.id, label: o.name }))}
                      onChange={(v) => send("/org-unit", "PUT", { orgUnitId: v ?? null })}
                    />
                  </Form.Item>
                  <Descriptions column={1} size="small">
                    <Descriptions.Item label={t("user.groups")}>{(groups.data ?? []).map((g) => <Tag key={g.id}>{g.displayName}</Tag>)}</Descriptions.Item>
                  </Descriptions>
                </Form>
              ),
            },
            {
              key: "licenses",
              label: t("user.licenses"),
              children: (
                <Space direction="vertical" style={{ width: "100%" }}>
                  <List
                    dataSource={licenses.data ?? []}
                    locale={{ emptyText: t("user.no_licenses") }}
                    renderItem={(l) => (
                      <List.Item actions={canLicenses && l.assignedVia.includes("direct") ? [
                        <Button key="rm" size="small" danger onClick={() => send(`/licenses/${encodeURIComponent(l.sku)}`, "DELETE")}>{t("common.remove")}</Button>,
                      ] : []}>
                        <Space direction="vertical" size="small">
                          <Space wrap>
                            <Tag>{l.sku}</Tag>
                            <Typography.Text type="secondary">{l.assignedVia.map((v) => (v === "direct" ? t("user.direct") : t("user.via_group"))).join(", ")}</Typography.Text>
                          </Space>
                          <ServicePlanChoices sku={l.sku} plans={l.plans} disabled={l.disabledPlans ?? l.plans.filter((p) => !p.enabled).map((p) => p.id)}
                            readOnly={!canLicenses || l.disabledPlans === null || call.isPending}
                            onChange={(disabledPlans) => send(`/licenses/${encodeURIComponent(l.sku)}`, "PUT", { disabledPlans })} />
                        </Space>
                      </List.Item>
                    )}
                  />
                  {canLicenses && (
                    <Select aria-label={t("user.assign_license")}
                      style={{ minWidth: 240 }}
                      placeholder={t("user.assign_license")}
                      value={null}
                      options={(subs.data ?? []).map((s) => ({ value: s.sku, label: `${s.sku} (${s.used}/${s.seats})`, disabled: s.used >= s.seats }))}
                      onChange={(sku) => sku && send("/licenses", "POST", { sku })}
                    />
                  )}
                </Space>
              ),
            },
            {
              key: "security",
              label: t("user.tab_security"),
              children: (
                <Space direction="vertical" style={{ width: "100%" }}>
                  <Descriptions column={1} size="small">
                    <Descriptions.Item label={t("user.last_sign_in")}>{formatDateTime(u.lastSignInAt, prefs)}</Descriptions.Item>
                  </Descriptions>
                  {canSecurity && (
                    <>
                      <Popconfirm title={t("user.reset_mfa_confirm")} onConfirm={() => send("/reset-mfa", "POST")} okText={t("common.yes")} cancelText={t("common.no")}>
                        <Button>{t("user.reset_mfa")}</Button>
                      </Popconfirm>
                      <Space.Compact style={{ width: "100%" }}>
                        <Input.Password aria-label={t("user.new_password")} placeholder={t("user.new_password")} value={password} onChange={(e) => setPassword(e.target.value)} />
                        <Button onClick={() => { send("/reset-password", "POST", { password, mustChange: true }); setPassword(""); }}>{t("user.reset_password")}</Button>
                      </Space.Compact>
                      <Button onClick={() => send("/revoke-sessions", "POST")}>{t("users.revoke_sessions")}</Button>
                      {u.accountType === "MEMBER" && (
                        <>
                          <Typography.Title level={5} style={{ marginTop: 8 }}>{t("user.access_pass")}</Typography.Title>
                          <Typography.Text type="secondary">
                            {pass.data
                              ? t(pass.data.usable ? "user.access_pass_live" : "user.access_pass_spent", { until: formatDateTime(pass.data.expiresAt, prefs) })
                              : t("user.access_pass_none")}
                          </Typography.Text>
                          {passCode && (
                            <Alert type="success" showIcon message={t("user.access_pass_code")}
                              description={<Typography.Text code copyable style={{ fontSize: 18 }}>{passCode}</Typography.Text>} />
                          )}
                          <Space wrap>
                            <Select aria-label={t("user.access_pass_lifetime")} value={passMinutes} onChange={setPassMinutes} style={{ minWidth: 140 }}
                              options={[60, 240, 480, 1440].map((m) => ({ value: m, label: t("user.access_pass_hours", { count: m / 60 }) }))} />
                            <Checkbox checked={passOneTime} onChange={(e) => setPassOneTime(e.target.checked)}>{t("user.access_pass_one_time")}</Checkbox>
                            <Button onClick={() => createPass.mutate()} loading={createPass.isPending}>{t("user.access_pass_create")}</Button>
                            {pass.data && (
                              <Popconfirm title={t("user.access_pass_delete_confirm")} onConfirm={() => { setPassCode(null); send("/access-pass", "DELETE"); }}
                                okText={t("common.yes")} cancelText={t("common.no")}>
                                <Button danger>{t("user.access_pass_delete")}</Button>
                              </Popconfirm>
                            )}
                          </Space>
                        </>
                      )}
                      {u.accountType === "MEMBER" && (
                        <>
                          <Typography.Title level={5} style={{ marginTop: 8 }}>{t("user.oath")}</Typography.Title>
                          <Typography.Text type="secondary">{t("user.oath_intro")}</Typography.Text>
                          <Space wrap>
                            <Input aria-label={t("user.oath_serial")} placeholder={t("user.oath_serial")} value={oath.serial} onChange={(e) => setOath({ ...oath, serial: e.target.value })} style={{ width: 160 }} />
                            <Input.Password aria-label={t("user.oath_secret")} placeholder={t("user.oath_secret")} value={oath.secret} onChange={(e) => setOath({ ...oath, secret: e.target.value })} style={{ width: 220 }} />
                            <Select aria-label={t("user.oath_period")} value={oath.period} onChange={(v) => setOath({ ...oath, period: v })} options={[30, 60].map((v) => ({ value: v, label: t("user.oath_seconds", { count: v }) }))} />
                            <Select aria-label={t("user.oath_digits")} value={oath.digits} onChange={(v) => setOath({ ...oath, digits: v })} options={[6, 8].map((v) => ({ value: v, label: t("user.oath_digit_count", { count: v }) }))} />
                            <Input aria-label={t("user.oath_code")} placeholder={t("user.oath_code")} value={oath.code} onChange={(e) => setOath({ ...oath, code: e.target.value })} style={{ width: 140 }} inputMode="numeric" autoComplete="one-time-code" />
                            <Button onClick={() => importOath.mutate()} loading={importOath.isPending} disabled={!oath.serial || !oath.secret || !oath.code}>{t("user.oath_add")}</Button>
                          </Space>
                        </>
                      )}
                      <Typography.Title level={5} style={{ marginTop: 8 }}>{t("user.devices")}</Typography.Title>
                      <List
                        size="small" dataSource={devices.data ?? []} loading={devices.isPending} locale={{ emptyText: t("user.devices_none") }}
                        renderItem={(d) => (
                          <List.Item actions={[
                            <Popconfirm key="forget" title={t("user.device_forget_confirm")} onConfirm={() => send(`/devices/${d.id}`, "DELETE")} okText={t("common.yes")} cancelText={t("common.no")}>
                              <Button size="small">{t("user.device_forget")}</Button>
                            </Popconfirm>,
                          ]}>
                            <List.Item.Meta
                              title={<Typography.Text ellipsis style={{ maxWidth: 360 }} title={d.userAgent ?? undefined}>{deviceName(t, d.userAgent)}</Typography.Text>}
                              description={`${formatDateTime(d.lastSeenAt, prefs)} · ${d.ip ?? "—"}${d.rememberedUntil ? " · " + t("user.device_remembered") : ""}`}
                            />
                          </List.Item>
                        )}
                      />
                    </>
                  )}
                  {canWrite && u.id !== me.user.id && u.accountType === "MEMBER" && u.source !== "SCIM" && u.source !== "LDAP_SYNC" && (
                    <Popconfirm title={t("user.to_shared_confirm")} onConfirm={() => send("/convert-to-shared-mailbox", "POST", { managerId: null })} okText={t("common.yes")} cancelText={t("common.no")}>
                      <Button>{t("user.to_shared")}</Button>
                    </Popconfirm>
                  )}
                  {canWrite && u.id !== me.user.id && (
                    <Popconfirm title={t("users.delete_confirm", { count: 1 })} onConfirm={() => { send("", "DELETE"); onClose(); }} okText={t("common.yes")} cancelText={t("common.no")}>
                      <Button danger>{t("users.delete")}</Button>
                    </Popconfirm>
                  )}
                </Space>
              ),
            },
          ]}
        />
      )}
    </Drawer>
  );
}

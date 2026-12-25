import { useState } from "react";
import { useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, Checkbox, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type DirectoryUser, type Group, type Me, type Page } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";
import { AccessReviewsCard } from "./AccessReviewsCard";
import { AccessPackagesCard } from "./AccessPackagesCard";

interface PrincipalSet { users?: string[]; groups?: string[]; roles?: string[] }
interface Conditions {
  users: { all: boolean; include?: PrincipalSet; exclude?: PrincipalSet };
  applications: { all: boolean; include?: string[]; exclude?: string[] };
  locations?: { include?: string[]; exclude?: string[] } | null;
  clientTypes?: string[] | null;
  signInRisk?: string[] | null;
  /** docs/00 D99: none, low, medium, high. */
  userRisk?: string[] | null;
  platforms?: { include?: string[]; exclude?: string[] } | null;
}
// docs/00 D95: device platforms read from the User-Agent.
const PLATFORMS = ["android", "ios", "windows", "macos", "linux", "other"];
interface Policy {
  id: string;
  name: string;
  state: string;
  conditions: Conditions;
  grant: { block: boolean; requireMfa: boolean; requirePhishingResistant: boolean; requireTermsOfUse?: string | null; requireAuthenticationStrength?: string | null; requirePasswordChange?: boolean };
  session: { signInFrequencyHours?: number | null; disableRememberDevice: boolean; neverPersistentBrowser?: boolean };
}
interface Location { id: string; name: string; ipRanges: string[]; trusted: boolean }
// docs/00 D96: terms of use a policy can require.
interface Terms { id: string; name: string; text: string; version: number; acceptedCurrentVersion: number }
// docs/00 D99: risky users.
interface RiskyUser { userId: string; userPrincipalName: string; displayName: string; level: string; state: string; reason: string; detectedAt: string; changedAt: string }
// docs/00 D98: custom authentication strengths.
interface Strength { id: string; name: string; combinations: string[] }
interface Acceptance { userId: string; userPrincipalName: string; displayName: string; version: number; acceptedAt: string }
interface Setup { policies: Policy[]; locations: Location[]; emergencyAccounts: string[] }
interface Decision { block: boolean; requiredAcr: string | null; risk: string; emergencyAccount: boolean; policies: { id: string; name: string; state: string; result: string }[] }

const emptyPolicy = (): Policy => ({
  id: "", name: "", state: "REPORT_ONLY",
  conditions: { users: { all: true, exclude: { groups: [] } }, applications: { all: true }, locations: null, clientTypes: [], signInRisk: [] },
  grant: { block: false, requireMfa: true, requirePhishingResistant: false },
  session: { signInFrequencyHours: null, disableRememberDevice: false, neverPersistentBrowser: false },
});

/** PROMPT 6.6: conditional access — policies, named locations, emergency accounts, and "what if". */
export function AccessPage({ me, prefs }: { me: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const canWrite = me.permissions.includes("policies.write");
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const setup = useQuery({ queryKey: ["access"], queryFn: () => api<Setup>("/admin/v1/access") });
  const groups = useQuery({ queryKey: ["groups", "all-for-access"], queryFn: () => api<Page<Group>>("/admin/v1/groups?top=200") });
  const apps = useQuery({ queryKey: ["apps"], queryFn: () => api<{ clientId: string; name: string }[]>("/admin/v1/applications"), enabled: me.permissions.includes("apps.read") });
  const [q, setQ] = useState("");
  const people = useQuery({ queryKey: ["users", "pick", q], queryFn: () => api<Page<DirectoryUser>>(`/admin/v1/users?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 });
  const [draft, setDraft] = useState<Policy | null>(null);
  const [loc, setLoc] = useState<{ id?: string; name: string; ranges: string; trusted: boolean } | null>(null);
  const [emergency, setEmergency] = useState<string[] | null>(null);
  const [whatIf, setWhatIf] = useState<{ userId?: string; clientId?: string; ip: string; clientType: string }>({ ip: "", clientType: "browser" });
  const [answer, setAnswer] = useState<Decision | null>(null);
  const terms = useQuery({ queryKey: ["access", "terms"], queryFn: () => api<Terms[]>("/admin/v1/access/terms") });
  const [riskHistory, setRiskHistory] = useState(false);
  const risky = useQuery({ queryKey: ["access", "risky", riskHistory], queryFn: () => api<RiskyUser[]>(`/admin/v1/access/risky-users${riskHistory ? "?all=true" : ""}`) });
  const strengths = useQuery({ queryKey: ["access", "strengths"], queryFn: () => api<{ strengths: Strength[]; combinations: string[] }>("/admin/v1/access/authentication-strengths") });
  const [strengthDraft, setStrengthDraft] = useState<{ id?: string; name: string; combinations: string[] } | null>(null);
  const [termsDraft, setTermsDraft] = useState<{ id?: string; name: string; text: string } | null>(null);
  const [acceptancesOf, setAcceptancesOf] = useState<Terms | null>(null);
  const acceptances = useQuery({ queryKey: ["access", "terms", acceptancesOf?.id], queryFn: () => api<Acceptance[]>(`/admin/v1/access/terms/${acceptancesOf!.id}/acceptances`), enabled: !!acceptancesOf });
  const refresh = () => qc.invalidateQueries({ queryKey: ["access"] });
  const call = useMutation({
    mutationFn: (x: { path: string; method: string; body?: unknown }) => api<unknown>(x.path, { method: x.method, body: x.body }),
    onSuccess: async () => { void message.success(t("guests.saved")); setDraft(null); setLoc(null); setEmergency(null); setTermsDraft(null); setStrengthDraft(null); await refresh(); },
    onError,
  });
  const ask = useMutation({
    mutationFn: () => api<Decision>("/admin/v1/access/what-if", { method: "POST", body: { ...whatIf, ip: whatIf.ip || null } }),
    onSuccess: setAnswer,
    onError,
  });
  const locations = setup.data?.locations ?? [];
  const locationOptions = [{ value: "any", label: t("access.any_location") }, { value: "trusted", label: t("access.trusted") }, ...locations.map((l) => ({ value: l.id, label: l.name }))];
  const appOptions = [{ value: "blueid", label: "BlueID" }, ...(apps.data ?? []).map((a) => ({ value: a.clientId, label: a.name }))];
  const groupOptions = (groups.data?.items ?? []).map((g) => ({ value: g.id, label: g.displayName }));
  const emergencyIds = setup.data?.emergencyAccounts ?? [];
  const emergencyPeople = useQueries({ queries: emergencyIds.map((id) => ({ queryKey: ["user", id], queryFn: () => api<DirectoryUser>(`/admin/v1/users/${id}`) })) });
  const personOptions = (people.data?.items ?? []).map((u) => ({ value: u.id, label: `${u.displayName} (${u.userPrincipalName})` }));
  const stateTag = (s: string) => <Tag color={s === "ON" ? "green" : s === "REPORT_ONLY" ? "blue" : "default"}>{t(`access.state_${s.toLowerCase()}`)}</Tag>;
  const effect = (p: Policy) => [
    p.grant.block && t("access.block"), p.grant.requireMfa && t("access.require_mfa"), p.grant.requirePhishingResistant && t("access.require_phr"),
    p.grant.requirePasswordChange && t("access.require_password_change"),
    p.grant.requireAuthenticationStrength && t("access.require_strength_named", { name: strengths.data?.strengths.find((x) => x.id === p.grant.requireAuthenticationStrength)?.name ?? "?" }),
    p.grant.requireTermsOfUse && t("access.require_terms_named", { name: terms.data?.find((x) => x.id === p.grant.requireTermsOfUse)?.name ?? "?" }),
    p.session.signInFrequencyHours && t("access.frequency_n", { hours: p.session.signInFrequencyHours }), p.session.disableRememberDevice && t("access.no_remember"), p.session.neverPersistentBrowser && t("access.never_persistent"),
  ].filter(Boolean).join(" · ");

  const save = (p: Policy) => call.mutate({
    path: p.id ? `/admin/v1/access/policies/${p.id}` : "/admin/v1/access/policies",
    method: p.id ? "PUT" : "POST",
    body: { name: p.name, state: p.state, conditions: p.conditions, grant: p.grant, session: p.session },
  });

  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("access.title")}</Typography.Title>
      <Card title={t("access.policies")} extra={canWrite && <Button onClick={() => setDraft(emptyPolicy())}>{t("access.new")}</Button>}>
        <Table<Policy> rowKey="id" dataSource={setup.data?.policies ?? []} loading={setup.isPending} pagination={false} style={{ overflowX: "auto" }}
          columns={[
            { title: t("apps.name"), dataIndex: "name", render: (v: string) => <bdi>{v}</bdi> },
            { title: t("guests.state"), dataIndex: "state", render: stateTag },
            { title: t("access.effect"), render: (_, p) => effect(p) },
            {
              title: t("common.actions"),
              render: (_, p) => canWrite && (
                <Space wrap>
                  <Button size="small" onClick={() => setDraft(structuredClone(p))}>{t("access.edit")}</Button>
                  <Popconfirm title={t("access.delete_confirm")} onConfirm={() => call.mutate({ path: `/admin/v1/access/policies/${p.id}`, method: "DELETE" })} okText={t("common.yes")} cancelText={t("common.no")}>
                    <Button size="small" danger>{t("common.remove")}</Button>
                  </Popconfirm>
                </Space>
              ),
            },
          ]} />
      </Card>

      <Card title={t("access.what_if")}>
        <Form layout="vertical">
          <Form.Item label={t("logs.user")} htmlFor="wi-user">
            <Select id="wi-user" showSearch filterOption={false} onSearch={setQ} options={personOptions} value={whatIf.userId} onChange={(v: string) => setWhatIf({ ...whatIf, userId: v })} style={{ maxWidth: 420 }} />
          </Form.Item>
          <Form.Item label={t("activity.app")} htmlFor="wi-app">
            <Select id="wi-app" allowClear options={appOptions} value={whatIf.clientId} onChange={(v: string) => setWhatIf({ ...whatIf, clientId: v })} style={{ maxWidth: 420 }} />
          </Form.Item>
          <Form.Item label={t("session.ip")} htmlFor="wi-ip"><Input id="wi-ip" value={whatIf.ip} onChange={(e) => setWhatIf({ ...whatIf, ip: e.target.value })} style={{ maxWidth: 260 }} /></Form.Item>
          <Form.Item label={t("access.client_type")} htmlFor="wi-type">
            <Select id="wi-type" value={whatIf.clientType} onChange={(v: string) => setWhatIf({ ...whatIf, clientType: v })} style={{ maxWidth: 260 }}
              options={["browser", "mobileDesktop", "legacy"].map((c) => ({ value: c, label: t(`access.ct_${c}`) }))} />
          </Form.Item>
          <Button onClick={() => ask.mutate()} disabled={!whatIf.userId} loading={ask.isPending}>{t("access.evaluate")}</Button>
        </Form>
        {answer && (
          <Space direction="vertical" style={{ marginTop: 16, width: "100%" }}>
            <Typography.Text strong>
              {answer.emergencyAccount ? t("access.emergency_result") : answer.block ? t("access.would_block") : answer.requiredAcr ? t("access.would_require", { acr: answer.requiredAcr }) : t("access.would_allow")}
              {" · "}{t("access.risk")}: {answer.risk}
            </Typography.Text>
            <Table rowKey="id" size="small" pagination={false} dataSource={answer.policies} style={{ overflowX: "auto" }}
              columns={[
                { title: t("apps.name"), dataIndex: "name" },
                { title: t("guests.state"), dataIndex: "state", render: stateTag },
                { title: t("logs.result"), dataIndex: "result", render: (v: string) => <Tag color={v === "notApplied" ? "default" : v === "granted" ? "green" : "red"}>{t(`access.r_${v}`)}</Tag> },
              ]} />
          </Space>
        )}
      </Card>

      <Card title={t("access.locations")} extra={canWrite && <Button onClick={() => setLoc({ name: "", ranges: "", trusted: true })}>{t("access.new_location")}</Button>}>
        <Table<Location> rowKey="id" dataSource={locations} pagination={false} style={{ overflowX: "auto" }}
          columns={[
            { title: t("apps.name"), dataIndex: "name" },
            { title: t("access.ranges"), dataIndex: "ipRanges", render: (v: string[]) => <Typography.Text style={{ wordBreak: "break-all" }}>{v.join(", ")}</Typography.Text> },
            { title: t("access.trusted"), dataIndex: "trusted", render: (v: boolean) => (v ? <Tag color="green">{t("common.yes")}</Tag> : "—") },
            { title: t("common.actions"), render: (_, l) => canWrite && (
              <Space wrap>
                <Button size="small" onClick={() => setLoc({ id: l.id, name: l.name, ranges: l.ipRanges.join("\n"), trusted: l.trusted })}>{t("common.edit")}</Button>
                <Button size="small" danger onClick={() => call.mutate({ path: `/admin/v1/access/locations/${l.id}`, method: "DELETE" })}>{t("common.remove")}</Button>
              </Space>
            ) },
          ]} />
      </Card>

      <Card title={t("access.risky_users")} extra={<Checkbox checked={riskHistory} onChange={(e) => setRiskHistory(e.target.checked)}>{t("access.risky_history")}</Checkbox>}>
        <Typography.Paragraph type="secondary">{t("access.risky_intro")}</Typography.Paragraph>
        <Table<RiskyUser> rowKey="userId" dataSource={risky.data ?? []} pagination={{ pageSize: 20, hideOnSinglePage: true }} scroll={{ x: 760 }}
          columns={[
            { title: t("apps.name"), render: (_, x) => <><div>{x.displayName}</div><Typography.Text type="secondary">{x.userPrincipalName}</Typography.Text></> },
            { title: t("access.risk_level"), dataIndex: "level", render: (v: string) => <Tag color={v === "HIGH" ? "red" : v === "MEDIUM" ? "orange" : "default"}>{t(`access.risk_${v.toLowerCase()}`)}</Tag> },
            { title: t("access.risk_state"), dataIndex: "state", render: (v: string) => t(`access.rs_${v}`) },
            { title: t("access.risk_reason"), dataIndex: "reason", render: (v: string) => t(`access.rr_${v}`) },
            { title: t("access.risk_changed"), dataIndex: "changedAt", render: (v: string) => formatDateTime(v, prefs) },
            { title: t("common.actions"), render: (_, x) => canWrite && (x.state === "AT_RISK" || x.state === "CONFIRMED_COMPROMISED") && (
              <Space wrap>
                {x.state === "AT_RISK" && (
                  <Popconfirm title={t("access.confirm_compromised_q")} onConfirm={() => call.mutate({ path: `/admin/v1/access/risky-users/${x.userId}/confirm-compromised`, method: "POST" })}>
                    <Button size="small" danger>{t("access.confirm_compromised")}</Button>
                  </Popconfirm>
                )}
                <Button size="small" onClick={() => call.mutate({ path: `/admin/v1/access/risky-users/${x.userId}/dismiss`, method: "POST" })}>{t("access.dismiss_risk")}</Button>
              </Space>
            ) },
          ]} />
      </Card>

      <Card title={t("access.strengths")} extra={canWrite && <Button onClick={() => setStrengthDraft({ name: "", combinations: [] })}>{t("access.new_strength")}</Button>}>
        <Typography.Paragraph type="secondary">{t("access.strengths_intro")}</Typography.Paragraph>
        <Table<Strength> rowKey="id" dataSource={strengths.data?.strengths ?? []} pagination={false} style={{ overflowX: "auto" }}
          columns={[
            { title: t("apps.name"), dataIndex: "name" },
            { title: t("access.combinations"), dataIndex: "combinations", render: (v: string[]) => v.map((c) => <Tag key={c}>{t(`access.combo_${c.replace(/[^a-zA-Z]/g, "_")}`)}</Tag>) },
            { title: t("common.actions"), render: (_, x) => canWrite && (
              <Space wrap>
                <Button size="small" onClick={() => setStrengthDraft({ id: x.id, name: x.name, combinations: x.combinations })}>{t("common.edit")}</Button>
                <Popconfirm title={t("access.strength_remove_confirm")} onConfirm={() => call.mutate({ path: `/admin/v1/access/authentication-strengths/${x.id}`, method: "DELETE" })}>
                  <Button size="small" danger>{t("common.remove")}</Button>
                </Popconfirm>
              </Space>
            ) },
          ]} />
      </Card>

      <Card title={t("access.terms")} extra={canWrite && <Button onClick={() => setTermsDraft({ name: "", text: "" })}>{t("access.new_terms")}</Button>}>
        <Typography.Paragraph type="secondary">{t("access.terms_intro")}</Typography.Paragraph>
        <Table<Terms> rowKey="id" dataSource={terms.data ?? []} pagination={false} style={{ overflowX: "auto" }}
          columns={[
            { title: t("apps.name"), dataIndex: "name" },
            { title: t("access.terms_version"), dataIndex: "version" },
            { title: t("access.terms_accepted"), dataIndex: "acceptedCurrentVersion" },
            { title: t("common.actions"), render: (_, x) => (
              <Space wrap>
                <Button size="small" onClick={() => setAcceptancesOf(x)}>{t("access.terms_who")}</Button>
                {canWrite && <Button size="small" onClick={() => setTermsDraft({ id: x.id, name: x.name, text: x.text })}>{t("common.edit")}</Button>}
                {canWrite && <Popconfirm title={t("access.terms_remove_confirm")} onConfirm={() => call.mutate({ path: `/admin/v1/access/terms/${x.id}`, method: "DELETE" })}>
                  <Button size="small" danger>{t("common.remove")}</Button>
                </Popconfirm>}
              </Space>
            ) },
          ]} />
      </Card>

      <Card title={t("access.emergency")}>
        <Typography.Paragraph type="secondary">{t("access.emergency_intro")}</Typography.Paragraph>
        {emergencyIds.length === 0 && setup.data && <Alert type="warning" showIcon style={{ marginBottom: 12 }} message={t("access.emergency_none")} />}
        <Space wrap style={{ marginBottom: 12 }}>
          {emergencyPeople.map((p, i) => (
            <Tag key={emergencyIds[i]} color={p.data && p.data.status !== "ACTIVE" ? "red" : "default"}>{p.data ? `${p.data.displayName} (${p.data.userPrincipalName})` : "…"}</Tag>
          ))}
        </Space>
        {canWrite && (
          <Space wrap>
            <Select mode="multiple" showSearch filterOption={false} onSearch={setQ} options={personOptions} value={emergency ?? []} onChange={setEmergency}
              style={{ minWidth: 280 }} placeholder={t("access.pick_admins")} aria-label={t("access.pick_admins")} />
            <Button disabled={!emergency?.length} onClick={() => call.mutate({ path: "/admin/v1/access/emergency-accounts", method: "PUT", body: { userIds: emergency } })}>{t("common.save")}</Button>
          </Space>
        )}
      </Card>

      <Modal open={draft !== null} title={draft?.id ? t("access.edit") : t("access.new")} width={640} onCancel={() => setDraft(null)} okText={t("common.save")} cancelText={t("common.cancel")}
        okButtonProps={{ loading: call.isPending, disabled: !draft?.name }} onOk={() => draft && save(draft)} destroyOnClose>
        {draft && (
          <Form layout="vertical">
            <Form.Item label={t("apps.name")} htmlFor="p-name"><Input id="p-name" value={draft.name} maxLength={200} onChange={(e) => setDraft({ ...draft, name: e.target.value })} /></Form.Item>
            <Form.Item label={t("guests.state")} htmlFor="p-state">
              <Select id="p-state" value={draft.state} onChange={(v: string) => setDraft({ ...draft, state: v })}
                options={["REPORT_ONLY", "ON", "OFF"].map((s) => ({ value: s, label: t(`access.state_${s.toLowerCase()}`) }))} />
            </Form.Item>
            <Form.Item label={t("access.users")}>
              <Space direction="vertical" style={{ width: "100%" }}>
                <Switch checked={draft.conditions.users.all} onChange={(v) => setDraft({ ...draft, conditions: { ...draft.conditions, users: { ...draft.conditions.users, all: v } } })} checkedChildren={t("access.everyone")} unCheckedChildren={t("access.chosen")} />
                {!draft.conditions.users.all && (
                  <Select mode="multiple" options={groupOptions} value={draft.conditions.users.include?.groups ?? []} placeholder={t("access.include_groups")} aria-label={t("access.include_groups")}
                    onChange={(v: string[]) => setDraft({ ...draft, conditions: { ...draft.conditions, users: { ...draft.conditions.users, include: { ...draft.conditions.users.include, groups: v } } } })} />
                )}
                <Select mode="multiple" options={groupOptions} value={draft.conditions.users.exclude?.groups ?? []} placeholder={t("access.exclude_groups")} aria-label={t("access.exclude_groups")}
                  onChange={(v: string[]) => setDraft({ ...draft, conditions: { ...draft.conditions, users: { ...draft.conditions.users, exclude: { ...draft.conditions.users.exclude, groups: v } } } })} />
              </Space>
            </Form.Item>
            <Form.Item label={t("access.apps")}>
              <Space direction="vertical" style={{ width: "100%" }}>
                <Switch checked={draft.conditions.applications.all} onChange={(v) => setDraft({ ...draft, conditions: { ...draft.conditions, applications: { ...draft.conditions.applications, all: v } } })} checkedChildren={t("access.all_apps")} unCheckedChildren={t("access.chosen")} />
                {!draft.conditions.applications.all && (
                  <Select mode="tags" options={appOptions} value={draft.conditions.applications.include ?? []} aria-label={t("access.apps")}
                    onChange={(v: string[]) => setDraft({ ...draft, conditions: { ...draft.conditions, applications: { ...draft.conditions.applications, include: v } } })} />
                )}
              </Space>
            </Form.Item>
            <Form.Item label={t("access.locations")}>
              <Space direction="vertical" style={{ width: "100%" }}>
                <Select mode="multiple" options={locationOptions} value={draft.conditions.locations?.include ?? []} placeholder={t("access.include_locations")} aria-label={t("access.include_locations")}
                  onChange={(v: string[]) => setDraft({ ...draft, conditions: { ...draft.conditions, locations: { ...draft.conditions.locations, include: v } } })} />
                <Select mode="multiple" options={locationOptions} value={draft.conditions.locations?.exclude ?? []} placeholder={t("access.exclude_locations")} aria-label={t("access.exclude_locations")}
                  onChange={(v: string[]) => setDraft({ ...draft, conditions: { ...draft.conditions, locations: { ...draft.conditions.locations, exclude: v } } })} />
              </Space>
            </Form.Item>
            <Form.Item label={t("access.client_type")}>
              <Checkbox.Group value={draft.conditions.clientTypes ?? []} onChange={(v) => setDraft({ ...draft, conditions: { ...draft.conditions, clientTypes: v as string[] } })}
                options={["browser", "mobileDesktop", "legacy"].map((c) => ({ value: c, label: t(`access.ct_${c}`) }))} />
            </Form.Item>
            <Form.Item label={t("access.risk")}>
              <Checkbox.Group value={draft.conditions.signInRisk ?? []} onChange={(v) => setDraft({ ...draft, conditions: { ...draft.conditions, signInRisk: v as string[] } })}
                options={["low", "medium", "high"].map((c) => ({ value: c, label: t(`access.risk_${c}`) }))} />
            </Form.Item>
            <Form.Item label={t("access.user_risk")}>
              <Checkbox.Group value={draft.conditions.userRisk ?? []} onChange={(v) => setDraft({ ...draft, conditions: { ...draft.conditions, userRisk: v as string[] } })}
                options={["none", "low", "medium", "high"].map((c) => ({ value: c, label: t(`access.risk_${c}`) }))} />
            </Form.Item>
            <Form.Item label={t("access.platforms")} extra={t("access.platforms_help")}>
              <Space wrap>
                <Select mode="multiple" style={{ minWidth: 200 }} placeholder={t("access.platforms_any")} aria-label={t("access.platforms_include")}
                  options={["any", ...PLATFORMS].map((p) => ({ value: p, label: t(`access.pf_${p}`) }))} value={draft.conditions.platforms?.include ?? []}
                  onChange={(v: string[]) => setDraft({ ...draft, conditions: { ...draft.conditions, platforms: { ...draft.conditions.platforms, include: v } } })} />
                <Select mode="multiple" style={{ minWidth: 200 }} placeholder={t("access.platforms_exclude")} aria-label={t("access.platforms_exclude")}
                  options={PLATFORMS.map((p) => ({ value: p, label: t(`access.pf_${p}`) }))} value={draft.conditions.platforms?.exclude ?? []}
                  onChange={(v: string[]) => setDraft({ ...draft, conditions: { ...draft.conditions, platforms: { ...draft.conditions.platforms, exclude: v } } })} />
              </Space>
            </Form.Item>
            <Form.Item label={t("access.grant")}>
              <Space direction="vertical">
                <Checkbox checked={draft.grant.block} onChange={(e) => setDraft({ ...draft, grant: { ...draft.grant, block: e.target.checked } })}>{t("access.block")}</Checkbox>
                <Checkbox checked={draft.grant.requireMfa} onChange={(e) => setDraft({ ...draft, grant: { ...draft.grant, requireMfa: e.target.checked } })}>{t("access.require_mfa")}</Checkbox>
                <Checkbox checked={draft.grant.requirePhishingResistant} onChange={(e) => setDraft({ ...draft, grant: { ...draft.grant, requirePhishingResistant: e.target.checked } })}>{t("access.require_phr")}</Checkbox>
                {/* docs/00 D119: only with a user risk condition and a second factor; the server says so too. */}
                <Checkbox checked={!!draft.grant.requirePasswordChange} aria-describedby="p-pwchange-help" onChange={(e) => setDraft({ ...draft, grant: { ...draft.grant, requirePasswordChange: e.target.checked } })}>{t("access.require_password_change")}</Checkbox>
                <Typography.Text type="secondary" id="p-pwchange-help">{t("access.require_password_change_help")}</Typography.Text>
                <Select allowClear style={{ minWidth: 240 }} placeholder={t("access.require_strength")} aria-label={t("access.require_strength")}
                  options={(strengths.data?.strengths ?? []).map((x) => ({ value: x.id, label: x.name }))} value={draft.grant.requireAuthenticationStrength ?? undefined}
                  onChange={(v?: string) => setDraft({ ...draft, grant: { ...draft.grant, requireAuthenticationStrength: v ?? null } })} />
                <Select allowClear style={{ minWidth: 240 }} placeholder={t("access.require_terms")} aria-label={t("access.require_terms")}
                  options={(terms.data ?? []).map((x) => ({ value: x.id, label: x.name }))} value={draft.grant.requireTermsOfUse ?? undefined}
                  onChange={(v?: string) => setDraft({ ...draft, grant: { ...draft.grant, requireTermsOfUse: v ?? null } })} />
              </Space>
            </Form.Item>
            <Form.Item label={t("access.frequency")} htmlFor="p-freq">
              <InputNumber id="p-freq" min={1} max={8760} value={draft.session.signInFrequencyHours ?? null} onChange={(v) => setDraft({ ...draft, session: { ...draft.session, signInFrequencyHours: v ?? null } })} />
            </Form.Item>
            <Checkbox checked={draft.session.disableRememberDevice} onChange={(e) => setDraft({ ...draft, session: { ...draft.session, disableRememberDevice: e.target.checked } })}>{t("access.no_remember")}</Checkbox>
            <Checkbox checked={!!draft.session.neverPersistentBrowser} onChange={(e) => setDraft({ ...draft, session: { ...draft.session, neverPersistentBrowser: e.target.checked } })}>{t("access.never_persistent")}</Checkbox>
          </Form>
        )}
      </Modal>

      <Modal open={strengthDraft !== null} title={strengthDraft?.id ? t("common.edit") : t("access.new_strength")} onCancel={() => setStrengthDraft(null)}
        okText={t("common.save")} cancelText={t("common.cancel")} destroyOnClose okButtonProps={{ disabled: !strengthDraft?.name || !strengthDraft.combinations.length, loading: call.isPending }}
        onOk={() => strengthDraft && call.mutate({ path: strengthDraft.id ? `/admin/v1/access/authentication-strengths/${strengthDraft.id}` : "/admin/v1/access/authentication-strengths",
          method: strengthDraft.id ? "PUT" : "POST", body: { name: strengthDraft.name, combinations: strengthDraft.combinations } })}>
        {strengthDraft && (
          <Form layout="vertical">
            <Form.Item label={t("apps.name")} htmlFor="s-name"><Input id="s-name" maxLength={200} value={strengthDraft.name} onChange={(e) => setStrengthDraft({ ...strengthDraft, name: e.target.value })} /></Form.Item>
            <Form.Item label={t("access.combinations")} extra={t("access.combinations_help")}>
              <Checkbox.Group value={strengthDraft.combinations} onChange={(v) => setStrengthDraft({ ...strengthDraft, combinations: v as string[] })}
                options={(strengths.data?.combinations ?? []).map((c) => ({ value: c, label: t(`access.combo_${c.replace(/[^a-zA-Z]/g, "_")}`) }))} />
            </Form.Item>
          </Form>
        )}
      </Modal>

      <Modal open={termsDraft !== null} title={termsDraft?.id ? t("common.edit") : t("access.new_terms")} width={640} onCancel={() => setTermsDraft(null)}
        okText={t("common.save")} cancelText={t("common.cancel")} destroyOnClose okButtonProps={{ disabled: !termsDraft?.name || !termsDraft.text.trim(), loading: call.isPending }}
        onOk={() => termsDraft && call.mutate({ path: termsDraft.id ? `/admin/v1/access/terms/${termsDraft.id}` : "/admin/v1/access/terms", method: termsDraft.id ? "PUT" : "POST",
          body: { name: termsDraft.name, text: termsDraft.text } })}>
        {termsDraft && (
          <Form layout="vertical">
            <Form.Item label={t("apps.name")} htmlFor="t-name"><Input id="t-name" maxLength={200} value={termsDraft.name} onChange={(e) => setTermsDraft({ ...termsDraft, name: e.target.value })} /></Form.Item>
            <Form.Item label={t("access.terms_text")} htmlFor="t-text" extra={t("access.terms_text_help")}>
              <Input.TextArea id="t-text" rows={10} maxLength={50000} value={termsDraft.text} onChange={(e) => setTermsDraft({ ...termsDraft, text: e.target.value })} />
            </Form.Item>
          </Form>
        )}
      </Modal>

      <Modal open={acceptancesOf !== null} title={acceptancesOf?.name} footer={null} width={640} onCancel={() => setAcceptancesOf(null)} destroyOnClose>
        <Table<Acceptance> rowKey={(a) => `${a.userId}-${a.version}`} size="small" loading={acceptances.isLoading} dataSource={acceptances.data ?? []} style={{ overflowX: "auto" }}
          pagination={{ pageSize: 20 }} locale={{ emptyText: t("access.terms_none") }}
          columns={[
            { title: t("access.terms_person"), render: (_, a) => <Typography.Text style={{ overflowWrap: "anywhere" }}>{a.displayName} ({a.userPrincipalName})</Typography.Text> },
            { title: t("access.terms_version"), dataIndex: "version", render: (v: number) => (v === acceptancesOf?.version ? v : <Tag>{v}</Tag>) },
            { title: t("access.terms_when"), dataIndex: "acceptedAt", render: (v: string) => formatDateTime(v, prefs) },
          ]} />
      </Modal>

      <Modal open={loc !== null} title={loc?.id ? t("access.edit_location") : t("access.new_location")} onCancel={() => setLoc(null)} okText={t("common.save")} cancelText={t("common.cancel")} destroyOnClose
        okButtonProps={{ disabled: !loc?.name || !loc.ranges.trim(), loading: call.isPending }}
        onOk={() => loc && call.mutate({ path: loc.id ? `/admin/v1/access/locations/${loc.id}` : "/admin/v1/access/locations", method: loc.id ? "PUT" : "POST", body: { name: loc.name, ipRanges: loc.ranges.split(/[\s,]+/).filter(Boolean), trusted: loc.trusted } })}>
        {loc && (
          <Form layout="vertical">
            <Form.Item label={t("apps.name")} htmlFor="l-name"><Input id="l-name" value={loc.name} onChange={(e) => setLoc({ ...loc, name: e.target.value })} /></Form.Item>
            <Form.Item label={t("access.ranges")} htmlFor="l-ranges"><Input.TextArea id="l-ranges" rows={3} placeholder="203.0.113.0/24" value={loc.ranges} onChange={(e) => setLoc({ ...loc, ranges: e.target.value })} /></Form.Item>
            <Checkbox checked={loc.trusted} onChange={(e) => setLoc({ ...loc, trusted: e.target.checked })}>{t("access.trusted")}</Checkbox>
          </Form>
        )}
      </Modal>

      <AccessReviewsCard me={me} prefs={prefs} />
      <AccessPackagesCard me={me} prefs={prefs} />
    </Space>
  );
}

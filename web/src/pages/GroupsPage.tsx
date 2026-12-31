import { useState } from "react";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Checkbox, Drawer, Form, Input, List, Modal, Popconfirm, Radio, Select, Space, Table, Tag, Typography } from "antd";
import { ServicePlanChoices, type ServicePlan } from "../ServicePlanChoices";
import { PageTabs } from "../PageTabs";
import { type DisplayPrefs } from "../format";
import { DeletedGroupsCard, GroupDetailsForm, GroupExpiry } from "./GroupLifecycle";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type DirectoryUser, type Group, type GroupType, type Me, type Member, type OrgUnit, type Page, type Subscription } from "../api/client";

interface NewGroupForm {
  displayName: string;
  description?: string;
  type: GroupType;
  mail?: string;
  membership: "ASSIGNED" | "DYNAMIC";
  dynamicRule?: string;
  visibility: "PUBLIC" | "PRIVATE";
  orgUnitId?: string;
  allowGuests?: boolean;
  isAssignableToRole?: boolean;
}

/** Groups (PROMPT 6.3): security, distribution, mail-enabled security; nested; dynamic by rule. */
export function GroupsPage({ me, prefs }: { me: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const [search, setSearch] = useState("");
  const [creating, setCreating] = useState(false);
  const [open, setOpen] = useState<Group | null>(null);
  const [unit, setUnit] = useState<string | null>(null);
  const [ownerless, setOwnerless] = useState(false);
  const units = useQuery({ queryKey: ["org-units"], queryFn: () => api<OrgUnit[]>("/admin/v1/org-units") });
  const unitOptions = (units.data ?? []).map((u) => ({ value: u.id, label: u.name }));
  const canWrite = me.permissions.includes("directory.groups.write");
  const list = useInfiniteQuery({
    queryKey: ["groups", search, unit, ownerless],
    initialPageParam: null as string | null,
    queryFn: ({ pageParam }) => api<Page<Group>>(`/admin/v1/groups?top=50&count=true&search=${encodeURIComponent(search)}${unit ? `&filter=${encodeURIComponent(`orgUnitId eq "${unit}"`)}` : ""}${ownerless ? "&hasOwner=false" : ""}${pageParam ? `&cursor=${encodeURIComponent(pageParam)}` : ""}`),
    getNextPageParam: (last) => last.nextCursor,
  });
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const create = useMutation({
    mutationFn: (v: NewGroupForm) => api<Group>("/admin/v1/groups", { method: "POST", body: v }),
    onSuccess: async () => {
      setCreating(false);
      await qc.invalidateQueries({ queryKey: ["groups"] });
    },
    onError,
  });
  const [form] = Form.useForm<NewGroupForm>();
  const type = Form.useWatch("type", form);
  const membership = Form.useWatch("membership", form);
  const rows = list.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("groups.title")}</Typography.Title>
      <Space wrap>
        <Input.Search allowClear aria-label={t("groups.search")} placeholder={t("groups.search")} onSearch={setSearch} style={{ maxWidth: 360 }} />
        {unitOptions.length > 0 && <Select aria-label={t("groups.unit")} allowClear showSearch optionFilterProp="label" placeholder={t("groups.unit")} style={{ minWidth: 200 }}
          value={unit ?? undefined} onChange={(v?: string) => setUnit(v ?? null)} options={unitOptions} />}
        <Checkbox checked={ownerless} onChange={(e) => setOwnerless(e.target.checked)}>{t("groups.without_owner")}</Checkbox>
        {canWrite && <Button type="primary" onClick={() => setCreating(true)}>{t("groups.create")}</Button>}
      </Space>
      <Table<Group>
        rowKey="id"
        loading={list.isPending}
        dataSource={rows}
        pagination={false}
        style={{ overflowX: "auto" }}
        columns={[
          { title: t("groups.name"), dataIndex: "displayName", render: (v: string, g) => <Button type="link" style={{ padding: 0 }} onClick={() => setOpen(g)}>{v}</Button> },
          { title: t("groups.type"), dataIndex: "type", render: (v: GroupType) => t(`groups.type_${v.toLowerCase()}`) },
          { title: t("groups.membership"), dataIndex: "membership", render: (v: string) => <Tag color={v === "DYNAMIC" ? "purple" : "default"}>{t(`groups.membership_${v.toLowerCase()}`)}</Tag> },
          { title: t("groups.mail"), dataIndex: "mail", render: (v: string | null) => (v ? <bdi>{v}</bdi> : "—") },
          { title: t("groups.visibility"), dataIndex: "visibility", render: (v: string) => t(`groups.visibility_${v.toLowerCase()}`) },
        ]}
      />
      {list.hasNextPage && <Button onClick={() => void list.fetchNextPage()} loading={list.isFetchingNextPage}>{t("common.load_more")}</Button>}
      {canWrite && <DeletedGroupsCard prefs={prefs} />}
      <Modal open={creating} title={t("groups.create")} onCancel={() => setCreating(false)} onOk={() => form.submit()} confirmLoading={create.isPending} destroyOnClose>
        <Form<NewGroupForm> form={form} layout="vertical" initialValues={{ type: "SECURITY", membership: "ASSIGNED", visibility: "PRIVATE" }} onFinish={(v) => create.mutate(v)}>
          <Form.Item name="displayName" label={t("groups.name")} rules={[{ required: true }]}><Input maxLength={256} /></Form.Item>
          <Form.Item name="description" label={t("groups.description")}><Input.TextArea maxLength={1024} /></Form.Item>
          <Form.Item name="type" label={t("groups.type")} extra={type === "COLLABORATION" ? t("groups.collaboration_help") : undefined}>
            <Radio.Group options={(["SECURITY", "DISTRIBUTION", "MAIL_SECURITY", "COLLABORATION"] as const).map((x) => ({ value: x, label: t(`groups.type_${x.toLowerCase()}`) }))} />
          </Form.Item>
          {type !== "SECURITY" && <Form.Item name="mail" label={t("groups.mail")} rules={[{ required: true }]}><Input type="email" /></Form.Item>}
          {type === "SECURITY" && membership !== "DYNAMIC" && me.permissions.includes("roles.write") && (
            <Form.Item name="isAssignableToRole" valuePropName="checked" extra={t("groups.role_assignable_help")}><Checkbox>{t("groups.role_assignable")}</Checkbox></Form.Item>
          )}
          {type === "COLLABORATION" && <Form.Item name="allowGuests" valuePropName="checked"><Checkbox>{t("groups.allow_guests")}</Checkbox></Form.Item>}
          <Form.Item name="membership" label={t("groups.membership")}>
            <Radio.Group options={(["ASSIGNED", "DYNAMIC"] as const).map((x) => ({ value: x, label: t(`groups.membership_${x.toLowerCase()}`) }))} />
          </Form.Item>
          {membership === "DYNAMIC" && (
            <Form.Item name="dynamicRule" label={t("groups.rule")} extra={t("groups.rule_help")} rules={[{ required: true }]}>
              <Input.TextArea placeholder='department eq "Sales"' />
            </Form.Item>
          )}
          {unitOptions.length > 0 && <Form.Item name="orgUnitId" label={t("groups.unit")} extra={t("groups.unit_help")}>
            <Select allowClear showSearch optionFilterProp="label" placeholder={t("groups.no_unit")} options={unitOptions} />
          </Form.Item>}
          <Form.Item name="visibility" label={t("groups.visibility")}>
            <Radio.Group options={(["PRIVATE", "PUBLIC"] as const).map((x) => ({ value: x, label: t(`groups.visibility_${x.toLowerCase()}`) }))} />
          </Form.Item>
        </Form>
      </Modal>
      {open && <GroupDrawer group={open} me={me} prefs={prefs} onClose={() => setOpen(null)} />}
    </Space>
  );
}

interface GroupLicense {
  sku: string;
  plans: ServicePlan[];
  disabledPlans: string[];
}

function GroupDrawer({ group, me, prefs, onClose }: { group: Group; me: Me; prefs: DisplayPrefs; onClose: () => void }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const canWrite = me.permissions.includes("directory.groups.write");
  const canLicenses = me.permissions.includes("licenses.write");
  const [transitive, setTransitive] = useState(false);
  const members = useQuery({ queryKey: ["group", group.id, "members", transitive], queryFn: () => api<Member[]>(`/admin/v1/groups/${group.id}/members?transitive=${transitive}`) });
  const owners = useQuery({ queryKey: ["group", group.id, "owners"], queryFn: () => api<Member[]>(`/admin/v1/groups/${group.id}/owners`) });
  const licenses = useQuery({ queryKey: ["group", group.id, "licenses"], queryFn: () => api<GroupLicense[]>(`/admin/v1/groups/${group.id}/license-plans`) });
  const subs = useQuery({ queryKey: ["subscriptions"], queryFn: () => api<Subscription[]>("/admin/v1/subscriptions"), enabled: canLicenses });
  const [alias, setAlias] = useState("");
  // Read again after a change: the row the drawer was opened from does not follow.
  const detail = useQuery({ queryKey: ["group", group.id, "detail"], queryFn: () => api<Group>(`/admin/v1/groups/${group.id}`), });
  const units = useQuery({ queryKey: ["org-units"], queryFn: () => api<OrgUnit[]>("/admin/v1/org-units") });
  const [q, setQ] = useState("");
  const users = useQuery({ queryKey: ["users", "pick", q], queryFn: () => api<Page<DirectoryUser>>(`/admin/v1/users?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 });
  const groups = useQuery({ queryKey: ["groups", "pick", q], queryFn: () => api<Page<Group>>(`/admin/v1/groups?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 });
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const call = useMutation({
    mutationFn: (x: { path: string; method: string; body?: unknown }) => api<unknown>(`/admin/v1/groups/${group.id}${x.path}`, { method: x.method, body: x.body }),
    onSuccess: async (_, x) => {
      // A deleted group answers 404: nothing of it is asked again.
      if (x.path === "" && x.method === "DELETE") onClose();
      else await qc.invalidateQueries({ queryKey: ["group", group.id] });
      await qc.invalidateQueries({ queryKey: ["groups"] });
    },
    onError,
  });
  const dynamic = group.membership === "DYNAMIC";
  const picker = (onPick: (v: string) => void, withGroups: boolean) => (
    <Select aria-label={t("groups.add_member")}
      showSearch
      filterOption={false}
      onSearch={setQ}
      value={null}
      style={{ minWidth: 280 }}
      placeholder={t("groups.add_member")}
      options={[
        ...(users.data?.items ?? []).map((u) => ({ value: `user:${u.id}`, label: `${u.displayName} (${u.userPrincipalName})` })),
        ...(withGroups ? (groups.data?.items ?? []).filter((g) => g.id !== group.id).map((g) => ({ value: `group:${g.id}`, label: `${t("groups.group")}: ${g.displayName}` })) : []),
      ]}
      onChange={(v: string | null) => v && onPick(v)}
    />
  );
  return (
    <Drawer open width={640} onClose={onClose} title={(detail.data ?? group).displayName}>
      <GroupExpiry groupId={group.id} canWrite={canWrite} prefs={prefs} />
      {group.isAssignableToRole && <Typography.Paragraph><Tag color="red">{t("groups.role_assignable_tag")}</Tag></Typography.Paragraph>}
      {dynamic && <Typography.Paragraph><Tag color="purple">{t("groups.membership_dynamic")}</Tag> <code>{(detail.data ?? group).dynamicRule}</code></Typography.Paragraph>}
      {(units.data?.length ?? 0) > 0 && (
        <Form layout="vertical">
          <Form.Item label={t("groups.unit")} htmlFor="group-unit" extra={t("groups.unit_help")}>
            <Select id="group-unit" allowClear showSearch optionFilterProp="label" disabled={!canWrite} placeholder={t("groups.no_unit")} style={{ maxWidth: 320 }}
              value={(detail.data ?? group).orgUnitId ?? undefined} loading={call.isPending} options={(units.data ?? []).map((u) => ({ value: u.id, label: u.name }))}
              onChange={(v?: string) => call.mutate({ path: "/org-unit", method: "PUT", body: { orgUnitId: v ?? null } })} />
          </Form.Item>
        </Form>
      )}
      <PageTabs
        items={[
          {
            key: "members",
            label: t("groups.members"),
            children: (
              <Space direction="vertical" style={{ width: "100%" }}>
                <Radio.Group value={transitive} onChange={(e) => setTransitive(e.target.value as boolean)} optionType="button"
                  options={[{ value: false, label: t("groups.direct") }, { value: true, label: t("groups.transitive") }]} />
                {canWrite && !dynamic && picker((v) => {
                  const [kind, id] = v.split(":");
                  call.mutate({ path: "/members", method: "POST", body: kind === "user" ? { userId: id } : { groupId: id } });
                }, group.type !== "COLLABORATION" && !group.isAssignableToRole)}
                <List
                  dataSource={members.data ?? []}
                  renderItem={(m) => (
                    <List.Item actions={canWrite && !dynamic && !transitive ? [
                      <Button key="rm" size="small" danger onClick={() => call.mutate({ path: `/members/${m.id}`, method: "DELETE" })}>{t("common.remove")}</Button>,
                    ] : []}>
                      {m.type === "group" && <Tag>{t("groups.group")}</Tag>} {m.displayName} {m.mail && <Typography.Text type="secondary"><bdi>{m.mail}</bdi></Typography.Text>}
                    </List.Item>
                  )}
                />
              </Space>
            ),
          },
          {
            key: "owners",
            label: t("groups.owners"),
            children: (
              <Space direction="vertical" style={{ width: "100%" }}>
                {canWrite && picker((v) => call.mutate({ path: "/owners", method: "POST", body: { userId: v.split(":")[1] } }), false)}
                <List dataSource={owners.data ?? []} renderItem={(m) => (
                  <List.Item actions={canWrite ? [<Button key="rm" size="small" danger onClick={() => call.mutate({ path: `/owners/${m.id}`, method: "DELETE" })}>{t("common.remove")}</Button>] : []}>
                    {m.displayName}
                  </List.Item>
                )} />
              </Space>
            ),
          },
          ...(group.mail === null ? [] : [{
            key: "addresses",
            label: t("user.tab_addresses"),
            children: (
              <Space direction="vertical" style={{ width: "100%" }}>
                <Typography.Text type="secondary">{t("groups.alias_help")}</Typography.Text>
                <List dataSource={detail.data?.addresses ?? group.addresses} renderItem={(a) => (
                  <List.Item actions={a.type === "ALIAS" && canWrite ? [
                    <Button key="rm" size="small" danger onClick={() => call.mutate({ path: `/aliases/${encodeURIComponent(a.address)}`, method: "DELETE" })}>{t("common.remove")}</Button>,
                  ] : []}>
                    <bdi>{a.address}</bdi> {a.type === "PRIMARY" && <Tag color="blue">{t("user.primary")}</Tag>}
                  </List.Item>
                )} />
                {canWrite && (
                  <Space.Compact style={{ width: "100%" }}>
                    <Input aria-label={t("user.add_alias")} placeholder={t("user.add_alias")} value={alias} onChange={(e) => setAlias(e.target.value)} />
                    <Button disabled={alias.trim() === ""} onClick={() => call.mutate({ path: "/aliases", method: "POST", body: { address: alias.trim() } }, { onSuccess: () => setAlias("") })}>{t("common.add")}</Button>
                  </Space.Compact>
                )}
              </Space>
            ),
          }]),
          {
            key: "details",
            label: t("group_life.details"),
            children: detail.data && (
              <GroupDetailsForm key={detail.data.updatedAt} group={detail.data} saving={call.isPending} disabled={!canWrite || detail.data.source === "SCIM" || detail.data.source === "LDAP_SYNC"}
                onSave={(patch) => call.mutate({ path: "", method: "PATCH", body: patch })} />
            ),
          },
          {
            key: "licenses",
            label: t("user.licenses"),
            children: (
              <Space direction="vertical" style={{ width: "100%" }}>
                <Typography.Text type="secondary">{t("groups.license_help")}</Typography.Text>
                <List dataSource={licenses.data ?? []} renderItem={({ sku: s, plans, disabledPlans }) => (
                  <List.Item actions={canLicenses ? [<Button key="rm" size="small" danger onClick={() => call.mutate({ path: `/licenses/${encodeURIComponent(s)}`, method: "DELETE" })}>{t("common.remove")}</Button>] : []}>
                    <Space direction="vertical" size="small">
                      <Tag>{s}</Tag>
                      <ServicePlanChoices sku={s} plans={plans} disabled={disabledPlans} readOnly={!canLicenses || call.isPending}
                        onChange={(off) => call.mutate({ path: `/licenses/${encodeURIComponent(s)}`, method: "PUT", body: { disabledPlans: off } })} />
                    </Space>
                  </List.Item>
                )} />
                {canLicenses && (
                  <Select aria-label={t("user.assign_license")} style={{ minWidth: 240 }} value={null} placeholder={t("user.assign_license")}
                    options={(subs.data ?? []).map((s) => ({ value: s.sku, label: `${s.sku} (${s.used}/${s.seats})` }))}
                    onChange={(sku) => sku && call.mutate({ path: "/licenses", method: "POST", body: { sku } })} />
                )}
              </Space>
            ),
          },
        ]}
      />
      {canWrite && (
        <Popconfirm title={t("groups.delete_confirm")} onConfirm={() => call.mutate({ path: "", method: "DELETE" })} okText={t("common.yes")} cancelText={t("common.no")}>
          <Button danger style={{ marginBlockStart: 16 }}>{t("groups.delete")}</Button>
        </Popconfirm>
      )}
    </Drawer>
  );
}

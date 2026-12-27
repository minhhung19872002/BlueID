import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, Checkbox, Descriptions, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, type DirectoryUser, type Me, type Page } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";
import { roleName } from "../readable";
import { PageTabs } from "../PageTabs";

// Contract 1.87 (BlueAdmin B-58, docs/00 D170): partners that administer this organisation, and customers this one administers.
interface Person { userId: string | null; displayName: string; userPrincipalName: string; roles: string[]; lastSignInAt: string | null }
interface Relationship {
  id: string; name: string; status: "ACTIVE" | "ENDED" | "EXPIRED"; roles: string[]; days: number; people: Person[]; acceptedAt: string; endsAt: string;
  endedAt: string | null; endedBy: "CUSTOMER" | "PARTNER" | "EXPIRY" | null;
}
interface Partner extends Relationship { partnerTenantId: string; partnerName: string; partnerDomain: string | null }
interface Customer extends Relationship { customerTenantId: string; customerName: string; customerDomain: string | null }
interface Invitation { id: string; name: string; roles: string[]; days: number; status: "PENDING" | "EXPIRED" | "DECLINED" | "WITHDRAWN"; createdAt: string; expiresAt: string }
interface Offer { name: string; partnerName: string; partnerDomain: string | null; roles: string[]; days: number; expiresAt: string }

export function PartnersPage({ me, prefs }: { me: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const canWrite = me.permissions.includes("roles.write");
  return (
    <Space direction="vertical" size="middle" style={{ width: "100%" }}>
      <Typography.Title level={3} style={{ margin: 0 }}>{t("partners.title")}</Typography.Title>
      <PageTabs items={[
        { key: "partners", label: t("partners.ours"), children: <Partners canWrite={canWrite} prefs={prefs} /> },
        { key: "customers", label: t("partners.customers"), children: <Customers canWrite={canWrite} prefs={prefs} /> },
      ]} />
    </Space>
  );
}

/** Runs a change, says so and reloads both lists. */
function useChange() {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const client = useQueryClient();
  return useMutation({
    mutationFn: (run: () => Promise<unknown>) => run(),
    onSuccess: () => { void message.success(t("common.saved")); return client.invalidateQueries({ queryKey: ["partner-relationships"] }); },
    onError: (e: Error) => { void message.error(e.message); },
  });
}

function Roles({ roles }: { roles: string[] }) {
  const { t } = useTranslation();
  return <Space size={[4, 4]} wrap>{roles.map((r) => <Tag key={r}>{roleName(t, r)}</Tag>)}</Space>;
}

function Status({ r, prefs }: { r: Relationship; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  return r.status === "ACTIVE"
    ? <><Tag color="success">{t("partners.status_ACTIVE")}</Tag>{t("partners.until", { time: formatDateTime(r.endsAt, prefs) })}</>
    : <><Tag>{t(`partners.status_${r.status}`)}</Tag>{formatDateTime(r.endedAt ?? r.endsAt, prefs)}{r.endedBy && r.endedBy !== "EXPIRY" ? ` · ${t(`partners.by_${r.endedBy}`)}` : ""}</>;
}

function People({ people, prefs }: { people: Person[]; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  return people.length === 0 ? <Typography.Text type="secondary">{t("partners.nobody")}</Typography.Text> : (
    <Space direction="vertical" size={4}>
      {people.map((p) => (
        <div key={p.userPrincipalName}>
          {p.displayName} <Typography.Text type="secondary">{p.userPrincipalName} · {p.lastSignInAt ? t("partners.last_in", { time: formatDateTime(p.lastSignInAt, prefs) }) : t("partners.never_in")}</Typography.Text>
          <div><Roles roles={p.roles} /></div>
        </div>
      ))}
    </Space>
  );
}

function Partners({ canWrite, prefs }: { canWrite: boolean; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const change = useChange();
  const list = useQuery({ queryKey: ["partner-relationships", "partners"], queryFn: () => api<Partner[]>("/admin/v1/partners") });
  const [accepting, setAccepting] = useState(false);
  return (
    <Card title={t("partners.ours")} extra={canWrite && <Button type="primary" onClick={() => setAccepting(true)}>{t("partners.use_invitation")}</Button>}>
      <Typography.Paragraph type="secondary">{t("partners.ours_about")}</Typography.Paragraph>
      {list.isError && <Alert type="error" showIcon message={t("common.load_failed")} />}
      <Table<Partner> rowKey="id" size="small" loading={list.isLoading} dataSource={list.data} pagination={false} scroll={{ x: "max-content" }}
        locale={{ emptyText: t("partners.no_partners") }}
        columns={[
          { title: t("partners.partner"), render: (_, r) => <><div>{r.partnerName}</div><Typography.Text type="secondary">{r.partnerDomain ?? t("partners.no_domain")} · {r.name}</Typography.Text></> },
          { title: t("partners.state"), render: (_, r) => <Status r={r} prefs={prefs} /> },
          { title: t("partners.roles"), render: (_, r) => r.status === "ACTIVE" && canWrite ? (
            <Space size={[4, 4]} wrap>
              {r.roles.map((role) => (
                <Popconfirm key={role} title={t(r.roles.length === 1 ? "partners.remove_last_role" : "partners.remove_role", { role: roleName(t, role) })} okText={t("partners.take_back")} cancelText={t("common.cancel")}
                  onConfirm={() => change.mutate(() => api(`/admin/v1/partners/${r.id}/roles/${role}`, { method: "DELETE" }))}>
                  <Button size="small" aria-label={t("partners.take_back_role", { role: roleName(t, role) })}>{roleName(t, role)} ×</Button>
                </Popconfirm>
              ))}
            </Space>
          ) : <Roles roles={r.roles} /> },
          { title: t("partners.people"), render: (_, r) => <People people={r.people} prefs={prefs} /> },
          { title: t("common.actions"), render: (_, r) => canWrite && r.status === "ACTIVE" && (
            <Popconfirm title={t("partners.end_partner", { name: r.partnerName })} okText={t("partners.end")} cancelText={t("common.cancel")} okButtonProps={{ danger: true }}
              onConfirm={() => change.mutate(() => api(`/admin/v1/partners/${r.id}/end`, { method: "POST" }))}>
              <Button size="small" danger>{t("partners.end")}</Button>
            </Popconfirm>) },
        ]} />
      {accepting && <AcceptDialog prefs={prefs} onClose={() => setAccepting(false)} />}
    </Card>
  );
}

function AcceptDialog({ prefs, onClose }: { prefs: DisplayPrefs; onClose: () => void }) {
  const { t } = useTranslation();
  const client = useQueryClient();
  const [code, setCode] = useState("");
  const [roles, setRoles] = useState<string[]>([]);
  const look = useMutation({
    mutationFn: () => api<Offer>("/admin/v1/partners/invitations/look", { method: "POST", body: { code: code.trim() } }),
    onSuccess: (o) => setRoles(o.roles),
  });
  const done = async () => { await client.invalidateQueries({ queryKey: ["partner-relationships"] }); onClose(); };
  const accept = useMutation({ mutationFn: () => api("/admin/v1/partners/invitations/accept", { method: "POST", body: { code: code.trim(), roles } }), onSuccess: done });
  const decline = useMutation({ mutationFn: () => api("/admin/v1/partners/invitations/decline", { method: "POST", body: { code: code.trim() } }), onSuccess: done });
  const offer = look.data;
  const failure = accept.error ?? decline.error ?? look.error;
  return (
    <Modal open title={t("partners.use_invitation")} onCancel={onClose} footer={offer ? [
      <Button key="decline" danger loading={decline.isPending} onClick={() => decline.mutate()}>{t("partners.decline")}</Button>,
      <Button key="accept" type="primary" disabled={roles.length === 0} loading={accept.isPending} onClick={() => accept.mutate()}>{t("partners.accept")}</Button>,
    ] : [
      <Button key="look" type="primary" disabled={code.trim().length === 0} loading={look.isPending} onClick={() => look.mutate()}>{t("partners.look")}</Button>,
    ]}>
      <Space direction="vertical" size="middle" style={{ width: "100%" }}>
        {failure && <Alert type="error" showIcon message={failure.message} />}
        {!offer && (
          <Form layout="vertical">
            <Form.Item label={t("partners.code")} htmlFor="partner-code" extra={t("partners.code_about")}>
              <Input id="partner-code" autoComplete="off" value={code} onChange={(e) => setCode(e.target.value)} />
            </Form.Item>
          </Form>
        )}
        {offer && <>
          <Alert type="warning" showIcon message={t("partners.accept_warning", { name: offer.partnerName })} />
          <Descriptions column={1} size="small" items={[
            { key: "partner", label: t("partners.partner"), children: offer.partnerName },
            { key: "domain", label: t("partners.domain"), children: offer.partnerDomain ?? t("partners.no_domain") },
            { key: "name", label: t("partners.name"), children: offer.name },
            { key: "days", label: t("partners.days"), children: t("partners.days_value", { count: offer.days }) },
            { key: "expires", label: t("partners.answer_by"), children: formatDateTime(offer.expiresAt, prefs) },
          ]} />
          <fieldset style={{ border: 0, padding: 0, margin: 0 }}>
            <legend style={{ fontSize: 14 }}>{t("partners.roles_to_give")}</legend>
            <Checkbox.Group value={roles} onChange={(v) => setRoles(v as string[])} style={{ flexDirection: "column", gap: 8 }}
              options={offer.roles.map((r) => ({ value: r, label: <>{roleName(t, r)}<div><Typography.Text type="secondary">{t(`role_about.${r}`)}</Typography.Text></div></> }))} />
          </fieldset>
        </>}
      </Space>
    </Modal>
  );
}

function Customers({ canWrite, prefs }: { canWrite: boolean; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const change = useChange();
  const list = useQuery({ queryKey: ["partner-relationships", "customers"], queryFn: () => api<Customer[]>("/admin/v1/customers") });
  const invitations = useQuery({ queryKey: ["partner-relationships", "invitations"], queryFn: () => api<Invitation[]>("/admin/v1/customers/invitations") });
  const [inviting, setInviting] = useState(false);
  const [people, setPeople] = useState<Customer | null>(null);
  return (
    <Space direction="vertical" size="middle" style={{ width: "100%" }}>
      <Card title={t("partners.customers")} extra={canWrite && <Button type="primary" onClick={() => setInviting(true)}>{t("partners.invite")}</Button>}>
        <Typography.Paragraph type="secondary">{t("partners.customers_about")}</Typography.Paragraph>
        {list.isError && <Alert type="error" showIcon message={t("common.load_failed")} />}
        <Table<Customer> rowKey="id" size="small" loading={list.isLoading} dataSource={list.data} pagination={false} scroll={{ x: "max-content" }}
          locale={{ emptyText: t("partners.no_customers") }}
          columns={[
            { title: t("partners.customer"), render: (_, r) => <><div>{r.customerName}</div><Typography.Text type="secondary">{r.customerDomain ?? t("partners.no_domain")} · {r.name}</Typography.Text></> },
            { title: t("partners.state"), render: (_, r) => <Status r={r} prefs={prefs} /> },
            { title: t("partners.roles"), render: (_, r) => <Roles roles={r.roles} /> },
            { title: t("partners.people"), render: (_, r) => <People people={r.people} prefs={prefs} /> },
            { title: t("common.actions"), render: (_, r) => r.status === "ACTIVE" && (
              <Space wrap>
                <Button size="small" href={`/partner/${r.id}/start?returnUrl=${encodeURIComponent("/portal/")}`}>{t("partners.enter")}</Button>
                {canWrite && <Button size="small" onClick={() => setPeople(r)}>{t("partners.choose_people")}</Button>}
                {canWrite && <Popconfirm title={t("partners.end_customer", { name: r.customerName })} okText={t("partners.end")} cancelText={t("common.cancel")} okButtonProps={{ danger: true }}
                  onConfirm={() => change.mutate(() => api(`/admin/v1/customers/${r.id}/end`, { method: "POST" }))}>
                  <Button size="small" danger>{t("partners.end")}</Button>
                </Popconfirm>}
              </Space>) },
          ]} />
      </Card>
      <Card title={t("partners.invitations")}>
        <Table<Invitation> rowKey="id" size="small" loading={invitations.isLoading} dataSource={invitations.data} pagination={false} scroll={{ x: "max-content" }}
          locale={{ emptyText: t("partners.no_invitations") }}
          columns={[
            { title: t("partners.name"), dataIndex: "name" },
            { title: t("partners.state"), render: (_, r) => <><Tag>{t(`partners.invitation_${r.status}`)}</Tag>{r.status === "PENDING" && t("partners.until", { time: formatDateTime(r.expiresAt, prefs) })}</> },
            { title: t("partners.roles"), render: (_, r) => <Roles roles={r.roles} /> },
            { title: t("partners.days"), render: (_, r) => t("partners.days_value", { count: r.days }) },
            { title: t("common.actions"), render: (_, r) => canWrite && r.status === "PENDING" && (
              <Popconfirm title={t("partners.withdraw_sure")} okText={t("partners.withdraw")} cancelText={t("common.cancel")}
                onConfirm={() => change.mutate(() => api(`/admin/v1/customers/invitations/${r.id}`, { method: "DELETE" }))}>
                <Button size="small" danger>{t("partners.withdraw")}</Button>
              </Popconfirm>) },
          ]} />
      </Card>
      {inviting && <InviteDialog prefs={prefs} onClose={() => setInviting(false)} />}
      {people && <PeopleDialog customer={people} onClose={() => setPeople(null)} />}
    </Space>
  );
}

function InviteDialog({ prefs, onClose }: { prefs: DisplayPrefs; onClose: () => void }) {
  const { t } = useTranslation();
  const client = useQueryClient();
  const delegable = useQuery({ queryKey: ["delegable-roles"], queryFn: () => api<string[]>("/admin/v1/customers/delegable-roles") });
  const invite = useMutation({
    mutationFn: (body: { name: string; roles: string[]; days: number }) => api<{ id: string; code: string; expiresAt: string }>("/admin/v1/customers/invitations", { method: "POST", body }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["partner-relationships"] }),
  });
  const [form] = Form.useForm<{ name: string; roles: string[]; days: number }>();
  return (
    <Modal open title={t("partners.invite")} onCancel={onClose} maskClosable={!invite.data}
      footer={invite.data ? <Button type="primary" onClick={onClose}>{t("partners.code_kept")}</Button> : <Button type="primary" loading={invite.isPending} onClick={() => form.submit()}>{t("partners.create_invitation")}</Button>}>
      {invite.data ? (
        <Space direction="vertical" style={{ width: "100%" }}>
          <Alert type="success" showIcon message={t("partners.code_once", { time: formatDateTime(invite.data.expiresAt, prefs) })} />
          <Typography.Text copyable code style={{ wordBreak: "break-all" }}>{invite.data.code}</Typography.Text>
        </Space>
      ) : (
        <Form form={form} layout="vertical" initialValues={{ days: 365, roles: [] }} onFinish={(v) => invite.mutate(v)}>
          {invite.error && <Alert type="error" showIcon message={invite.error.message} style={{ marginBottom: 16 }} />}
          <Form.Item name="name" label={t("partners.name")} extra={t("partners.name_about")} rules={[{ required: true, max: 128 }]}><Input maxLength={128} /></Form.Item>
          <Form.Item name="roles" label={t("partners.roles")} rules={[{ required: true }]}>
            <Select mode="multiple" loading={delegable.isLoading} optionFilterProp="label" options={(delegable.data ?? []).map((r) => ({ value: r, label: roleName(t, r) }))} />
          </Form.Item>
          <Form.Item name="days" label={t("partners.days")} extra={t("partners.days_about")} rules={[{ required: true }]}><InputNumber min={1} max={730} precision={0} /></Form.Item>
        </Form>
      )}
    </Modal>
  );
}

function PeopleDialog({ customer, onClose }: { customer: Customer; onClose: () => void }) {
  const { t } = useTranslation();
  const client = useQueryClient();
  const [search, setSearch] = useState("");
  const [chosen, setChosen] = useState(customer.people.map((p) => ({ userId: p.userId!, name: `${p.displayName} (${p.userPrincipalName})`, roles: p.roles })));
  const found = useQuery({
    queryKey: ["partner-people-search", search], enabled: search.trim().length >= 2,
    queryFn: () => api<Page<DirectoryUser>>(`/admin/v1/users?top=20&search=${encodeURIComponent(search.trim())}`),
  });
  const save = useMutation({
    mutationFn: () => api(`/admin/v1/customers/${customer.id}/people`, { method: "PUT", body: { people: chosen.map(({ userId, roles }) => ({ userId, roles })) } }),
    onSuccess: async () => { await client.invalidateQueries({ queryKey: ["partner-relationships"] }); onClose(); },
  });
  const options = (found.data?.items ?? []).filter((u) => u.accountType === "MEMBER" && !chosen.some((c) => c.userId === u.id))
    .map((u) => ({ value: u.id, label: `${u.displayName} (${u.userPrincipalName})` }));
  return (
    <Modal open title={t("partners.people_of", { name: customer.customerName })} onCancel={onClose} okText={t("common.save")} cancelText={t("common.cancel")}
      okButtonProps={{ loading: save.isPending, disabled: chosen.some((c) => c.roles.length === 0) }} onOk={() => save.mutate()}>
      <Space direction="vertical" size="middle" style={{ width: "100%" }}>
        <Typography.Text type="secondary">{t("partners.people_about")}</Typography.Text>
        {save.error && <Alert type="error" showIcon message={save.error.message} />}
        <Select showSearch filterOption={false} value={null} style={{ width: "100%" }} aria-label={t("partners.add_person")} placeholder={t("partners.add_person")} onSearch={setSearch} options={options}
          loading={found.isFetching} notFoundContent={null}
          onSelect={(id: string | null) => { const o = options.find((x) => x.value === id); if (o) setChosen([...chosen, { userId: o.value, name: o.label, roles: customer.roles }]); }} />
        {chosen.map((c) => (
          <div key={c.userId}>
            <Space style={{ width: "100%", justifyContent: "space-between" }} align="start">
              <span style={{ overflowWrap: "anywhere" }}>{c.name}</span>
              <Button size="small" onClick={() => setChosen(chosen.filter((x) => x.userId !== c.userId))} aria-label={t("partners.remove_person", { name: c.name })}>{t("partners.remove")}</Button>
            </Space>
            <Select mode="multiple" style={{ width: "100%", marginTop: 4 }} aria-label={t("partners.roles_of", { name: c.name })} value={c.roles} status={c.roles.length === 0 ? "error" : undefined}
              onChange={(roles: string[]) => setChosen(chosen.map((x) => x.userId === c.userId ? { ...x, roles } : x))} options={customer.roles.map((r) => ({ value: r, label: roleName(t, r) }))} />
          </div>
        ))}
      </Space>
    </Modal>
  );
}

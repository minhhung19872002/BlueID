import { useState } from "react";
import { useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Checkbox, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type DirectoryUser, type Group, type Me, type Page } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";

/** docs/00 D104: an access package as administrators see it. */
interface AccessPackage {
  id: string; name: string; description: string | null; groupIds: string[]; appIds: string[]; requestable: boolean; requestorGroupIds: string[];
  approvalRequired: boolean; approvers: "MANAGER" | "SELECTED"; approverIds: string[]; requireJustification: boolean; durationDays: number; delivered: number; pending: number;
  /** Contract 1.62 (docs/00 D140): people who approve after the first approval. */
  secondApprovalRequired: boolean; secondApproverIds: string[];
}
interface PackageAssignment {
  id: string; userId: string; userPrincipalName: string | null; displayName: string | null; status: string; justification: string | null; decidedBy: string | null;
  decidedAt: string | null; decisionNote: string | null; createdAt: string; expiresAt: string | null; firstDecidedBy: string | null; firstDecisionNote: string | null;
}
type Draft = Omit<AccessPackage, "id" | "delivered" | "pending" | "secondApprovalRequired"> & { id?: string };
interface EnterpriseApps { saml: { id: string; name: string }[]; oidc: { id: string; name: string }[] }

const statusColour: Record<string, string> = { PENDING: "gold", DELIVERED: "green", DENIED: "red" };

/** Access packages: groups and applications that members request together, approved and ending by themselves. */
export function AccessPackagesCard({ me, prefs }: { me: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const can = (p: string) => me.permissions.includes(p);
  const packages = useQuery({ queryKey: ["access-packages"], queryFn: () => api<AccessPackage[]>("/admin/v1/access-packages") });
  const groups = useQuery({ queryKey: ["groups", "all-for-access"], queryFn: () => api<Page<Group>>("/admin/v1/groups?top=200") });
  const apps = useQuery({ queryKey: ["enterprise-apps"], queryFn: () => api<EnterpriseApps>("/admin/v1/enterprise-apps"), enabled: can("apps.read") });
  const [q, setQ] = useState("");
  const people = useQuery({ queryKey: ["users", "pick", q], queryFn: () => api<Page<DirectoryUser>>(`/admin/v1/users?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 });
  const [draft, setDraft] = useState<Draft | null>(null);
  const [open, setOpen] = useState<AccessPackage | null>(null);
  const [assignee, setAssignee] = useState<string | null>(null);
  const assignments = useQuery({ queryKey: ["access-packages", open?.id], queryFn: () => api<PackageAssignment[]>(`/admin/v1/access-packages/${open!.id}/assignments`), enabled: open !== null });
  const call = useMutation({
    mutationFn: (x: { path: string; method?: string; body?: unknown }) => api<unknown>(x.path, { method: x.method ?? "POST", body: x.body }),
    onSuccess: () => { setDraft(null); setAssignee(null); void qc.invalidateQueries({ queryKey: ["access-packages"] }); },
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  const plainGroups = (groups.data?.items ?? []).filter((g) => g.membership === "ASSIGNED" && g.source !== "SCIM" && g.source !== "LDAP_SYNC");
  const groupName = (id: string) => groups.data?.items.find((g) => g.id === id)?.displayName ?? id;
  const appOptions = [...(apps.data?.saml ?? []), ...(apps.data?.oidc ?? [])].map((a) => ({ value: a.id, label: a.name }));
  const appName = (id: string) => appOptions.find((a) => a.value === id)?.label ?? id;
  const personOptions = (people.data?.items ?? []).map((u) => ({ value: u.id, label: `${u.displayName} (${u.userPrincipalName})` }));
  // Approvers already saved, by name: the search above only knows the people it found.
  const chosen = [...new Set([...(draft?.approverIds ?? []), ...(draft?.secondApproverIds ?? [])])];
  const chosenPeople = useQueries({ queries: chosen.map((id) => ({ queryKey: ["users", "one", id], queryFn: () => api<DirectoryUser>(`/admin/v1/users/${id}`) })) });
  const chosenOptions = (ids: string[]) => [...personOptions, ...ids.filter((id) => !personOptions.some((o) => o.value === id)).map((id) => {
    const u = chosenPeople[chosen.indexOf(id)]?.data;
    return { value: id, label: u ? `${u.displayName} (${u.userPrincipalName})` : id };
  })];

  return (
    <Card title={t("packages.title")} extra={can("policies.write") && (
      <Button onClick={() => setDraft({ name: "", description: "", groupIds: [], appIds: [], requestable: true, requestorGroupIds: [], approvalRequired: true, approvers: "MANAGER",
        approverIds: [], secondApproverIds: [], requireJustification: true, durationDays: 90 })}>{t("packages.new")}</Button>
    )}>
      <Typography.Paragraph type="secondary">{t("packages.intro")}</Typography.Paragraph>
      <Table<AccessPackage> rowKey="id" dataSource={packages.data ?? []} pagination={false} scroll={{ x: 820 }}
        columns={[
          { title: t("packages.name"), render: (_, p) => <><div>{p.name}</div>{p.description && <Typography.Text type="secondary">{p.description}</Typography.Text>}</> },
          { title: t("packages.contents"), render: (_, p) => <>{p.groupIds.map((g) => <Tag key={g}>{groupName(g)}</Tag>)}{p.appIds.map((a) => <Tag key={a} color="blue">{appName(a)}</Tag>)}</> },
          { title: t("packages.policy"), render: (_, p) => <>
            <div>{p.requestable ? (p.approvalRequired ? t(`packages.approval_${p.approvers.toLowerCase()}`) : t("packages.no_approval")) : t("packages.admin_only")}</div>
            {p.requestable && p.approvalRequired && p.secondApprovalRequired && <div>{t("packages.then_second")}</div>}
            <Typography.Text type="secondary">{t("packages.days", { days: p.durationDays })}</Typography.Text></> },
          { title: t("packages.holders"), render: (_, p) => t("packages.holders_value", { delivered: p.delivered, pending: p.pending }) },
          { title: t("common.actions"), render: (_, p) => (
            <Space wrap>
              <Button size="small" onClick={() => setOpen(p)}>{t("packages.assignments")}</Button>
              {can("policies.write") && <>
                <Button size="small" onClick={() => setDraft({ ...p, description: p.description ?? "" })}>{t("common.edit")}</Button>
                <Popconfirm title={t("packages.delete_confirm")} onConfirm={() => call.mutate({ path: `/admin/v1/access-packages/${p.id}`, method: "DELETE" })} okText={t("common.yes")} cancelText={t("common.no")}>
                  <Button size="small" danger>{t("common.remove")}</Button>
                </Popconfirm>
              </>}
            </Space>
          ) },
        ]} />

      <Modal open={open !== null} title={open?.name} onCancel={() => setOpen(null)} footer={null} width={900} destroyOnClose>
        {can("policies.write") && (
          <Space wrap style={{ marginBlockEnd: 12 }}>
            <Select aria-label={t("org.pick_person")} showSearch filterOption={false} onSearch={setQ} style={{ minWidth: 260 }} placeholder={t("org.pick_person")}
              value={assignee ?? undefined} onChange={setAssignee} options={personOptions} />
            <Button disabled={!assignee} onClick={() => open && call.mutate({ path: `/admin/v1/access-packages/${open.id}/assignments`, body: { userId: assignee } })}>{t("packages.assign")}</Button>
          </Space>
        )}
        <Table<PackageAssignment> rowKey="id" dataSource={assignments.data ?? []} loading={assignments.isLoading} pagination={{ pageSize: 20, hideOnSinglePage: true }} scroll={{ x: 760 }}
          columns={[
            { title: t("user.upn"), render: (_, a) => <><div>{a.displayName ?? "—"}</div><Typography.Text type="secondary"><bdi>{a.userPrincipalName ?? "—"}</bdi></Typography.Text></> },
            { title: t("packages.status"), dataIndex: "status", render: (v: string, a) => <Tag color={statusColour[v]}>{v === "PENDING" && a.firstDecidedBy ? t("packages.step_two") : t(`packages.status_${v.toLowerCase()}`)}</Tag> },
            { title: t("packages.reason"), render: (_, a) => <>{a.justification ?? "—"}{a.firstDecidedBy && <div><Typography.Text type="secondary">{t("packages.first_by", { name: a.firstDecidedBy })}{a.firstDecisionNote ? `: ${a.firstDecisionNote}` : ""}</Typography.Text></div>}{a.decidedBy && <div><Typography.Text type="secondary">{a.decidedBy}{a.decisionNote ? `: ${a.decisionNote}` : ""}</Typography.Text></div>}</> },
            { title: t("packages.until"), dataIndex: "expiresAt", render: (v: string | null) => formatDateTime(v, prefs) },
            { title: t("common.actions"), render: (_, a) => can("policies.write") && (a.status === "PENDING" || a.status === "DELIVERED") && (
              <Popconfirm title={t("packages.end_confirm")} onConfirm={() => call.mutate({ path: `/admin/v1/access-packages/assignments/${a.id}/end` })} okText={t("common.yes")} cancelText={t("common.no")}>
                <Button size="small" danger>{t("packages.end")}</Button>
              </Popconfirm>
            ) },
          ]} />
      </Modal>

      <Modal open={draft !== null} title={draft?.id ? t("common.edit") : t("packages.new")} onCancel={() => setDraft(null)} destroyOnClose okText={t("common.save")} cancelText={t("common.cancel")}
        okButtonProps={{ loading: call.isPending, disabled: !draft?.name || draft.groupIds.length + draft.appIds.length === 0 }}
        onOk={() => draft && call.mutate({ path: draft.id ? `/admin/v1/access-packages/${draft.id}` : "/admin/v1/access-packages", method: draft.id ? "PUT" : "POST", body: draft })}>
        {draft && (
          <Form layout="vertical">
            <Form.Item label={t("packages.name")} htmlFor="ap-name"><Input id="ap-name" maxLength={200} value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} /></Form.Item>
            <Form.Item label={t("packages.description")} htmlFor="ap-desc"><Input.TextArea id="ap-desc" rows={2} maxLength={1000} value={draft.description ?? ""} onChange={(e) => setDraft({ ...draft, description: e.target.value })} /></Form.Item>
            <Form.Item label={t("packages.groups")} htmlFor="ap-groups">
              <Select id="ap-groups" mode="multiple" optionFilterProp="label" value={draft.groupIds} onChange={(v: string[]) => setDraft({ ...draft, groupIds: v })}
                options={plainGroups.map((g) => ({ value: g.id, label: g.displayName }))} />
            </Form.Item>
            {can("apps.read") && (
              <Form.Item label={t("packages.apps")} htmlFor="ap-apps">
                <Select id="ap-apps" mode="multiple" optionFilterProp="label" value={draft.appIds} onChange={(v: string[]) => setDraft({ ...draft, appIds: v })} options={appOptions} />
              </Form.Item>
            )}
            <Form.Item>
              <Checkbox checked={draft.requestable} onChange={(e) => setDraft({ ...draft, requestable: e.target.checked })}>{t("packages.requestable")}</Checkbox>
            </Form.Item>
            {draft.requestable && <>
              <Form.Item label={t("packages.requestors")} htmlFor="ap-requestors" extra={t("packages.requestors_help")}>
                <Select id="ap-requestors" mode="multiple" optionFilterProp="label" value={draft.requestorGroupIds} onChange={(v: string[]) => setDraft({ ...draft, requestorGroupIds: v })}
                  options={(groups.data?.items ?? []).map((g) => ({ value: g.id, label: g.displayName }))} />
              </Form.Item>
              <Form.Item>
                <Space wrap>
                  <Checkbox checked={draft.approvalRequired} onChange={(e) => setDraft({ ...draft, approvalRequired: e.target.checked })}>{t("packages.approval_required")}</Checkbox>
                  <Checkbox checked={draft.requireJustification} onChange={(e) => setDraft({ ...draft, requireJustification: e.target.checked })}>{t("packages.reason_required")}</Checkbox>
                </Space>
              </Form.Item>
              {draft.approvalRequired && <>
                <Form.Item label={t("packages.approvers")} htmlFor="ap-approvers">
                  <Select id="ap-approvers" value={draft.approvers} onChange={(v: Draft["approvers"]) => setDraft({ ...draft, approvers: v })}
                    options={[{ value: "MANAGER", label: t("packages.approval_manager") }, { value: "SELECTED", label: t("packages.approval_selected") }]} />
                </Form.Item>
                <Form.Item label={draft.approvers === "SELECTED" ? t("packages.approver_people") : t("packages.fallback_people")} htmlFor="ap-people">
                  <Select id="ap-people" mode="multiple" showSearch filterOption={false} onSearch={setQ} value={draft.approverIds} onChange={(v: string[]) => setDraft({ ...draft, approverIds: v })}
                    options={chosenOptions(draft.approverIds)} />
                </Form.Item>
                <Form.Item label={t("packages.second_people")} htmlFor="ap-second" extra={t("packages.second_help")}>
                  <Select id="ap-second" mode="multiple" showSearch filterOption={false} onSearch={setQ} value={draft.secondApproverIds} onChange={(v: string[]) => setDraft({ ...draft, secondApproverIds: v })}
                    options={chosenOptions(draft.secondApproverIds)} />
                </Form.Item>
              </>}
            </>}
            <Form.Item label={t("packages.duration")} htmlFor="ap-days">
              <InputNumber id="ap-days" min={1} max={365} value={draft.durationDays} onChange={(v) => setDraft({ ...draft, durationDays: v ?? 90 })} />
            </Form.Item>
          </Form>
        )}
      </Modal>
    </Card>
  );
}

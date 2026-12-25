import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Input, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type DirectoryUser, type Group, type Page } from "../api/client";

interface ApiRole {
  value: string;
  displayName: string;
  description: string | null;
}

interface TabApi {
  enabled: boolean;
  identifier: string;
  preAuthorizedResources: string[];
  roles: ApiRole[];
}

interface RoleAssignment {
  id: string;
  role: string;
  kind: "USER" | "GROUP";
  principalId: string;
  displayName: string;
}

/** Contract 1.42 (docs/00 D112, docs/13 row 9f): roles the organisation defines for its application's API, and who holds them. */
export function ApiRolesModal({ app, canWrite, onClose }: { app: { id: string; name: string } | null; canWrite: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const id = app?.id;
  const tab = useQuery({ queryKey: ["app-api", id], queryFn: () => api<TabApi>(`/admin/v1/applications/${id}/api`), enabled: !!id });
  const assignments = useQuery({ queryKey: ["app-api-roles", id], queryFn: () => api<RoleAssignment[]>(`/admin/v1/applications/${id}/api/role-assignments`), enabled: !!id });
  const [roles, setRoles] = useState<ApiRole[]>([]);
  const [problem, setProblem] = useState<string | null>(null);
  const [role, setRole] = useState<string | undefined>();
  const [who, setWho] = useState<string | undefined>();
  const [q, setQ] = useState("");
  useEffect(() => {
    if (tab.data) {
      setRoles(tab.data.roles);
      setProblem(null);
    }
  }, [tab.data]);
  const people = useQuery({ queryKey: ["users", "pick", q], queryFn: () => api<Page<DirectoryUser>>(`/admin/v1/users?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 });
  const groups = useQuery({ queryKey: ["groups", "pick", q], queryFn: () => api<Page<Group>>(`/admin/v1/groups?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 });
  const fail = (e: unknown) => setProblem(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const save = useMutation({
    mutationFn: () => api(`/admin/v1/applications/${id}/api/roles`, { method: "PUT", body: { roles: roles.map((r) => ({ ...r, description: r.description || null })) } }),
    onSuccess: async () => {
      void message.success(t("common.saved"));
      setProblem(null);
      await qc.invalidateQueries({ queryKey: ["app-api", id] });
      await qc.invalidateQueries({ queryKey: ["app-api-roles", id] });
      await qc.invalidateQueries({ queryKey: ["app-manifest", id] });
    },
    onError: fail,
  });
  const turn = useMutation({
    mutationFn: (enabled: boolean) => api(`/admin/v1/applications/${id}/api`, { method: "PUT", body: { enabled, preAuthorizedResources: tab.data?.preAuthorizedResources ?? [] } }),
    onSuccess: async () => {
      setProblem(null);
      await qc.invalidateQueries({ queryKey: ["app-api", id] });
      await qc.invalidateQueries({ queryKey: ["app-manifest", id] });
    },
    onError: fail,
  });
  const assign = useMutation({
    mutationFn: () => {
      const [kind, principal] = (who ?? "").split(":");
      return api(`/admin/v1/applications/${id}/api/role-assignments`, { method: "POST", body: { role, ...(kind === "u" ? { userId: principal } : { groupId: principal }) } });
    },
    onSuccess: async () => {
      setWho(undefined);
      setProblem(null);
      await qc.invalidateQueries({ queryKey: ["app-api-roles", id] });
    },
    onError: fail,
  });
  const unassign = useMutation({
    mutationFn: (assignmentId: string) => api(`/admin/v1/applications/${id}/api/role-assignments/${assignmentId}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["app-api-roles", id] }),
    onError: fail,
  });
  const update = (i: number, patch: Partial<ApiRole>) => setRoles(roles.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  const saved = tab.data?.roles ?? [];
  const options = [
    ...(people.data?.items ?? []).map((u) => ({ value: `u:${u.id}`, label: `${u.displayName} (${u.userPrincipalName})` })),
    ...(groups.data?.items ?? []).map((g) => ({ value: `g:${g.id}`, label: `${g.displayName} · ${t("api_roles.group")}` })),
  ];

  return (
    <Modal open={app !== null} width={820} title={app ? `${t("api_roles.title")}: ${app.name}` : ""} onCancel={onClose} footer={null} destroyOnClose>
      <Typography.Paragraph type="secondary">{t("api_roles.help", { identifier: tab.data?.identifier ?? "" })}</Typography.Paragraph>
      {tab.data && (
        <Space style={{ marginBottom: 12 }}>
          <Switch id="api-on" checked={tab.data.enabled} disabled={!canWrite} loading={turn.isPending} onChange={(v) => turn.mutate(v)} />
          <label htmlFor="api-on">{t("api_roles.api_on")}</label>
        </Space>
      )}
      {tab.data && !tab.data.enabled && <Alert type="info" showIcon message={t("api_roles.api_off")} style={{ marginBottom: 12 }} />}
      {problem && <Alert type="error" showIcon message={problem} style={{ marginBottom: 12 }} />}
      <Typography.Title level={5}>{t("api_roles.roles")}</Typography.Title>
      <Table<ApiRole> size="small" rowKey={(_, i) => String(i)} pagination={false} scroll={{ x: 640 }} dataSource={roles} locale={{ emptyText: t("api_roles.none") }}
        columns={[
          { title: t("api_roles.value"), render: (_, r, i) => <Input aria-label={t("api_roles.value")} value={r.value} readOnly={!canWrite} onChange={(e) => update(i, { value: e.target.value })} /> },
          { title: t("api_roles.display_name"), render: (_, r, i) => <Input aria-label={t("api_roles.display_name")} value={r.displayName} readOnly={!canWrite} onChange={(e) => update(i, { displayName: e.target.value })} /> },
          { title: t("api_roles.description"), render: (_, r, i) => <Input aria-label={t("api_roles.description")} value={r.description ?? ""} readOnly={!canWrite} onChange={(e) => update(i, { description: e.target.value })} /> },
          ...(canWrite ? [{ title: "", width: 60, render: (_: unknown, __: ApiRole, i: number) => <Button size="small" danger onClick={() => setRoles(roles.filter((_, j) => j !== i))}>{t("common.remove")}</Button> }] : []),
        ]} />
      {canWrite && (
        <Space style={{ marginTop: 8, marginBottom: 16 }}>
          <Button onClick={() => setRoles([...roles, { value: "", displayName: "", description: null }])}>{t("api_roles.add")}</Button>
          <Button type="primary" loading={save.isPending} onClick={() => save.mutate()}>{t("common.save")}</Button>
        </Space>
      )}
      <Typography.Title level={5}>{t("api_roles.holders")}</Typography.Title>
      {canWrite && saved.length > 0 && (
        <Space wrap style={{ marginBottom: 8 }}>
          <Select aria-label={t("api_roles.role")} placeholder={t("api_roles.role")} style={{ width: 200 }} value={role} onChange={setRole}
            options={saved.map((r) => ({ value: r.value, label: r.displayName }))} />
          <Select aria-label={t("api_roles.who")} placeholder={t("api_roles.who")} style={{ width: 300 }} showSearch filterOption={false} value={who} onChange={setWho}
            onSearch={setQ} options={options} notFoundContent={q ? undefined : t("api_roles.type_to_search")} />
          <Button disabled={!role || !who} loading={assign.isPending} onClick={() => assign.mutate()}>{t("api_roles.assign")}</Button>
        </Space>
      )}
      <Table<RoleAssignment> size="small" rowKey="id" pagination={false} dataSource={assignments.data ?? []} loading={assignments.isLoading} locale={{ emptyText: t("api_roles.no_holders") }}
        columns={[
          { title: t("api_roles.role"), dataIndex: "role", render: (v: string) => <Tag>{v}</Tag> },
          { title: t("api_roles.who"), render: (_, a) => <>{a.displayName}{a.kind === "GROUP" && <Tag style={{ marginLeft: 8 }}>{t("api_roles.group")}</Tag>}</> },
          ...(canWrite ? [{
            title: "", width: 80, render: (_: unknown, a: RoleAssignment) => (
              <Popconfirm title={t("api_roles.unassign_confirm")} onConfirm={() => unassign.mutate(a.id)} okText={t("common.yes")} cancelText={t("common.no")}>
                <Button size="small" danger>{t("common.remove")}</Button>
              </Popconfirm>
            ),
          }] : []),
        ]} />
    </Modal>
  );
}

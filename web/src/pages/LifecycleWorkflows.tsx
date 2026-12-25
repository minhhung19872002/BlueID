import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, Checkbox, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type DirectoryUser, type Group, type OrgUnit, type Page, type Subscription } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";

interface Task { type: string; groupIds?: string[] | null; skus?: string[] | null }

interface Workflow {
  id: string;
  name: string;
  description: string | null;
  kind: "JOINER" | "LEAVER";
  enabled: boolean;
  offsetDays: number;
  orgUnitIds: string[];
  tasks: Task[];
  lastRunAt: string | null;
}

interface Run {
  id: string;
  userId: string;
  userPrincipalName: string | null;
  displayName: string | null;
  triggerDate: string | null;
  onDemand: boolean;
  status: string;
  results: { type: string; status: string; code: string | null }[];
  createdAt: string;
}

type Draft = Omit<Workflow, "id" | "lastRunAt"> & { id?: string };

const tasksOf: Record<Workflow["kind"], string[]> = {
  JOINER: ["ENABLE_ACCOUNT", "ADD_TO_GROUPS", "ASSIGN_LICENSES", "SEND_WELCOME_MAIL", "NOTIFY_MANAGER"],
  LEAVER: ["DISABLE_ACCOUNT", "REMOVE_FROM_GROUPS", "REMOVE_LICENSES", "NOTIFY_MANAGER", "DELETE_ACCOUNT"],
};

const statusColor: Record<string, string> = { COMPLETED: "green", DONE: "green", FAILED: "red", SKIPPED: "default", RUNNING: "blue" };

/** Contract 1.42 (docs/00 D115, docs/13 row 18g): joiner and leaver workflows that run on people's hire and leave dates. */
export function LifecycleWorkflowsCard({ canWrite, prefs }: { canWrite: boolean; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["lifecycle"], queryFn: () => api<Workflow[]>("/admin/v1/lifecycle-workflows") });
  const [draft, setDraft] = useState<Draft | null>(null);
  const [runsOf, setRunsOf] = useState<Workflow | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const fail = (e: unknown) => setProblem(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const remove = useMutation({
    mutationFn: (id: string) => api(`/admin/v1/lifecycle-workflows/${id}`, { method: "DELETE" }),
    onSuccess: async () => { void message.success(t("guests.saved")); await qc.invalidateQueries({ queryKey: ["lifecycle"] }); },
    onError: fail,
  });

  return (
    <Card title={t("lifecycle.title")} extra={canWrite && (
      <Button onClick={() => { setProblem(null); setDraft({ name: "", description: null, kind: "JOINER", enabled: true, offsetDays: 0, orgUnitIds: [], tasks: [] }); }}>
        {t("lifecycle.new")}</Button>
    )}>
      <Typography.Paragraph type="secondary">{t("lifecycle.help")}</Typography.Paragraph>
      {problem && !draft && <Alert type="error" showIcon message={problem} style={{ marginBottom: 12 }} />}
      <Table<Workflow> rowKey="id" dataSource={list.data ?? []} pagination={false} scroll={{ x: 720 }}
        columns={[
          { title: t("lifecycle.name"), render: (_, w) => <><div>{w.name}</div>{!w.enabled && <Tag>{t("lifecycle.off")}</Tag>}</> },
          { title: t("lifecycle.kind"), render: (_, w) => <Tag color={w.kind === "JOINER" ? "blue" : "orange"}>{t(`lifecycle.kind_${w.kind}`)}</Tag> },
          { title: t("lifecycle.when"), render: (_, w) => t(w.offsetDays === 0 ? "lifecycle.on_day" : w.offsetDays < 0 ? "lifecycle.days_before" : "lifecycle.days_after",
            { days: Math.abs(w.offsetDays), date: t(`lifecycle.date_${w.kind}`) }) },
          { title: t("lifecycle.tasks"), render: (_, w) => <Space wrap size={4}>{w.tasks.map((x) => <Tag key={x.type}>{t(`lifecycle.task_${x.type}`)}</Tag>)}</Space> },
          { title: t("common.actions"), render: (_, w) => (
            <Space wrap>
              <Button size="small" onClick={() => setRunsOf(w)}>{t("lifecycle.runs")}</Button>
              {canWrite && <Button size="small" onClick={() => { setProblem(null); setDraft({ ...w }); }}>{t("common.edit")}</Button>}
              {canWrite && (
                <Popconfirm title={t("lifecycle.delete_confirm")} onConfirm={() => remove.mutate(w.id)} okText={t("common.yes")} cancelText={t("common.no")}>
                  <Button size="small" danger>{t("common.remove")}</Button>
                </Popconfirm>
              )}
            </Space>
          ) },
        ]} />
      {draft && <WorkflowEditor draft={draft} problem={problem} setProblem={setProblem} onClose={() => setDraft(null)} />}
      {runsOf && <RunsModal prefs={prefs} workflow={runsOf} canWrite={canWrite} onClose={() => setRunsOf(null)} />}
    </Card>
  );
}

function WorkflowEditor({ draft, problem, setProblem, onClose }: { draft: Draft; problem: string | null; setProblem: (p: string | null) => void; onClose: () => void }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const [d, setD] = useState<Draft>(draft);
  const [q, setQ] = useState("");
  const units = useQuery({ queryKey: ["org-units"], queryFn: () => api<OrgUnit[]>("/admin/v1/org-units") });
  const subs = useQuery({ queryKey: ["subscriptions"], queryFn: () => api<Subscription[]>("/admin/v1/subscriptions") });
  const groups = useQuery({ queryKey: ["groups", "pick", q], queryFn: () => api<Page<Group>>(`/admin/v1/groups?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 });
  const [groupLabels, setGroupLabels] = useState<Record<string, string>>({});
  const save = useMutation({
    mutationFn: () => api(d.id ? `/admin/v1/lifecycle-workflows/${d.id}` : "/admin/v1/lifecycle-workflows", {
      method: d.id ? "PUT" : "POST",
      body: { name: d.name, description: d.description, kind: d.kind, enabled: d.enabled, offsetDays: d.offsetDays, orgUnitIds: d.orgUnitIds, tasks: d.tasks },
    }),
    onSuccess: async () => { void message.success(t("guests.saved")); await qc.invalidateQueries({ queryKey: ["lifecycle"] }); onClose(); },
    onError: (e) => setProblem(e instanceof ApiFailure ? e.message : String(e)),
  });
  const has = (type: string) => d.tasks.some((x) => x.type === type);
  const toggle = (type: string, on: boolean) => {
    // Keep the order of the list: deleting the account always comes last.
    const types = tasksOf[d.kind].filter((x) => (x === type ? on : has(x)));
    setD({ ...d, tasks: types.map((x) => d.tasks.find((y) => y.type === x) ?? { type: x }) });
  };
  const setTask = (type: string, patch: Partial<Task>) => setD({ ...d, tasks: d.tasks.map((x) => (x.type === type ? { ...x, ...patch } : x)) });
  const groupTask = d.tasks.find((x) => x.type === "ADD_TO_GROUPS");
  const groupOptions = [
    ...(groupTask?.groupIds ?? []).map((id) => ({ value: id, label: groupLabels[id] ?? id })),
    ...(groups.data?.items ?? []).filter((g) => !(groupTask?.groupIds ?? []).includes(g.id)).map((g) => ({ value: g.id, label: g.displayName })),
  ];

  return (
    <Modal open title={d.id ? t("lifecycle.edit") : t("lifecycle.new")} onCancel={onClose} onOk={() => save.mutate()} okText={t("common.save")}
      confirmLoading={save.isPending} width={720}>
      {problem && <Alert type="error" showIcon message={problem} style={{ marginBottom: 12 }} />}
      <Form layout="vertical">
        <Form.Item label={t("lifecycle.name")} htmlFor="lc-name"><Input id="lc-name" value={d.name} maxLength={100} onChange={(e) => setD({ ...d, name: e.target.value })} /></Form.Item>
        <Space wrap size="large" align="start">
          <Form.Item label={t("lifecycle.kind")} htmlFor="lc-kind">
            <Select id="lc-kind" style={{ minWidth: 200 }} value={d.kind} disabled={!!d.id} aria-label={t("lifecycle.kind")}
              onChange={(k: Workflow["kind"]) => setD({ ...d, kind: k, tasks: [] })}
              options={(["JOINER", "LEAVER"] as const).map((k) => ({ value: k, label: t(`lifecycle.kind_${k}`) }))} />
          </Form.Item>
          <Form.Item label={t("lifecycle.offset")} htmlFor="lc-offset" extra={t("lifecycle.offset_help")}>
            <InputNumber id="lc-offset" min={-60} max={60} value={d.offsetDays} onChange={(v) => setD({ ...d, offsetDays: v ?? 0 })} />
          </Form.Item>
          <Form.Item label={t("lifecycle.enabled")} htmlFor="lc-enabled"><Switch id="lc-enabled" checked={d.enabled} onChange={(v) => setD({ ...d, enabled: v })} /></Form.Item>
        </Space>
        <Form.Item label={t("lifecycle.units")} htmlFor="lc-units" extra={t("lifecycle.units_help")}>
          <Select id="lc-units" mode="multiple" value={d.orgUnitIds} onChange={(v: string[]) => setD({ ...d, orgUnitIds: v })} aria-label={t("lifecycle.units")}
            options={(units.data ?? []).map((u) => ({ value: u.id, label: u.name }))} optionFilterProp="label" />
        </Form.Item>
        <Typography.Text strong>{t("lifecycle.tasks")}</Typography.Text>
        <Space direction="vertical" style={{ width: "100%", marginTop: 8 }}>
          {tasksOf[d.kind].map((type) => (
            <div key={type}>
              <Checkbox checked={has(type)} onChange={(e) => toggle(type, e.target.checked)}>{t(`lifecycle.task_${type}`)}</Checkbox>
              {type === "ADD_TO_GROUPS" && has(type) && (
                <Select mode="multiple" showSearch filterOption={false} onSearch={setQ} style={{ width: "100%", marginTop: 4 }} aria-label={t("lifecycle.task_ADD_TO_GROUPS")}
                  value={groupTask?.groupIds ?? []} options={groupOptions}
                  onChange={(v: string[], opts) => {
                    const labels = { ...groupLabels };
                    (Array.isArray(opts) ? opts : []).forEach((o) => { if (o && "value" in o) labels[String(o.value)] = String(o.label); });
                    setGroupLabels(labels);
                    setTask(type, { groupIds: v });
                  }} />
              )}
              {type === "ASSIGN_LICENSES" && has(type) && (
                <Select mode="multiple" style={{ width: "100%", marginTop: 4 }} aria-label={t("lifecycle.task_ASSIGN_LICENSES")}
                  value={d.tasks.find((x) => x.type === type)?.skus ?? []} onChange={(v: string[]) => setTask(type, { skus: v })}
                  options={(subs.data ?? []).map((s) => ({ value: s.sku, label: s.sku }))} />
              )}
            </div>
          ))}
        </Space>
        <Typography.Paragraph type="secondary" style={{ marginTop: 12 }}>{t("lifecycle.admins_note")}</Typography.Paragraph>
      </Form>
    </Modal>
  );
}

function RunsModal({ workflow, canWrite, onClose, prefs }: { prefs: DisplayPrefs; workflow: Workflow; canWrite: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const runs = useQuery({ queryKey: ["lifecycle", workflow.id, "runs"], queryFn: () => api<Run[]>(`/admin/v1/lifecycle-workflows/${workflow.id}/runs`) });
  const [q, setQ] = useState("");
  const [who, setWho] = useState<string | undefined>();
  const [problem, setProblem] = useState<string | null>(null);
  const people = useQuery({ queryKey: ["users", "pick", q], queryFn: () => api<Page<DirectoryUser>>(`/admin/v1/users?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 });
  const run = useMutation({
    mutationFn: () => api<Run>(`/admin/v1/lifecycle-workflows/${workflow.id}/run`, { method: "POST", body: { userId: who } }),
    onSuccess: async () => { setProblem(null); setWho(undefined); await qc.invalidateQueries({ queryKey: ["lifecycle"] }); },
    onError: (e) => setProblem(e instanceof ApiFailure ? e.message : String(e)),
  });

  return (
    <Modal open title={`${t("lifecycle.runs")} · ${workflow.name}`} onCancel={onClose} footer={null} width={820}>
      {problem && <Alert type="error" showIcon message={problem} style={{ marginBottom: 12 }} />}
      {canWrite && (
        <Space wrap style={{ marginBottom: 12 }}>
          <Select showSearch filterOption={false} onSearch={setQ} style={{ minWidth: 260 }} placeholder={t("lifecycle.pick_person")} aria-label={t("lifecycle.pick_person")}
            value={who} onChange={setWho} options={(people.data?.items ?? []).map((u) => ({ value: u.id, label: `${u.displayName} · ${u.userPrincipalName}` }))} />
          <Popconfirm title={t("lifecycle.run_confirm")} onConfirm={() => run.mutate()} okText={t("common.yes")} cancelText={t("common.no")} disabled={!who}>
            <Button disabled={!who} loading={run.isPending}>{t("lifecycle.run_now")}</Button>
          </Popconfirm>
        </Space>
      )}
      <Table<Run> rowKey="id" dataSource={runs.data ?? []} pagination={{ pageSize: 20 }} scroll={{ x: 700 }} size="small"
        columns={[
          { title: t("lifecycle.person"), render: (_, r) => <><div>{r.displayName ?? r.userId}</div><Typography.Text type="secondary">{r.userPrincipalName}</Typography.Text></> },
          { title: t("lifecycle.trigger"), render: (_, r) => (r.onDemand ? <Tag>{t("lifecycle.on_demand")}</Tag> : r.triggerDate) },
          { title: t("lifecycle.status"), render: (_, r) => <Tag color={statusColor[r.status]}>{t(`lifecycle.status_${r.status}`)}</Tag> },
          { title: t("lifecycle.tasks"), render: (_, r) => (
            <Space wrap size={4}>{r.results.map((x) => (
              <Tag key={x.type} color={statusColor[x.status]}>{x.type === "RUN" ? x.code : t(`lifecycle.task_${x.type}`)}{x.code && x.type !== "RUN" ? ` (${x.code})` : ""}</Tag>
            ))}</Space>
          ) },
          { title: t("lifecycle.at"), render: (_, r) => formatDateTime(r.createdAt, prefs) },
        ]} />
    </Modal>
  );
}

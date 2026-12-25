import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type DirectoryUser, type Group, type Me, type Page } from "../api/client";
import { roleName } from "../readable";
import { formatDateTime, type DisplayPrefs } from "../format";

/** docs/00 D103: an access review and its progress. */
interface AccessReview {
  id: string; name: string; kind: "GROUP_MEMBERS" | "ADMIN_ROLES" | "GUESTS"; groupId: string | null; groupName: string | null; reviewers: string; reviewerIds: string[];
  defaultDecision: "KEEP" | "REMOVE"; createdAt: string; endsAt: string; status: "ACTIVE" | "COMPLETED" | "CANCELLED"; completedAt: string | null; appliedAt: string | null;
  total: number; decided: number; denied: number; removed: number; repeatMonths: number | null; nextStartAt: string | null; repeatProblem: string | null;
}
interface ReviewItem {
  id: string; userId: string; userPrincipalName: string | null; displayName: string | null; roleCode: string | null; decision: string | null; decidedBy: string | null;
  decidedAt: string | null; justification: string | null; outcome: string | null;
}
interface Draft { name: string; kind: "GROUP_MEMBERS" | "ADMIN_ROLES" | "GUESTS"; groupId: string | null; reviewers: string; reviewerIds: string[]; defaultDecision: "KEEP" | "REMOVE"; durationDays: number; repeatMonths: number | null }

const statusColour: Record<string, string> = { ACTIVE: "blue", COMPLETED: "green", CANCELLED: "default" };

/** Access reviews of the organisation (administrators): start, follow, end early or cancel. */
export function AccessReviewsCard({ me, prefs }: { me: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const can = (p: string) => me.permissions.includes(p);
  const reviews = useQuery({ queryKey: ["access-reviews"], queryFn: () => api<AccessReview[]>("/admin/v1/access-reviews") });
  const groups = useQuery({ queryKey: ["groups", "all-for-access"], queryFn: () => api<Page<Group>>("/admin/v1/groups?top=200") });
  const [q, setQ] = useState("");
  const people = useQuery({ queryKey: ["users", "pick", q], queryFn: () => api<Page<DirectoryUser>>(`/admin/v1/users?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 });
  const [draft, setDraft] = useState<Draft | null>(null);
  const [open, setOpen] = useState<AccessReview | null>(null);
  const items = useQuery({ queryKey: ["access-reviews", open?.id], queryFn: () => api<ReviewItem[]>(`/admin/v1/access-reviews/${open!.id}/items`), enabled: open !== null });
  const call = useMutation({
    mutationFn: (x: { path: string; body?: unknown }) => api<unknown>(x.path, { method: "POST", body: x.body ?? {} }),
    onSuccess: () => { setDraft(null); void qc.invalidateQueries({ queryKey: ["access-reviews"] }); },
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  const reviewable = (groups.data?.items ?? []).filter((g) => g.membership === "ASSIGNED" && g.source !== "SCIM" && g.source !== "LDAP_SYNC");
  const reviewersNeedPeople = draft?.reviewers === "SELECTED" || draft?.reviewers === "MANAGERS";

  return (
    <Card title={t("reviews.title")} extra={can("policies.write") && (
      <Button onClick={() => setDraft({ name: "", kind: "GROUP_MEMBERS", groupId: null, reviewers: "OWNERS", reviewerIds: [], defaultDecision: "KEEP", durationDays: 14, repeatMonths: null })}>
        {t("reviews.new")}</Button>
    )}>
      <Typography.Paragraph type="secondary">{t("reviews.intro")}</Typography.Paragraph>
      <Table<AccessReview> rowKey="id" dataSource={reviews.data ?? []} pagination={false} scroll={{ x: 820 }}
        columns={[
          { title: t("reviews.name"), render: (_, r) => <><div>{r.name}</div><Typography.Text type="secondary">{r.kind === "ADMIN_ROLES" ? t("reviews.kind_roles") : r.kind === "GUESTS" ? t("reviews.kind_guests") : r.groupName ?? "—"}</Typography.Text></> },
          { title: t("reviews.reviewers"), dataIndex: "reviewers", render: (v: string) => t(`reviews.by_${v.toLowerCase()}`) },
          { title: t("reviews.ends"), dataIndex: "endsAt", render: (v: string, r) => <>
            <div>{formatDateTime(v, prefs)}</div>
            {r.nextStartAt && <Typography.Text type="secondary">{t(`reviews.repeat_months_${r.repeatMonths}`)}, {t("reviews.next_round", { time: formatDateTime(r.nextStartAt, prefs) })}</Typography.Text>}
            {r.repeatProblem && <div><Typography.Text type="warning">{t("reviews.problem", { why: t(`reviews.problem_${r.repeatProblem}`, { defaultValue: r.repeatProblem }) })}</Typography.Text></div>}
          </> },
          { title: t("reviews.progress"), render: (_, r) => t("reviews.progress_value", { decided: r.decided, total: r.total, removed: r.removed }) },
          { title: t("reviews.status"), dataIndex: "status", render: (v: string) => <Tag color={statusColour[v]}>{t(`reviews.status_${v.toLowerCase()}`)}</Tag> },
          { title: t("common.actions"), render: (_, r) => (
            <Space wrap>
              <Button size="small" onClick={() => setOpen(r)}>{t("reviews.items")}</Button>
              {can("policies.write") && r.status === "ACTIVE" && <>
                <Popconfirm title={t("reviews.complete_confirm")} onConfirm={() => call.mutate({ path: `/admin/v1/access-reviews/${r.id}/complete` })} okText={t("common.yes")} cancelText={t("common.no")}>
                  <Button size="small">{t("reviews.complete")}</Button>
                </Popconfirm>
                <Popconfirm title={t(r.nextStartAt ? "reviews.cancel_confirm_repeat" : "reviews.cancel_confirm")} onConfirm={() => call.mutate({ path: `/admin/v1/access-reviews/${r.id}/cancel` })} okText={t("common.yes")} cancelText={t("common.no")}>
                  <Button size="small" danger>{t("reviews.cancel")}</Button>
                </Popconfirm>
              </>}
              {can("policies.write") && r.nextStartAt && (
                <Popconfirm title={t("reviews.stop_repeating_confirm")} onConfirm={() => call.mutate({ path: `/admin/v1/access-reviews/${r.id}/stop-repeating` })} okText={t("common.yes")} cancelText={t("common.no")}>
                  <Button size="small">{t("reviews.stop_repeating")}</Button>
                </Popconfirm>
              )}
            </Space>
          ) },
        ]} />

      <Modal open={open !== null} title={open?.name} onCancel={() => setOpen(null)} footer={null} width={900} destroyOnClose>
        <Table<ReviewItem> rowKey="id" dataSource={items.data ?? []} loading={items.isLoading} pagination={{ pageSize: 20, hideOnSinglePage: true }} scroll={{ x: 720 }}
          columns={[
            { title: t("user.upn"), render: (_, i) => <><div>{i.displayName ?? "—"}</div><Typography.Text type="secondary"><bdi>{i.userPrincipalName ?? "—"}</bdi></Typography.Text></> },
            ...(open?.kind === "ADMIN_ROLES" ? [{ title: t("org.role"), dataIndex: "roleCode", render: (v: string) => <Tag>{roleName(t, v)}</Tag> }] : []),
            { title: t("reviews.decision"), render: (_, i) => i.decision
              ? <><Tag color={i.decision === "APPROVE" ? "green" : "red"}>{t(`reviews.decision_${i.decision.toLowerCase()}`)}</Tag><div><Typography.Text type="secondary">{i.decidedBy ?? ""}</Typography.Text></div>{i.justification && <div>{i.justification}</div>}</>
              : <Tag>{t("reviews.not_decided")}</Tag> },
            { title: t("reviews.outcome"), dataIndex: "outcome", render: (v: string | null) => (v ? t(`reviews.outcome_${v.toLowerCase()}`) : "—") },
          ]} />
      </Modal>

      <Modal open={draft !== null} title={t("reviews.new")} onCancel={() => setDraft(null)} destroyOnClose okText={t("reviews.start")} cancelText={t("common.cancel")}
        okButtonProps={{ loading: call.isPending, disabled: !draft?.name || (draft.kind === "GROUP_MEMBERS" && !draft.groupId) || (draft.reviewers === "SELECTED" && draft.reviewerIds.length === 0) }}
        onOk={() => draft && call.mutate({ path: "/admin/v1/access-reviews", body: { ...draft, groupId: draft.kind === "GROUP_MEMBERS" ? draft.groupId : null, reviewerIds: reviewersNeedPeople ? draft.reviewerIds : [] } })}>
        {draft && (
          <Form layout="vertical">
            <Form.Item label={t("reviews.name")} htmlFor="ar-name"><Input id="ar-name" maxLength={200} value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} /></Form.Item>
            <Form.Item label={t("reviews.kind")} htmlFor="ar-kind">
              <Select id="ar-kind" value={draft.kind} onChange={(v: Draft["kind"]) => setDraft({ ...draft, kind: v, reviewers: v !== "GROUP_MEMBERS" && draft.reviewers === "OWNERS" ? "SELECTED" : draft.reviewers })}
                options={[{ value: "GROUP_MEMBERS", label: t("reviews.kind_group") }, { value: "ADMIN_ROLES", label: t("reviews.kind_roles") }, { value: "GUESTS", label: t("reviews.kind_guests") }]} />
            </Form.Item>
            {draft.kind === "GROUP_MEMBERS" && (
              <Form.Item label={t("reviews.group")} htmlFor="ar-group">
                <Select id="ar-group" showSearch optionFilterProp="label" value={draft.groupId ?? undefined} onChange={(v: string) => setDraft({ ...draft, groupId: v })}
                  options={reviewable.map((g) => ({ value: g.id, label: g.displayName }))} />
              </Form.Item>
            )}
            <Form.Item label={t("reviews.reviewers")} htmlFor="ar-reviewers">
              <Select id="ar-reviewers" value={draft.reviewers} onChange={(v: string) => setDraft({ ...draft, reviewers: v })}
                options={["OWNERS", "MANAGERS", "SELECTED", "SELF"].filter((v) => v !== "OWNERS" || draft.kind === "GROUP_MEMBERS").map((v) => ({ value: v, label: t(`reviews.by_${v.toLowerCase()}`) }))} />
            </Form.Item>
            {reviewersNeedPeople && (
              <Form.Item label={draft.reviewers === "SELECTED" ? t("reviews.selected_people") : t("reviews.fallback_people")} htmlFor="ar-people">
                <Select id="ar-people" mode="multiple" showSearch filterOption={false} onSearch={setQ} value={draft.reviewerIds} onChange={(v: string[]) => setDraft({ ...draft, reviewerIds: v })}
                  options={(people.data?.items ?? []).map((u) => ({ value: u.id, label: `${u.displayName} (${u.userPrincipalName})` }))} />
              </Form.Item>
            )}
            <Form.Item label={t("reviews.default")} htmlFor="ar-default">
              <Select id="ar-default" value={draft.defaultDecision} onChange={(v: Draft["defaultDecision"]) => setDraft({ ...draft, defaultDecision: v })}
                options={[{ value: "KEEP", label: t("reviews.default_keep") }, { value: "REMOVE", label: t("reviews.default_remove") }]} />
            </Form.Item>
            <Form.Item label={t("reviews.duration")} htmlFor="ar-days">
              <InputNumber id="ar-days" min={1} max={draft.repeatMonths ? Math.min(180, draft.repeatMonths * 28) : 180} value={draft.durationDays} onChange={(v) => setDraft({ ...draft, durationDays: v ?? 14 })} />
            </Form.Item>
            <Form.Item label={t("reviews.repeat")} htmlFor="ar-repeat" extra={t("reviews.repeat_help")}>
              <Select id="ar-repeat" value={draft.repeatMonths ?? 0} onChange={(v: number) => setDraft({ ...draft, repeatMonths: v || null, durationDays: v ? Math.min(draft.durationDays, v * 28) : draft.durationDays })}
                options={[0, 1, 3, 6, 12].map((v) => ({ value: v, label: t(v ? `reviews.repeat_months_${v}` : "reviews.repeat_none") }))} />
            </Form.Item>
          </Form>
        )}
      </Modal>
    </Card>
  );
}

import { useEffect, useState } from "react";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, Descriptions, Form, Input, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type Page } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";

const CATEGORIES = ["PRODUCTIVITY", "COMMUNICATION", "FINANCE", "HR", "SALES", "IT", "SECURITY", "EDUCATION", "OTHER"];

interface Item {
  applicationId: string; clientId: string; application: string; publisher: string | null; publisherDomain: string | null; verifiedPublisher: boolean; description: string | null;
  category: string | null; scopes: string[]; added: boolean; blocked: boolean;
}
interface Listing {
  listed: boolean; status: string | null; reviewReason: string | null; description: string | null; category: string | null; homepageUrl: string | null; privacyUrl: string | null; termsUrl: string | null;
}
interface Blocked { applicationId: string; application: string; publisher: string | null; blockedAt: string; reason: string | null }
interface Review extends Item {
  homepageUrl: string | null; privacyUrl: string | null; termsUrl: string | null; redirectUris: string[]; submittedAt: string; status: string;
  previous: { application: string; description: string | null; category: string | null; scopes: string[]; redirectUris: string[] } | null;
}

function useFailure() {
  const { t } = useTranslation();
  const { message } = App.useApp();
  return (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
}

function Publisher({ name, domain, verified }: { name: string | null; domain: string | null; verified: boolean }) {
  const { t } = useTranslation();
  return <Space wrap size={4}><bdi>{name ?? "—"}</bdi>{domain && <Typography.Text type="secondary"><bdi>{domain}</bdi></Typography.Text>}{verified && <Tag color="green">{t("app_catalog.verified")}</Tag>}</Space>;
}

/** Contract 1.35: applications other organisations publish; adding one lets the people here use it (consent rules still apply). */
export function CatalogCard({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const onError = useFailure();
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState<string | null>(null);
  const list = useInfiniteQuery({
    queryKey: ["app-catalog", search, category],
    initialPageParam: null as string | null,
    queryFn: ({ pageParam }) => api<Page<Item>>(`/admin/v1/applications/catalog?search=${encodeURIComponent(search)}${category ? `&category=${category}` : ""}${pageParam ? `&cursor=${encodeURIComponent(pageParam)}` : ""}`),
    getNextPageParam: (last) => last.nextCursor,
  });
  const add = useMutation({
    mutationFn: (clientId: string) => api<unknown>("/admin/v1/applications/external", { method: "POST", body: { clientId } }),
    onSuccess: () => Promise.all([qc.invalidateQueries({ queryKey: ["app-catalog"] }), qc.invalidateQueries({ queryKey: ["apps-external"] })]),
    onError,
  });
  return (
    <Card title={t("app_catalog.title")}>
      <Typography.Paragraph type="secondary">{t("app_catalog.help")}</Typography.Paragraph>
      <Space wrap style={{ marginBottom: 16 }}>
        <Input.Search allowClear aria-label={t("app_catalog.search")} placeholder={t("app_catalog.search")} onSearch={setSearch} style={{ maxWidth: 320 }} />
        <Select aria-label={t("app_catalog.category")} allowClear placeholder={t("app_catalog.category")} style={{ minWidth: 180 }} value={category ?? undefined} onChange={(v?: string) => setCategory(v ?? null)}
          options={CATEGORIES.map((c) => ({ value: c, label: t(`app_catalog.category_${c}`) }))} />
      </Space>
      <Table<Item> rowKey="applicationId" size="small" pagination={false} loading={list.isPending} dataSource={list.data?.pages.flatMap((p) => p.items) ?? []} scroll={{ x: 760 }}
        columns={[
          { title: t("apps.name"), render: (_, a) => <Space direction="vertical" size={0}><bdi>{a.application}</bdi><Typography.Text type="secondary">{a.description}</Typography.Text></Space> },
          { title: t("apps.publisher"), render: (_, a) => <Publisher name={a.publisher} domain={a.publisherDomain} verified={a.verifiedPublisher} /> },
          { title: t("app_catalog.category"), dataIndex: "category", render: (v: string | null) => (v ? t(`app_catalog.category_${v}`) : "—") },
          { title: t("apps.scopes"), render: (_, a) => a.scopes.join(" ") },
          { title: t("common.actions"), render: (_, a) => a.blocked ? <Tag color="red">{t("app_catalog.blocked")}</Tag> : a.added ? <Tag color="green">{t("app_catalog.added")}</Tag>
            : canWrite && <Button size="small" loading={add.isPending} onClick={() => add.mutate(a.clientId)}>{t("common.add")}</Button> },
        ]} />
      {list.hasNextPage && <Button style={{ marginTop: 12 }} onClick={() => void list.fetchNextPage()} loading={list.isFetchingNextPage}>{t("common.load_more")}</Button>}
    </Card>
  );
}

/** Contract 1.34: nobody here signs in to a blocked application, whatever was agreed before. */
export function BlockedAppsCard({ candidates, canWrite, prefs }: { candidates: { id: string; name: string }[]; canWrite: boolean; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const onError = useFailure();
  const list = useQuery({ queryKey: ["apps-blocked"], queryFn: () => api<Blocked[]>("/admin/v1/applications/blocked") });
  const [draft, setDraft] = useState<{ applicationId: string | null; reason: string } | null>(null);
  const call = useMutation({
    mutationFn: (x: { path: string; method: string; body?: unknown }) => api<unknown>(`/admin/v1/applications/blocked${x.path}`, { method: x.method, body: x.body }),
    onSuccess: async () => { setDraft(null); await Promise.all([qc.invalidateQueries({ queryKey: ["apps-blocked"] }), qc.invalidateQueries({ queryKey: ["app-catalog"] })]); },
    onError,
  });
  const free = candidates.filter((c) => !(list.data ?? []).some((b) => b.applicationId === c.id));
  return (
    <Card title={t("app_catalog.blocked_title")} extra={canWrite && <Button disabled={free.length === 0} onClick={() => setDraft({ applicationId: null, reason: "" })}>{t("app_catalog.block")}</Button>}>
      <Typography.Paragraph type="secondary">{t("app_catalog.blocked_help")}</Typography.Paragraph>
      <Table<Blocked> rowKey="applicationId" size="small" pagination={false} loading={list.isPending} dataSource={list.data ?? []} scroll={{ x: 620 }}
        columns={[
          { title: t("apps.name"), dataIndex: "application", render: (v: string) => <bdi>{v}</bdi> },
          { title: t("apps.publisher"), dataIndex: "publisher", render: (v: string | null) => v ?? "—" },
          { title: t("license_requests.reason"), render: (_, b) => <>{b.reason ?? "—"}<div><Typography.Text type="secondary">{formatDateTime(b.blockedAt, prefs)}</Typography.Text></div></> },
          { title: t("common.actions"), render: (_, b) => canWrite && (
            <Popconfirm title={t("app_catalog.unblock_confirm", { app: b.application })} onConfirm={() => call.mutate({ path: `/${b.applicationId}`, method: "DELETE" })} okText={t("common.yes")} cancelText={t("common.no")}>
              <Button size="small">{t("app_catalog.unblock")}</Button>
            </Popconfirm>
          ) },
        ]} />
      <Modal open={draft !== null} title={t("app_catalog.block")} onCancel={() => setDraft(null)} destroyOnClose okText={t("app_catalog.block")} cancelText={t("common.cancel")}
        okButtonProps={{ danger: true, loading: call.isPending, disabled: !draft?.applicationId }}
        onOk={() => draft && call.mutate({ path: "", method: "POST", body: { applicationId: draft.applicationId, reason: draft.reason.trim() || null } })}>
        {draft && (
          <Form layout="vertical">
            <Form.Item label={t("app_catalog.application")} htmlFor="ba-app" required>
              <Select id="ba-app" showSearch optionFilterProp="label" value={draft.applicationId ?? undefined} onChange={(v: string) => setDraft({ ...draft, applicationId: v })} options={free.map((c) => ({ value: c.id, label: c.name }))} />
            </Form.Item>
            <Form.Item label={t("license_requests.reason")} htmlFor="ba-reason"><Input.TextArea id="ba-reason" rows={2} maxLength={500} value={draft.reason} onChange={(e) => setDraft({ ...draft, reason: e.target.value })} /></Form.Item>
          </Form>
        )}
      </Modal>
    </Card>
  );
}

/** The publisher's side: what the catalog shows of an own application; operators approve it first. */
export function ListingModal({ app, onClose }: { app: { id: string; name: string } | null; onClose: () => void }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const onError = useFailure();
  const key = ["app-listing", app?.id];
  const listing = useQuery({ queryKey: key, queryFn: () => api<Listing>(`/admin/v1/applications/${app!.id}/listing`), enabled: app !== null });
  const [d, setD] = useState<Listing | null>(null);
  useEffect(() => { setD(listing.data ?? null); }, [listing.data]);
  const save = useMutation({
    mutationFn: (x: Listing) => api<Listing>(`/admin/v1/applications/${app!.id}/listing`, {
      method: "PUT",
      body: { listed: x.listed, description: x.description?.trim() || null, category: x.category, homepageUrl: x.homepageUrl?.trim() || null, privacyUrl: x.privacyUrl?.trim() || null, termsUrl: x.termsUrl?.trim() || null },
    }),
    onSuccess: async () => { void message.success(t("common.saved")); await qc.invalidateQueries({ queryKey: key }); onClose(); },
    onError,
  });
  return (
    <Modal open={app !== null} title={`${t("app_catalog.listing")}: ${app?.name ?? ""}`} onCancel={onClose} okText={t("common.save")} cancelText={t("common.cancel")} destroyOnClose
      okButtonProps={{ loading: save.isPending, disabled: !d || (d.listed && !d.category) }} onOk={() => d && save.mutate(d)}>
      <Typography.Paragraph type="secondary">{t("app_catalog.listing_help")}</Typography.Paragraph>
      {listing.data?.listed && listing.data.status && (
        <Alert showIcon style={{ marginBottom: 12 }} type={listing.data.status === "LISTED" ? "success" : listing.data.status === "REJECTED" ? "error" : "info"}
          message={t(`app_catalog.status_${listing.data.status}`)} description={listing.data.reviewReason ?? undefined} />
      )}
      {d && (
        <Form layout="vertical">
          <Form.Item label={t("app_catalog.listed")} htmlFor="cl-on"><Switch id="cl-on" checked={d.listed} onChange={(v) => setD({ ...d, listed: v })} /></Form.Item>
          <Form.Item label={t("app_catalog.category")} htmlFor="cl-category" required={d.listed}>
            <Select id="cl-category" value={d.category ?? undefined} onChange={(v: string) => setD({ ...d, category: v })} options={CATEGORIES.map((c) => ({ value: c, label: t(`app_catalog.category_${c}`) }))} />
          </Form.Item>
          <Form.Item label={t("groups.description")} htmlFor="cl-description"><Input.TextArea id="cl-description" rows={3} maxLength={1000} value={d.description ?? ""} onChange={(e) => setD({ ...d, description: e.target.value })} /></Form.Item>
          {(["homepageUrl", "privacyUrl", "termsUrl"] as const).map((k) => (
            <Form.Item key={k} label={t(`app_catalog.${k}`)} htmlFor={`cl-${k}`}><Input id={`cl-${k}`} type="url" placeholder="https://" value={d[k] ?? ""} onChange={(e) => setD({ ...d, [k]: e.target.value })} /></Form.Item>
          ))}
        </Form>
      )}
    </Modal>
  );
}

/** Platform operators: what publishers ask to list, with what was approved before. */
export function CatalogReviewsCard({ prefs }: { prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const onError = useFailure();
  const list = useQuery({ queryKey: ["catalog-reviews"], queryFn: () => api<Review[]>("/admin/v1/platform/catalog-reviews?status=PENDING_REVIEW") });
  const [open, setOpen] = useState<Review | null>(null);
  const [reason, setReason] = useState("");
  const decide = useMutation({
    mutationFn: (x: { id: string; approve: boolean }) => x.approve
      ? api<unknown>(`/admin/v1/platform/catalog-reviews/${x.id}/approve`, { method: "POST" })
      : api<unknown>(`/admin/v1/platform/catalog-reviews/${x.id}/reject`, { method: "POST", body: { reason: reason.trim() } }),
    onSuccess: () => setOpen(null),
    onError,
    onSettled: () => qc.invalidateQueries({ queryKey: ["catalog-reviews"] }),
  });
  const added = (now: string[], before?: string[]) => <Space wrap size={4}>{now.map((x) => <Tag key={x} color={before && !before.includes(x) ? "orange" : "default"} style={{ whiteSpace: "normal", wordBreak: "break-all" }}>{x}</Tag>)}</Space>;
  return (
    <Card title={t("app_catalog.reviews")} loading={list.isPending}>
      <Table<Review> rowKey="applicationId" size="small" dataSource={list.data ?? []} pagination={{ pageSize: 20, hideOnSinglePage: true }} scroll={{ x: 620 }} locale={{ emptyText: t("app_catalog.reviews_none") }}
        columns={[
          { title: t("apps.name"), dataIndex: "application", render: (v: string) => <bdi>{v}</bdi> },
          { title: t("apps.publisher"), render: (_, r) => <Publisher name={r.publisher} domain={r.publisherDomain} verified={r.verifiedPublisher} /> },
          { title: t("app_catalog.submitted"), dataIndex: "submittedAt", render: (v: string) => formatDateTime(v, prefs) },
          { title: t("common.actions"), render: (_, r) => <Button size="small" onClick={() => { setReason(""); setOpen(r); }}>{t("app_catalog.review")}</Button> },
        ]} />
      <Modal open={open !== null} title={open?.application} onCancel={() => setOpen(null)} destroyOnClose width={680}
        footer={open && (
          <Space wrap>
            <Button danger disabled={!reason.trim()} loading={decide.isPending} onClick={() => decide.mutate({ id: open.applicationId, approve: false })}>{t("app_catalog.reject")}</Button>
            <Button type="primary" loading={decide.isPending} onClick={() => decide.mutate({ id: open.applicationId, approve: true })}>{t("license_requests.approve")}</Button>
          </Space>
        )}>
        {open && (
          <Space direction="vertical" style={{ width: "100%" }}>
            {open.previous && <Alert type="info" showIcon message={t("app_catalog.changed", { name: open.previous.application })} />}
            <Descriptions column={1} size="small" bordered items={[
              { key: "p", label: t("apps.publisher"), children: <Publisher name={open.publisher} domain={open.publisherDomain} verified={open.verifiedPublisher} /> },
              { key: "d", label: t("groups.description"), children: open.description ?? "—" },
              { key: "c", label: t("app_catalog.category"), children: open.category ? t(`app_catalog.category_${open.category}`) : "—" },
              { key: "s", label: t("apps.scopes"), children: added(open.scopes, open.previous?.scopes) },
              { key: "r", label: t("apps.redirects"), children: added(open.redirectUris, open.previous?.redirectUris) },
              ...(["homepageUrl", "privacyUrl", "termsUrl"] as const).map((k) => ({ key: k, label: t(`app_catalog.${k}`), children: open[k] ? <bdi style={{ wordBreak: "break-all" }}>{open[k]}</bdi> : "—" })),
            ]} />
            <Form layout="vertical">
              <Form.Item label={t("app_catalog.reject_reason")} htmlFor="cv-reason"><Input.TextArea id="cv-reason" rows={2} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} /></Form.Item>
            </Form>
          </Space>
        )}
      </Modal>
    </Card>
  );
}

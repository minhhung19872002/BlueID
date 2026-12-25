import { useState } from "react";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Input, Modal, Popconfirm, Space, Table, Tag, Typography } from "antd";
import { PageTabs } from "../PageTabs";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, download, type BulkResult, type DirectoryUser, type ImportResult, type Me, type Page, type RowError } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";
import { NewUserButton } from "./NewUser";
import { UserDrawer } from "./UserDrawer";
import { FileButton } from "../layout/FileButton";

const importColumns = ["userPrincipalName", "displayName", "givenName", "familyName", "jobTitle", "department", "password"] as const;
type ImportRow = Record<(typeof importColumns)[number], string> & { row: number; error: string };

function toCsv(rows: ImportRow[]): string {
  const cell = (v: string) => (/[",;\r\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v);
  return [importColumns.join(","), ...rows.map((r) => importColumns.map((c) => cell(r[c] ?? "")).join(","))].join("\r\n");
}

/** Parses the CSV the person chose, so failed rows can be shown and fixed in place (RFC 4180, ',' or ';'). */
function parseCsv(text: string): string[][] {
  const first = text.split("\n")[0] ?? "";
  const sep = (first.match(/;/g)?.length ?? 0) > (first.match(/,/g)?.length ?? 0) ? ";" : ",";
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; } else if (c === '"') quoted = false; else cell += c;
    } else if (c === '"' && cell === "") quoted = true;
    else if (c === sep) { row.push(cell); cell = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(cell); cell = "";
      if (row.some((x) => x !== "")) rows.push(row);
      row = [];
    } else cell += c;
  }
  if (cell !== "" || row.length) { row.push(cell); rows.push(row); }
  return rows;
}

/** People of the tenant (PROMPT 6.3): search/filter, bulk actions with a ceiling, CSV in and out, deleted people. */
export function UsersPage({ me, prefs }: { me: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [open, setOpen] = useState<string | null>(null);
  const [importRows, setImportRows] = useState<ImportRow[] | null>(null);
  const [importText, setImportText] = useState<string | null>(null);
  const canWrite = me.permissions.includes("directory.users.write");
  const canSecurity = me.permissions.includes("directory.users.security");
  const list = useInfiniteQuery({
    queryKey: ["users", search],
    initialPageParam: null as string | null,
    queryFn: ({ pageParam }) =>
      api<Page<DirectoryUser>>(`/admin/v1/users?top=50&count=true&search=${encodeURIComponent(search)}${pageParam ? `&cursor=${encodeURIComponent(pageParam)}` : ""}`),
    getNextPageParam: (last) => last.nextCursor,
  });
  const deleted = useQuery({ queryKey: ["users", "deleted"], queryFn: () => api<DirectoryUser[]>("/admin/v1/users/deleted"), enabled: canWrite });
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const refresh = () => qc.invalidateQueries({ queryKey: ["users"] });
  const bulk = useMutation({
    mutationFn: (action: string) => api<BulkResult[]>("/admin/v1/users/bulk", { method: "POST", body: { action, ids: selected } }),
    onSuccess: async (results) => {
      const failed = results.filter((r) => !r.ok);
      if (failed.length) void message.warning(t("users.bulk_partial", { ok: results.length - failed.length, failed: failed.length, reason: failed[0]?.message ?? "" }));
      else void message.success(t("users.bulk_done", { count: results.length }));
      setSelected([]);
      await refresh();
    },
    onError,
  });
  const restore = useMutation({ mutationFn: (id: string) => api<DirectoryUser>(`/admin/v1/users/${id}/restore`, { method: "POST" }), onSuccess: refresh, onError });
  const purge = useMutation({ mutationFn: (id: string) => api<null>(`/admin/v1/users/${id}/permanent`, { method: "DELETE" }), onSuccess: refresh, onError });
  const runImport = useMutation({
    mutationFn: (csv: string) => api<ImportResult>("/admin/v1/users/import", { method: "POST", body: { csv } }),
    onSuccess: async (r, csv) => {
      void message.info(t("users.import_result", { created: r.created, updated: r.updated, failed: r.errors.length }));
      // Only the rows to fix come back to the table; the rest are done.
      const parsed = parseCsv(csv);
      const header = parsed[0] ?? [];
      const byRow = new Map<number, RowError>(r.errors.map((e) => [e.row, e]));
      const rows: ImportRow[] = parsed.slice(1).flatMap((cells, i) => {
        const err = byRow.get(i + 2);
        if (!err) return [];
        const row = { row: i + 2, error: err.message } as ImportRow;
        for (const c of importColumns) row[c] = cells[header.indexOf(c)] ?? "";
        return [row];
      });
      setImportRows(rows.length ? rows : null);
      setImportText(null);
      await refresh();
    },
    onError,
  });

  const rows = list.data?.pages.flatMap((p) => p.items) ?? [];
  const total = list.data?.pages[0]?.count ?? null;
  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("users.title")}</Typography.Title>
      <PageTabs
        items={[
          {
            key: "active",
            label: t("users.tab_active"),
            children: (
              <Space direction="vertical" size="middle" style={{ width: "100%" }}>
                <Space wrap>
                  <Input.Search allowClear aria-label={t("users.search")} placeholder={t("users.search")} onSearch={setSearch} style={{ maxWidth: 360 }} />
                  {canWrite && <NewUserButton onOpen={setOpen} />}
                  <Button onClick={() => void download("/admin/v1/users/export.csv", "users.csv").catch(onError)}>{t("users.export")}</Button>
                  {canWrite && <FileButton accept=".csv,text/csv" onFile={(f) => void f.text().then(setImportText)}>{t("users.import")}</FileButton>}
                </Space>
                {selected.length > 0 && (
                  <Space wrap aria-live="polite">
                    <Typography.Text>{t("users.selected", { count: selected.length })}</Typography.Text>
                    {canWrite && <Button size="small" onClick={() => bulk.mutate("disable")} loading={bulk.isPending}>{t("users.disable")}</Button>}
                    {canWrite && <Button size="small" onClick={() => bulk.mutate("enable")} loading={bulk.isPending}>{t("users.enable")}</Button>}
                    {canSecurity && <Button size="small" onClick={() => bulk.mutate("revokeSessions")} loading={bulk.isPending}>{t("users.revoke_sessions")}</Button>}
                    {canWrite && (
                      <Popconfirm title={t("users.delete_confirm", { count: selected.length })} onConfirm={() => bulk.mutate("delete")} okText={t("common.yes")} cancelText={t("common.no")}>
                        <Button size="small" danger>{t("users.delete")}</Button>
                      </Popconfirm>
                    )}
                  </Space>
                )}
                {total !== null && <Typography.Text type="secondary">{t("users.count", { count: total })}</Typography.Text>}
                <Table<DirectoryUser>
                  rowKey="id"
                  loading={list.isPending}
                  dataSource={rows}
                  pagination={false}
                  style={{ overflowX: "auto" }}
                  rowSelection={canWrite || canSecurity ? { selectedRowKeys: selected, onChange: (k) => setSelected((k as string[]).slice(0, 500)),
                    // antd passes unknown props on to the <input> (rc-checkbox): the checkbox gets a name (WCAG 4.1.2, BUG-142).
                    getCheckboxProps: (r) => ({ "aria-label": t("users.select_row", { name: r.displayName }) }) as object } : undefined}
                  columns={[
                    { title: t("user.display_name"), dataIndex: "displayName", render: (v: string, u) => <Button type="link" style={{ padding: 0 }} onClick={() => setOpen(u.id)}>{v}</Button> },
                    { title: t("user.upn"), dataIndex: "userPrincipalName", render: (v: string) => <bdi>{v}</bdi> },
                    { title: t("user.department"), dataIndex: "department", render: (v: string | null) => v ?? "—" },
                    { title: t("user.status"), dataIndex: "status", render: (v: DirectoryUser["status"]) => <Tag color={v === "ACTIVE" ? "green" : "default"}>{t(`user.status_${v.toLowerCase()}`)}</Tag> },
                    { title: t("user.licenses"), dataIndex: "licenses", render: (v: string[]) => v.map((s) => <Tag key={s}>{s}</Tag>) },
                    { title: t("user.last_sign_in"), dataIndex: "lastSignInAt", render: (v: string | null) => formatDateTime(v, prefs) },
                  ]}
                />
                {list.hasNextPage && <Button onClick={() => void list.fetchNextPage()} loading={list.isFetchingNextPage}>{t("common.load_more")}</Button>}
              </Space>
            ),
          },
          ...(canWrite
            ? [{
                key: "deleted",
                label: t("users.tab_deleted"),
                children: (
                  <Table<DirectoryUser>
                    rowKey="id"
                    loading={deleted.isPending}
                    dataSource={deleted.data ?? []}
                    pagination={false}
                    style={{ overflowX: "auto" }}
                    columns={[
                      { title: t("user.display_name"), dataIndex: "displayName" },
                      { title: t("user.upn"), dataIndex: "userPrincipalName", render: (v: string) => <bdi>{v}</bdi> },
                      { title: t("users.restore_until"), dataIndex: "restoreUntil", render: (v: string | null) => formatDateTime(v, prefs) },
                      {
                        title: t("common.actions"),
                        render: (_, u) => (
                          <Space wrap>
                            <Button size="small" onClick={() => restore.mutate(u.id)}>{t("users.restore")}</Button>
                            <Popconfirm title={t("users.purge_confirm")} onConfirm={() => purge.mutate(u.id)} okText={t("common.yes")} cancelText={t("common.no")}>
                              <Button size="small" danger>{t("users.purge")}</Button>
                            </Popconfirm>
                          </Space>
                        ),
                      },
                    ]}
                  />
                ),
              }]
            : []),
        ]}
      />
      <Modal open={importText !== null} title={t("users.import")} onCancel={() => setImportText(null)} onOk={() => runImport.mutate(importText!)}
        confirmLoading={runImport.isPending} okText={t("users.import_run")}>
        <Typography.Paragraph>{t("users.import_help", { columns: importColumns.join(", ") })}</Typography.Paragraph>
        <Typography.Text type="secondary">{t("users.import_rows", { count: Math.max(0, (importText ? parseCsv(importText).length : 1) - 1) })}</Typography.Text>
      </Modal>
      <Modal open={importRows !== null} width={1100} title={t("users.import_fix")} onCancel={() => setImportRows(null)}
        onOk={() => runImport.mutate(toCsv(importRows!))} okText={t("users.import_again")} confirmLoading={runImport.isPending}>
        <Table<ImportRow>
          rowKey="row"
          dataSource={importRows ?? []}
          pagination={false}
          style={{ overflowX: "auto" }}
          columns={[
            { title: "#", dataIndex: "row", width: 56 },
            ...importColumns.map((c) => ({
              title: c,
              dataIndex: c,
              render: (v: string, r: ImportRow) => (
                <Input aria-label={`${c} ${r.row}`} type={c === "password" ? "password" : "text"} value={v} size="small"
                  onChange={(e) => setImportRows((rs) => rs!.map((x) => (x.row === r.row ? { ...x, [c]: e.target.value } : x)))} />
              ),
            })),
            { title: t("users.import_error"), dataIndex: "error", render: (v: string) => <Typography.Text type="danger">{v}</Typography.Text> },
          ]}
        />
      </Modal>
      {open && <UserDrawer id={open} me={me} prefs={prefs} onClose={() => setOpen(null)} />}
    </Space>
  );
}

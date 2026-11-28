import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type Me } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";

interface Resource { id: string; identifier: string; name: string; owner: string; eventEndpoint: string | null; eventsEnabled: boolean; clients: number }
interface Health { resourceId: string; identifier: string; name: string; pending: number; failed: number; deliveredLastHour: number; oldestPendingAt: string | null; lastError: string | null }
interface Key { kid: string; algorithm: string; status: string; createdAt: string; activatedAt: string | null; retireAt: string | null; canBecomeActive: boolean }

/** PROMPT 6.8 platform administration: products, health of event delivery, signing keys. */
export function PlatformOpsPage({ me, prefs }: { me: Me; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const resources = useQuery({ queryKey: ["platform", "resources"], queryFn: () => api<Resource[]>("/admin/v1/platform/resources") });
  const health = useQuery({ queryKey: ["platform", "health"], queryFn: () => api<Health[]>("/admin/v1/platform/event-health"), refetchInterval: 30_000 });
  const keys = useQuery({ queryKey: ["platform", "keys"], queryFn: () => api<Key[]>("/admin/v1/platform/signing-keys") });
  const rotate = useMutation({
    mutationFn: (alg: string) => api<Key[]>(`/admin/v1/platform/signing-keys/${alg}/rotate`, { method: "POST" }),
    onSuccess: async () => { void message.success(t("platform.rotated")); await qc.invalidateQueries({ queryKey: ["platform", "keys"] }); },
    onError: (e) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  const canRotate = me.permissions.includes("platform.keys.write");
  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("platform.title")}</Typography.Title>
      <Card title={t("platform.health")}>
        <Table<Health> rowKey="resourceId" dataSource={health.data ?? []} loading={health.isPending} pagination={false} size="small" style={{ overflowX: "auto" }}
          columns={[
            { title: t("platform.product"), render: (_, h) => <Space direction="vertical" size={0}><bdi>{h.name}</bdi><Typography.Text type="secondary">{h.identifier}</Typography.Text></Space> },
            { title: t("platform.pending"), render: (_, h) => <Tag color={h.pending > 0 ? "orange" : "green"}>{h.pending}</Tag> },
            { title: t("platform.failed"), render: (_, h) => <Tag color={h.failed > 0 ? "red" : "green"}>{h.failed}</Tag> },
            { title: t("platform.delivered_hour"), dataIndex: "deliveredLastHour" },
            { title: t("platform.oldest"), dataIndex: "oldestPendingAt", render: (v: string | null) => (v ? formatDateTime(v, prefs) : "—") },
            { title: t("platform.last_error"), dataIndex: "lastError", render: (v: string | null) => <Typography.Text type="secondary" ellipsis style={{ maxWidth: 240 }}>{v ?? "—"}</Typography.Text> },
          ]} />
      </Card>
      <Card title={t("platform.keys")}>
        <Table<Key> rowKey="kid" dataSource={keys.data ?? []} loading={keys.isPending} pagination={false} size="small" style={{ overflowX: "auto" }}
          columns={[
            { title: "kid", dataIndex: "kid", render: (v: string) => <Typography.Text code>{v}</Typography.Text> },
            { title: t("platform.algorithm"), dataIndex: "algorithm" },
            { title: t("guests.state"), dataIndex: "status", render: (v: string) => <Tag color={v === "ACTIVE" ? "green" : v === "NEXT" ? "blue" : "default"}>{v}</Tag> },
            { title: t("platform.created"), dataIndex: "createdAt", render: (v: string) => formatDateTime(v, prefs) },
            {
              title: t("common.actions"),
              render: (_, k) => k.status === "NEXT" && canRotate && (
                <Button size="small" disabled={!k.canBecomeActive} onClick={() => rotate.mutate(k.algorithm)} title={k.canBecomeActive ? undefined : t("platform.wait_48h")}>
                  {t("platform.rotate")}
                </Button>
              ),
            },
          ]} />
      </Card>
      <Card title={t("platform.resources")}>
        <Table<Resource> rowKey="id" dataSource={resources.data ?? []} loading={resources.isPending} pagination={false} size="small" style={{ overflowX: "auto" }}
          columns={[
            { title: t("platform.product"), render: (_, r) => <Space direction="vertical" size={0}><bdi>{r.name}</bdi><Typography.Text type="secondary">{r.identifier}</Typography.Text></Space> },
            { title: t("platform.owner"), dataIndex: "owner", render: (v: string) => <bdi>{v}</bdi> },
            { title: t("platform.events"), render: (_, r) => (r.eventsEnabled ? <Typography.Text type="secondary">{r.eventEndpoint ?? t("platform.poll_only")}</Typography.Text> : "—") },
            { title: t("platform.clients"), dataIndex: "clients" },
          ]} />
      </Card>
    </Space>
  );
}

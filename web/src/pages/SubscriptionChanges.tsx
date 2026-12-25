import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { App, Button, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type PlatformCatalog, type Subscription } from "../api/client";
import { formatDateTime, fromDateTimeInput, type DisplayPrefs } from "../format";

/** Contract 1.50 (B-41, docs/00 D128): the scheduled changes of a subscription; platform operators may withdraw them (onCancel). */
export function ScheduledChanges({ subscription, prefs, onCancel, cancelling }: {
  subscription: Subscription; prefs: DisplayPrefs; onCancel?: (changeId: string) => void; cancelling?: boolean;
}) {
  const { t } = useTranslation();
  const changes = subscription.scheduledChanges ?? [];
  if (changes.length === 0) return <>—</>;
  return (
    <Space direction="vertical" size={4}>
      {changes.map((c) => (
        <Space key={c.id ?? "end"} wrap size={4}>
          <Typography.Text>{formatDateTime(c.effectiveAt, prefs)}: {
            c.kind === "END" ? t("sub_changes.ends")
              : c.kind === "SEATS" ? t("sub_changes.seats", { seats: c.seats })
              : c.seats === null ? t("sub_changes.sku", { sku: c.toSku }) : t("sub_changes.sku_seats", { sku: c.toSku, seats: c.seats })
          }</Typography.Text>
          {c.status === "FAILED" && <Tag color="red">{t(`sub_changes.failed_${c.failureCode}`, { defaultValue: t("sub_changes.failed") })}</Tag>}
          {onCancel && c.id && (
            <Popconfirm title={t("sub_changes.cancel_confirm")} okText={t("common.yes")} cancelText={t("common.no")} onConfirm={() => onCancel(c.id!)}>
              <Button size="small" loading={cancelling}>{c.status === "FAILED" ? t("sub_changes.dismiss") : t("sub_changes.cancel")}</Button>
            </Popconfirm>
          )}
        </Space>
      ))}
    </Space>
  );
}

/** Platform operators: another number of seats and/or another SKU of the same product at a later moment. */
export function ScheduleChangeModal({ tenantId, subscription, catalog, onClose, onSaved, prefs }: {
  prefs: DisplayPrefs; tenantId: string; subscription: Subscription; catalog: PlatformCatalog | undefined; onClose: () => void; onSaved: () => Promise<void>;
}) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const [at, setAt] = useState("");
  const [seats, setSeats] = useState<number | null>(subscription.seats);
  const [toSku, setToSku] = useState<string | undefined>(undefined);
  const product = catalog?.skus.find((s) => s.sku === subscription.sku)?.product;
  const others = (catalog?.skus ?? []).filter((s) => s.product === product && s.sku !== subscription.sku);
  const save = useMutation({
    mutationFn: () => api(`/admin/v1/platform/tenants/${tenantId}/subscriptions/${encodeURIComponent(subscription.sku)}/changes`, {
      method: "POST", body: { effectiveAt: fromDateTimeInput(at, prefs.timeZone), seats, toSku: toSku ?? null },
    }),
    onSuccess: async () => { void message.success(t("sub_changes.scheduled")); await onSaved(); },
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  return (
    <Modal open title={t("sub_changes.title", { sku: subscription.sku })} okText={t("sub_changes.schedule")} cancelText={t("common.cancel")}
      okButtonProps={{ loading: save.isPending, disabled: !at || (seats === null && !toSku) }} onOk={() => save.mutate()} onCancel={onClose} destroyOnHidden>
      <Form layout="vertical">
        <Form.Item label={t("sub_changes.at")} htmlFor="change-at" required extra={t("common.in_time_zone", { zone: prefs.timeZone })}>
          <Input id="change-at" type="datetime-local" style={{ maxWidth: 260 }} value={at} onChange={(e) => setAt(e.target.value)} />
        </Form.Item>
        <Form.Item label={t("sub_changes.new_seats")} htmlFor="change-seats" extra={t("sub_changes.seats_help")}>
          <InputNumber id="change-seats" min={0} max={1000000} value={seats} onChange={(v) => setSeats(v)} />
        </Form.Item>
        {others.length > 0 && (
          <Form.Item label={t("sub_changes.new_sku")} htmlFor="change-sku" extra={t("sub_changes.sku_help")}>
            <Select id="change-sku" allowClear value={toSku} onChange={(v?: string) => setToSku(v)} options={others.map((s) => ({ value: s.sku, label: s.sku }))} />
          </Form.Item>
        )}
      </Form>
    </Modal>
  );
}

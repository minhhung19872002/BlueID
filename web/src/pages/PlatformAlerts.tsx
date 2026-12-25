import { useQuery } from "@tanstack/react-query";
import { Alert, Space } from "antd";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { formatDateTime, formatGigabytes, type DisplayPrefs } from "../format";

export interface BackupHealth { state: "NONE" | "OK" | "LATE" | "OFF"; lastBackupAt: string | null; lateAfterHours: number; offsiteState: "NONE" | "OK" | "LATE" | "OFF"; lastOffsiteAt: string | null }

export interface BackgroundJob { name: string; late: boolean; lastOkAt: string | null; lastErrorAt: string | null; lastError: string | null }
export interface BackgroundHealth { state: "OK" | "FAILING" | "STOPPED"; lastSeenAt: string | null; jobs: BackgroundJob[] }

export interface DiskHealth { state: "OK" | "LOW" | "UNKNOWN"; freeBytes: number | null; totalBytes: number | null }

export interface AuditHealth { state: "NONE" | "OK" | "BROKEN"; checkedAt: string | null; rows: number; broken: number[] }
export const brokenRows = (a: AuditHealth) => a.broken.slice(0, 20).join(", ") + (a.broken.length > 20 ? " …" : "");

/**
 * detailsBelow: the operations page has a card for each of these, except the certificate.
 * Contract 1.70 (docs/00 D151): what operators must know on every page — the notice by mail does not arrive when mail itself is broken. */
export function PlatformAlerts({ prefs, detailsBelow }: { prefs: DisplayPrefs; detailsBelow: boolean }) {
  const { t } = useTranslation();
  const events = useQuery({ queryKey: ["platform", "health"], queryFn: () => api<{ name: string; state: string }[]>("/admin/v1/platform/event-health"), refetchInterval: 300_000 });
  const mail = useQuery({ queryKey: ["platform", "mail"], queryFn: () => api<{ state: string }>("/admin/v1/platform/mail-health"), refetchInterval: 300_000 });
  const backup = useQuery({ queryKey: ["platform", "backup"], queryFn: () => api<BackupHealth>("/admin/v1/platform/backup-health"), refetchInterval: 300_000 });
  const work = useQuery({ queryKey: ["platform", "background"], queryFn: () => api<BackgroundHealth>("/admin/v1/platform/background-health"), refetchInterval: 300_000 });
  const disk = useQuery({ queryKey: ["platform", "disk"], queryFn: () => api<DiskHealth>("/admin/v1/platform/disk-health"), refetchInterval: 300_000 });
  const audit = useQuery({ queryKey: ["platform", "audit"], queryFn: () => api<AuditHealth>("/admin/v1/platform/audit-health"), refetchInterval: 300_000 });
  const expiring = useQuery({ queryKey: ["report", "secrets"], queryFn: () => api<{ kind: string; name: string; expiresAt: string; expired: boolean }[]>("/admin/v1/reports/expiring-secrets"), refetchInterval: 300_000 });
  const tls = (expiring.data ?? []).find((c) => c.kind === "tls_certificate");
  const failing = (events.data ?? []).filter((h) => h.state === "FAILING").map((h) => h.name);
  const mailFails = mail.data?.state === "FAILING";
  const noBackup = backup.data?.state === "NONE" || backup.data?.state === "LATE";
  // Copies elsewhere that stopped are news; never having had any is said on the operations page only.
  const offsiteLate = !noBackup && backup.data?.offsiteState === "LATE";
  const workFails = work.data !== undefined && work.data.state !== "OK";
  const others = !detailsBelow && (failing.length > 0 || mailFails || noBackup || offsiteLate || workFails || disk.data?.state === "LOW" || audit.data?.state === "BROKEN");
  if (!others && !tls) return null;
  return (
    <Space direction="vertical" style={{ width: "100%", marginBottom: 16 }}>
      {tls && (
        <Alert showIcon type="error" message={t(tls.expired ? "platform.tls_expired" : "platform.tls_due", { host: tls.name, time: formatDateTime(tls.expiresAt, prefs) })}
          description={t("platform.tls_help")} />
      )}
      {others && disk.data?.state === "LOW" && (
        <Alert showIcon type="error" message={t("platform.disk_LOW", { free: formatGigabytes(disk.data.freeBytes, prefs), total: formatGigabytes(disk.data.totalBytes, prefs) })}
          description={t("platform.disk_help")} />
      )}
      {others && audit.data?.state === "BROKEN" && (
        <Alert showIcon type="error" message={t("platform.audit_BROKEN", { rows: brokenRows(audit.data) })}
          description={<Link to="/platform/operations">{t("platform.open_operations")}</Link>} />
      )}
      {others && work.data && workFails && (
        <Alert showIcon type="error" message={t(`platform.work_${work.data.state}`)}
          description={<>{t(`platform.work_help_${work.data.state}`)} <Link to="/platform/operations">{t("platform.open_operations")}</Link></>} />
      )}
      {others && failing.length > 0 && (
        <Alert showIcon type="error" message={t("platform.events_FAILING", { products: failing.join(", ") })}
          description={<>{t("platform.events_help")} <Link to="/platform/operations">{t("platform.open_operations")}</Link></>} />
      )}
      {others && mailFails && (
        <Alert showIcon type="error" message={t("platform.mail_FAILING")} description={<Link to="/platform/operations">{t("platform.open_operations")}</Link>} />
      )}
      {others && offsiteLate && (
        <Alert showIcon type="error" message={t("platform.offsite_LATE")} description={<Link to="/platform/operations">{t("platform.open_operations")}</Link>} />
      )}
      {others && backup.data && noBackup && (
        <Alert showIcon type="error" message={t(`platform.backup_${backup.data.state}`)} description={<Link to="/platform/operations">{t("platform.open_operations")}</Link>} />
      )}
    </Space>
  );
}

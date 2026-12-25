import { useQuery } from "@tanstack/react-query";
import { Alert } from "antd";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";

interface Problem { kind: "AGENT" | "APP_PROVISIONING" | "LOG_STREAM"; id: string; name: string; problem: "SILENT" | "FAILING"; since: string }

/** Contract 1.73 (docs/00 D155): connections that stopped working, on every page: an agent that is down leaves people who left with access. */
export function ConnectionAlerts({ prefs, canPolicies }: { prefs: DisplayPrefs; canPolicies: boolean }) {
  const { t } = useTranslation();
  const problems = useQuery({ queryKey: ["connection-health"], queryFn: () => api<Problem[]>("/admin/v1/connection-health"), refetchInterval: 300_000 });
  const rows = (problems.data ?? []).filter((p) => canPolicies || p.kind === "APP_PROVISIONING");
  if (rows.length === 0) return null;
  const page = { AGENT: "/admin/provisioning", APP_PROVISIONING: "/admin/enterprise-apps", LOG_STREAM: "/admin/settings" };
  return (
    <Alert showIcon type="error" style={{ marginBottom: 16 }} message={t("connections.title")}
      description={
        <ul style={{ margin: 0, paddingInlineStart: 16 }}>
          {rows.map((p) => (
            <li key={p.id + p.problem}>
              <Link to={page[p.kind]}><bdi>{p.name}</bdi></Link>: {t(`connections.${p.kind}_${p.problem}`, { time: formatDateTime(p.since, prefs) })}
            </li>
          ))}
        </ul>
      } />
  );
}

import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, Form, Input, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure } from "../api/client";

const FIELDS = ["street", "city", "region", "postalCode", "country", "phone", "technicalContactName", "technicalContactEmail"] as const;
const HELP = ["title", "phone", "email", "url"] as const;
type Profile = Record<(typeof FIELDS)[number], string>;
type Helpdesk = Record<(typeof HELP)[number], string>;
interface Tenant { profile?: (Partial<Record<(typeof FIELDS)[number], string | null>> & { helpdesk?: Partial<Record<(typeof HELP)[number], string | null>> | null }) | null }

const filled = <K extends string>(keys: readonly K[], from: Partial<Record<K, string | null>> | null | undefined) =>
  Object.fromEntries(keys.map((k) => [k, from?.[k] ?? ""])) as Record<K, string>;
const sent = (v: Record<string, string>) => Object.fromEntries(Object.entries(v).filter(([, x]) => x.trim()).map(([k, x]) => [k, x.trim()]));

/** Contract 1.23 and 1.30: address and contacts of the organisation; the products show the help desk to its people. */
export function TenantProfileCard({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const tenant = useQuery({ queryKey: ["tenant"], queryFn: () => api<Tenant>("/admin/v1/tenant") });
  const [p, setP] = useState<Profile>(filled(FIELDS, null));
  const [h, setH] = useState<Helpdesk>(filled(HELP, null));
  const [problem, setProblem] = useState<string | null>(null);
  useEffect(() => {
    setP(filled(FIELDS, tenant.data?.profile));
    setH(filled(HELP, tenant.data?.profile?.helpdesk));
  }, [tenant.data]);
  const save = useMutation({
    // The whole profile goes out: an empty field is erased, and {} erases the help desk.
    mutationFn: () => api("/admin/v1/tenant", { method: "PATCH", body: { profile: { ...sent(p), helpdesk: sent(h) } } }),
    onSuccess: async () => { setProblem(null); void message.success(t("common.saved")); await qc.invalidateQueries({ queryKey: ["tenant"] }); },
    onError: (e: unknown) => setProblem(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  return (
    <Card title={t("tenant_profile.title")} loading={tenant.isPending}>
      {problem && <Alert type="error" showIcon message={problem} style={{ marginBottom: 12 }} />}
      <Form layout="vertical" disabled={!canWrite} style={{ maxWidth: 640 }}>
        {FIELDS.map((k) => (
          <Form.Item key={k} label={t(`tenant_profile.${k}`)} htmlFor={`tp-${k}`}>
            <Input id={`tp-${k}`} value={p[k]} maxLength={k === "country" ? 2 : 256} placeholder={k === "country" ? "VN" : undefined}
              onChange={(e) => setP({ ...p, [k]: k === "country" ? e.target.value.toUpperCase() : e.target.value })} />
          </Form.Item>
        ))}
        <Typography.Title level={5}>{t("tenant_profile.helpdesk")}</Typography.Title>
        <Typography.Paragraph type="secondary">{t("tenant_profile.helpdesk_help")}</Typography.Paragraph>
        {HELP.map((k) => (
          <Form.Item key={k} label={t(`tenant_profile.help_${k}`)} htmlFor={`th-${k}`}>
            <Input id={`th-${k}`} value={h[k]} maxLength={k === "url" ? 500 : k === "title" ? 100 : 256} placeholder={k === "url" ? "https://" : undefined} onChange={(e) => setH({ ...h, [k]: e.target.value })} />
          </Form.Item>
        ))}
        {canWrite && <Button loading={save.isPending} onClick={() => save.mutate()}>{t("common.save")}</Button>}
      </Form>
    </Card>
  );
}

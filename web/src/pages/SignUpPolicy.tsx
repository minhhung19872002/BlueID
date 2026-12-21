import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, Form, Select, Switch, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type Group, type Page } from "../api/client";

interface SignUpPolicy {
  enabled: boolean;
  domains: string[];
  groups: { id: string; displayName: string }[];
}

interface Domain {
  name: string;
  unicodeName: string;
  verified: boolean;
  federated: boolean;
}

/** Contract 1.42 (docs/00 D113, docs/13 row 15f): people of the chosen domains create their own member account. */
export function SignUpPolicyCard({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const policy = useQuery({ queryKey: ["policy", "signup"], queryFn: () => api<SignUpPolicy>("/admin/v1/policies/self-service-signup") });
  const domains = useQuery({ queryKey: ["domains"], queryFn: () => api<Domain[]>("/admin/v1/domains") });
  const [enabled, setEnabled] = useState(false);
  const [picked, setPicked] = useState<string[]>([]);
  const [groups, setGroups] = useState<{ value: string; label: string }[]>([]);
  const [q, setQ] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const found = useQuery({ queryKey: ["groups", "pick", q], queryFn: () => api<Page<Group>>(`/admin/v1/groups?top=20&search=${encodeURIComponent(q)}`), enabled: q.length > 0 });
  useEffect(() => {
    if (policy.data) {
      setEnabled(policy.data.enabled);
      setPicked(policy.data.domains);
      setGroups(policy.data.groups.map((g) => ({ value: g.id, label: g.displayName })));
    }
  }, [policy.data]);
  const save = useMutation({
    mutationFn: () => api<SignUpPolicy>("/admin/v1/policies/self-service-signup", { method: "PUT", body: { enabled, domains: picked, groupIds: groups.map((g) => g.value) } }),
    onSuccess: async () => {
      setProblem(null);
      void message.success(t("guests.saved"));
      await qc.invalidateQueries({ queryKey: ["policy", "signup"] });
    },
    onError: (e) => setProblem(e instanceof ApiFailure ? e.message : String(e)),
  });
  const domainOptions = (domains.data ?? []).filter((d) => d.verified && !d.federated).map((d) => ({ value: d.name, label: d.unicodeName }));
  const groupOptions = [
    ...groups,
    ...(found.data?.items ?? []).filter((g) => !groups.some((x) => x.value === g.id)).map((g) => ({ value: g.id, label: g.displayName })),
  ];

  return (
    <Card title={t("signup_policy.title")}>
      <Typography.Paragraph type="secondary">{t("signup_policy.help")}</Typography.Paragraph>
      {problem && <Alert type="error" showIcon message={problem} style={{ marginBottom: 12 }} />}
      <Form layout="vertical" disabled={!canWrite}>
        <Form.Item label={t("signup_policy.enabled")} htmlFor="signup-enabled">
          <Switch id="signup-enabled" checked={enabled} onChange={setEnabled} />
        </Form.Item>
        <Form.Item label={t("signup_policy.domains")} htmlFor="signup-domains" extra={t("signup_policy.domains_help")}>
          <Select id="signup-domains" mode="multiple" value={picked} onChange={setPicked} options={domainOptions} aria-label={t("signup_policy.domains")} />
        </Form.Item>
        <Form.Item label={t("signup_policy.groups")} htmlFor="signup-groups" extra={t("signup_policy.groups_help")}>
          <Select id="signup-groups" mode="multiple" labelInValue showSearch filterOption={false} onSearch={setQ} options={groupOptions}
            value={groups} onChange={(v: { value: string; label: string }[]) => setGroups(v.map((x) => ({ value: x.value, label: String(x.label) })))}
            aria-label={t("signup_policy.groups")} />
        </Form.Item>
        <Button onClick={() => save.mutate()} loading={save.isPending}>{t("common.save")}</Button>
      </Form>
    </Card>
  );
}

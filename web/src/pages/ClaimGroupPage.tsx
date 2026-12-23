import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, Button, Card, Result, Space, Spin, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router-dom";
import { api, ApiFailure } from "../api/client";
import { formatDateTime, type DisplayPrefs } from "../format";

interface Claim {
  groupId: string;
  groupName: string;
  description: string | null;
  expiresAt: string;
  hasOwner: boolean;
}

/** Contract 1.53 (docs/00 D131, B-45): the page of a link that lets me take over a group without an owner. */
export function ClaimGroupPage({ prefs }: { prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const code = useSearchParams()[0].get("code") ?? "";
  const [done, setDone] = useState<"accept" | "decline" | null>(null);
  const claim = useQuery({ queryKey: ["owner-claim", code], queryFn: () => api<Claim>("/me/v1/owner-claims/view", { method: "POST", body: { code } }), retry: false, refetchOnWindowFocus: false });
  const decide = useMutation({
    mutationFn: (answer: "accept" | "decline") => api(`/me/v1/owner-claims/${answer}`, { method: "POST", body: { code } }),
    onSuccess: async (_, answer) => { setDone(answer); await qc.invalidateQueries({ queryKey: ["me"] }); },
  });
  const textOf = (e: unknown) => (e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const home = <Link to="/">{t("claim_group.home")}</Link>;

  if (claim.isPending) return <Spin />;
  if (done) return <Result status={done === "accept" ? "success" : "info"} title={t(`claim_group.done_${done}`, { name: claim.data?.groupName })} extra={home} />;
  if (claim.isError) return <Result status="warning" title={textOf(claim.error)} extra={home} />;
  if (claim.data.hasOwner) return <Result status="info" title={t("claim_group.taken", { name: claim.data.groupName })} extra={home} />;
  return (
    <Card title={t("claim_group.title", { name: claim.data.groupName })} style={{ maxWidth: 640 }}>
      {claim.data.description && <Typography.Paragraph><bdi>{claim.data.description}</bdi></Typography.Paragraph>}
      <Typography.Paragraph>{t("claim_group.help")}</Typography.Paragraph>
      <Typography.Paragraph type="secondary">{t("claim_group.until", { date: formatDateTime(claim.data.expiresAt, prefs) })}</Typography.Paragraph>
      {decide.isError && <Alert type="error" showIcon message={textOf(decide.error)} style={{ marginBottom: 12 }} />}
      <Space wrap>
        <Button type="primary" loading={decide.isPending} onClick={() => decide.mutate("accept")}>{t("claim_group.accept")}</Button>
        <Button disabled={decide.isPending} onClick={() => decide.mutate("decline")}>{t("claim_group.decline")}</Button>
      </Space>
    </Card>
  );
}

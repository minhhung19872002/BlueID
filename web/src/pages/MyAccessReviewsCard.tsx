import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure } from "../api/client";
import { roleName } from "../readable";
import { formatDateTime, type DisplayPrefs } from "../format";

/** docs/00 D103: one item the signed-in person reviews. */
interface MyItem {
  itemId: string; reviewId: string; reviewName: string; kind: string; groupName: string | null; endsAt: string; userId: string; userPrincipalName: string;
  displayName: string; lastSignInAt: string | null; roleCode: string | null; decision: string | null; justification: string | null;
}

/** "Access reviews": approve or deny, person by person; hidden when there is nothing to review. */
export function MyAccessReviewsCard({ prefs }: { prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const items = useQuery({ queryKey: ["me", "access-reviews"], queryFn: () => api<MyItem[]>("/me/v1/access-reviews") });
  const decide = useMutation({
    mutationFn: (x: { id: string; decision: string }) => api<unknown>(`/me/v1/access-reviews/items/${x.id}/decision`, { method: "POST", body: { decision: x.decision } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["me", "access-reviews"] }),
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  if (!items.data || items.data.length === 0) {
    return null;
  }

  return (
    <Card title={t("reviews.mine")}>
      <Typography.Paragraph type="secondary">{t("reviews.mine_intro")}</Typography.Paragraph>
      <Table<MyItem> rowKey="itemId" dataSource={items.data} pagination={{ pageSize: 20, hideOnSinglePage: true }} scroll={{ x: 760 }}
        columns={[
          { title: t("reviews.name"), render: (_, i) => <><div>{i.reviewName}</div><Typography.Text type="secondary">{t("reviews.until", { time: formatDateTime(i.endsAt, prefs) })}</Typography.Text></> },
          { title: t("reviews.person"), render: (_, i) => <><div>{i.displayName}</div><Typography.Text type="secondary"><bdi>{i.userPrincipalName}</bdi></Typography.Text></> },
          { title: t("reviews.access"), render: (_, i) => (i.roleCode ? <Tag>{roleName(t, i.roleCode)}</Tag> : i.kind === "GUESTS" ? t("reviews.guest_access") : i.groupName) },
          { title: t("user.last_sign_in"), dataIndex: "lastSignInAt", render: (v: string | null) => formatDateTime(v, prefs) },
          { title: t("reviews.decision"), render: (_, i) => (
            <Space wrap>
              <Button size="small" type={i.decision === "APPROVE" ? "primary" : "default"} aria-pressed={i.decision === "APPROVE"}
                onClick={() => decide.mutate({ id: i.itemId, decision: "APPROVE" })}>{t("reviews.approve")}</Button>
              <Button size="small" danger type={i.decision === "DENY" ? "primary" : "default"} aria-pressed={i.decision === "DENY"}
                onClick={() => decide.mutate({ id: i.itemId, decision: "DENY" })}>{t("reviews.deny")}</Button>
            </Space>
          ) },
        ]} />
    </Card>
  );
}

import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Form, List, Select, Space, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure } from "../api/client";

interface CardPolicy {
  fields: string[];
  isDefault: boolean;
  available: { name: string; label: string | null; type: string }[];
}

/** Contract 1.52 (docs/00 D130, B-44): which fields the profile card of the Blue products shows, in order. */
export function ProfileCardPolicyCard({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const policy = useQuery({ queryKey: ["policy", "profile-card"], queryFn: () => api<CardPolicy>("/admin/v1/policies/profile-card") });
  const [fields, setFields] = useState<string[]>([]);
  useEffect(() => { if (policy.data) setFields(policy.data.fields); }, [policy.data]);
  const save = useMutation({
    mutationFn: (body: { fields: string[] | null }) => api("/admin/v1/policies/profile-card", { method: "PUT", body }),
    onSuccess: async () => { void message.success(t("guests.saved")); await qc.invalidateQueries({ queryKey: ["policy", "profile-card"] }); },
    onError: (e) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  const available = policy.data?.available ?? [];
  const nameOf = (field: string) => available.find((x) => x.name === field)?.label ?? t(`profile_card.field_${field}`);
  const move = (i: number, by: number) => {
    const next = [...fields];
    [next[i], next[i + by]] = [next[i + by]!, next[i]!];
    setFields(next);
  };

  return (
    <Card title={t("profile_card.title")} loading={policy.isPending}>
      <Typography.Paragraph type="secondary">{t("profile_card.help")}</Typography.Paragraph>
      <List
        size="small"
        dataSource={fields}
        rowKey={(x) => x}
        locale={{ emptyText: t("profile_card.none") }}
        renderItem={(x, i) => (
          <List.Item>
            <Space wrap style={{ width: "100%", justifyContent: "space-between" }}>
              <bdi>{nameOf(x)}</bdi>
              {canWrite && (
                <Space wrap>
                  <Button size="small" disabled={i === 0} onClick={() => move(i, -1)} aria-label={t("themes.up_of", { name: nameOf(x) })}>{t("themes.up")}</Button>
                  <Button size="small" disabled={i === fields.length - 1} onClick={() => move(i, 1)} aria-label={t("themes.down_of", { name: nameOf(x) })}>{t("themes.down")}</Button>
                  <Button size="small" danger onClick={() => setFields(fields.filter((f) => f !== x))} aria-label={t("profile_card.remove_of", { name: nameOf(x) })}>{t("common.remove")}</Button>
                </Space>
              )}
            </Space>
          </List.Item>
        )}
      />
      {canWrite && (
        <Form layout="vertical" style={{ marginTop: 12 }}>
          <Form.Item label={t("profile_card.add")} htmlFor="card-add">
            <Select id="card-add" value={null} showSearch optionFilterProp="label" onChange={(v: string | null) => v && setFields([...fields, v])}
              options={available.filter((x) => !fields.includes(x.name)).map((x) => ({ value: x.name, label: nameOf(x.name) }))} />
          </Form.Item>
          <Space wrap>
            <Button onClick={() => save.mutate({ fields })} loading={save.isPending}>{t("common.save")}</Button>
            {policy.data && !policy.data.isDefault && <Button onClick={() => save.mutate({ fields: null })} disabled={save.isPending}>{t("profile_card.reset")}</Button>}
          </Space>
        </Form>
      )}
    </Card>
  );
}

import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { App, Avatar, Button, Card, Descriptions, List, Space, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type DirectoryUser, type Me } from "../api/client";
import { FileButton } from "../layout/FileButton";

interface MyOrg {
  manager: DirectoryUser | null;
  directReports: DirectoryUser[];
  orgUnit: string | null;
  hasPhoto: boolean;
}

const sizes = [48, 96, 240] as const;

/** Centre-crops a picture to a square and scales it to each served size (the server keeps bytes, it does not decode). */
async function scale(file: File): Promise<Record<string, string>> {
  // A data: URL, because the page's CSP allows img-src data: but not blob:.
  const src = await new Promise<string>((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(r.result as string);
    r.onerror = () => reject(r.error);
    r.readAsDataURL(file);
  });
  const img = await new Promise<HTMLImageElement>((resolve, reject) => {
    const i = new Image();
    i.onload = () => resolve(i);
    i.onerror = reject;
    i.src = src;
  });
  const side = Math.min(img.naturalWidth, img.naturalHeight);
  const out: Record<string, string> = {};
  for (const s of sizes) {
    const canvas = document.createElement("canvas");
    canvas.width = s;
    canvas.height = s;
    const ctx = canvas.getContext("2d")!;
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(img, (img.naturalWidth - side) / 2, (img.naturalHeight - side) / 2, side, side, 0, 0, s, s);
    out[String(s)] = canvas.toDataURL("image/png").split(",")[1] ?? "";
  }
  return out;
}

/** "My account": photo, manager, direct reports, unit (PROMPT 6.3 org chart). */
export function MyOrgCard({ me }: { me: Me }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const org = useQuery({ queryKey: ["me", "org"], queryFn: () => api<MyOrg>("/me/v1/org") });
  const [version, setVersion] = useState(0);
  const upload = useMutation({
    mutationFn: async (file: File) => api<null>("/me/v1/photo", { method: "PUT", body: { sizes: await scale(file) } }),
    onSuccess: async () => {
      setVersion((v) => v + 1);
      await org.refetch();
    },
    onError: (e) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  const remove = useMutation({ mutationFn: () => api<null>("/me/v1/photo", { method: "DELETE" }), onSuccess: () => void org.refetch() });
  return (
    <Card title={t("account.org")}>
      <Space align="start" wrap size="large">
        <Space direction="vertical" align="center">
          <Avatar size={96} src={org.data?.hasPhoto ? `/me/v1/photo?size=96&v=${version}` : undefined} alt={t("account.photo")}>{me.user.displayName.slice(0, 1)}</Avatar>
          <Space>
            <FileButton size="small" accept="image/png,image/jpeg" onFile={(f) => upload.mutate(f)}>{t("account.photo_change")}</FileButton>
            <Button size="small" onClick={() => remove.mutate()}>{t("common.remove")}</Button>
          </Space>
        </Space>
        <Descriptions column={1} size="small">
          <Descriptions.Item label={t("user.org_unit")}>{org.data?.orgUnit ?? "—"}</Descriptions.Item>
          <Descriptions.Item label={t("user.manager")}>
            {org.data?.manager ? <span>{org.data.manager.displayName} <Typography.Text type="secondary"><bdi>{org.data.manager.mail}</bdi></Typography.Text></span> : "—"}
          </Descriptions.Item>
        </Descriptions>
      </Space>
      {(org.data?.directReports.length ?? 0) > 0 && (
        <List
          header={t("account.direct_reports")}
          dataSource={org.data!.directReports}
          renderItem={(r) => (
            <List.Item>
              <List.Item.Meta title={r.displayName} description={[r.jobTitle, r.mail].filter(Boolean).join(" · ")} />
            </List.Item>
          )}
        />
      )}
    </Card>
  );
}

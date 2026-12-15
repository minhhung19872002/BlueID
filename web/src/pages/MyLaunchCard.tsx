import { useQuery } from "@tanstack/react-query";
import { Button, Card, List } from "antd";
import { useTranslation } from "react-i18next";
import { api } from "../api/client";

interface Launchable {
  id: string;
  name: string;
  launchUrl: string;
  /** Contract 1.40: "saml" (IdP-initiated) or "oidc" (the application's home page, docs/13 row 3a). */
  kind?: string;
}

/** Applications the person can open with BlueID (SAML IdP-initiated, OIDC home pages), PROMPT 6.11. Hidden when there are none. */
export function MyLaunchCard() {
  const { t } = useTranslation();
  const apps = useQuery({ queryKey: ["me", "launch"], queryFn: () => api<Launchable[]>("/me/v1/launch") });
  if (!apps.data?.length) {
    return null;
  }

  return (
    <Card title={t("account.my_apps")}>
      <List
        dataSource={apps.data}
        renderItem={(a) => (
          <List.Item actions={[<Button key="open" href={a.launchUrl} type="link">{t("account.open")}</Button>]}>
            <bdi>{a.name}</bdi>
          </List.Item>
        )}
      />
    </Card>
  );
}

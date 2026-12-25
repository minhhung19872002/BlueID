import { useQuery } from "@tanstack/react-query";
import { Button, Card, List } from "antd";
import { PageTabs } from "../PageTabs";
import { useTranslation } from "react-i18next";
import { api } from "../api/client";
import type { AppCollection } from "./AppCollections";

interface Launchable {
  id: string;
  name: string;
  launchUrl: string;
  /** Contract 1.40: "saml" (IdP-initiated) or "oidc" (the application's home page, docs/13 row 3a); 1.80: "product" (a Blue product, at the organisation's own address). */
  kind?: string;
}

/** Applications the person can open with BlueID (SAML IdP-initiated, OIDC home pages), PROMPT 6.11. Hidden when there are none. */
export function MyLaunchCard() {
  const { t } = useTranslation();
  const apps = useQuery({ queryKey: ["me", "launch"], queryFn: () => api<Launchable[]>("/me/v1/launch") });
  // Contract 1.41 (docs/00 D109): the organisation's collections become tabs; "All" stays first.
  const collections = useQuery({ queryKey: ["me", "launch", "collections"], queryFn: () => api<AppCollection[]>("/me/v1/launch/collections") });
  if (!apps.data?.length) {
    return null;
  }

  const byId = new Map(apps.data.map((a) => [a.id, a]));
  const listOf = (items: Launchable[]) => (
    <List
      dataSource={items}
      renderItem={(a) => (
        <List.Item actions={[<Button key="open" href={a.launchUrl} type="link">{t("account.open")}</Button>]}>
          <bdi>{a.name}</bdi>
        </List.Item>
      )}
    />
  );
  return (
    <Card title={t("account.my_apps")}>
      {collections.data?.length ? (
        <PageTabs items={[
          { key: "all", label: t("collections.all"), children: listOf(apps.data) },
          ...collections.data.map((c) => ({ key: c.id, label: c.name, children: listOf(c.applicationIds.flatMap((id) => byId.get(id) ?? [])) })),
        ]} />
      ) : listOf(apps.data)}
    </Card>
  );
}

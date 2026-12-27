import { useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { App as AntApp, Button, ConfigProvider, Empty, Layout, Menu, Result, Spin, Typography, theme } from "antd";
import enUS from "antd/locale/en_US";
import viVN from "antd/locale/vi_VN";
import { useTranslation } from "react-i18next";
import { BrowserRouter, Link, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { api, type Me } from "./api/client";
import i18n, { isRtl, pickLanguage } from "./i18n";
import { cspNonce } from "./cspNonce";
import { AccountPage } from "./pages/AccountPage";
import { SecurityPage } from "./pages/SecurityPage";
import { ClaimGroupPage } from "./pages/ClaimGroupPage";
import { GroupsPage } from "./pages/GroupsPage";
import { OrganisationPage } from "./pages/OrganisationPage";
import { PartnersPage } from "./pages/PartnersPage";
import { UsersPage } from "./pages/UsersPage";
import { TenantsPage } from "./pages/TenantsPage";
import { TenantDetailPage } from "./pages/TenantDetailPage";
import { GuestsPage } from "./pages/GuestsPage";
import { ResourceAccountsPage } from "./pages/ResourceAccountsPage";
import { PlatformAlerts } from "./pages/PlatformAlerts";
import { ConnectionAlerts } from "./pages/ConnectionAlerts";
import { AuditPage, OverviewPage, ReportsPage, SignInLogsPage } from "./pages/InsightPages";
import { AppsPage } from "./pages/AppsPage";
import { SettingsPage } from "./pages/SettingsPage";
import { PlatformOpsPage } from "./pages/PlatformOpsPage";
import { AccessPage } from "./pages/AccessPage";
import { FederationPage } from "./pages/FederationPage";
import { ProvisioningPage } from "./pages/ProvisioningPage";
import { EnterpriseAppsPage } from "./pages/EnterpriseAppsPage";
import type { DisplayPrefs } from "./format";
import { useScrollableRegionsFocusable } from "./layout/a11y";

const { Header, Sider, Content } = Layout;

// WCAG 2.1 AA (PROMPT 0.2, BUG-142, scripts/dev-a11y-check.py): antd's defaults fall under 4.5:1 for links (#1677ff), secondary and
// placeholder text (45 % opacity) and danger/success text. In dark mode the accents turn light and text on solid accents turns dark.
// Hover and pressed colours are named too: antd derives them by fading the accent, down to 2.4:1 (BUG-158).
const LIGHT_TOKENS = {
  colorPrimary: "#0b57d0", colorLink: "#0b57d0", colorError: "#c5221f", colorSuccess: "#137333", colorWarning: "#b06000",
  // antd fades the dark green into a muddy grey behind success notices.
  colorSuccessBg: "#e6f4ea", colorSuccessBorder: "#a8dab5",
  colorLinkHover: "#0842a0", colorPrimaryHover: "#0842a0", colorErrorHover: "#a50e0e",
  colorTextDescription: "rgba(0, 0, 0, 0.64)", colorTextTertiary: "rgba(0, 0, 0, 0.64)", colorTextPlaceholder: "rgba(0, 0, 0, 0.58)",
};
const DARK_TOKENS = {
  colorPrimary: "#8ab4f8", colorLink: "#8ab4f8", colorError: "#f28b82", colorSuccess: "#81c995", colorWarning: "#fdd663",
  colorLinkHover: "#aecbfa", colorLinkActive: "#aecbfa", colorPrimaryActive: "#8ab4f8", colorErrorActive: "#f28b82",
  // Tooltips use the same dark text: antd's dark grey behind it (#424242) made them unreadable (BUG-150).
  colorTextLightSolid: "#0b1f44", colorBgSpotlight: "#e8eaed",
  colorTextDescription: "rgba(255, 255, 255, 0.7)", colorTextTertiary: "rgba(255, 255, 255, 0.7)", colorTextPlaceholder: "rgba(255, 255, 255, 0.6)",
};


function Shell({ me, dark }: { me: Me; dark: boolean }) {
  const { t } = useTranslation();
  const location = useLocation();
  const [collapsed, setCollapsed] = useState(false);
  // Header colours come from the theme tokens: the default dark header gave dark text on dark (BUG-007).
  const { token } = theme.useToken();
  useScrollableRegionsFocusable();
  // Contract 1.51 (docs/00 D129): the look of the person's organisation or group; the accent only as a line, so no text loses contrast.
  const look = useQuery({ queryKey: ["my-theme"], queryFn: () => api<{ name: string; accentColor: string | null; logoUrl: string | null; logoDarkUrl: string | null }>("/me/v1/theme"), staleTime: 300_000 });
  const logo = dark ? look.data?.logoDarkUrl ?? look.data?.logoUrl : look.data?.logoUrl;
  const prefs: DisplayPrefs = {
    locale: i18n.language,
    timeZone: me.user.timeZone ?? Intl.DateTimeFormat().resolvedOptions().timeZone,
    hourCycle: me.user.hourCycle,
  };
  const canUsers = me.permissions.includes("directory.users.read");
  const canTenants = me.isPlatform && me.permissions.includes("platform.tenants.read");
  const canGroups = me.permissions.includes("directory.groups.read");
  const canLogs = me.permissions.includes("signins.read");
  const canAudit = me.permissions.includes("audit.read");
  const canApps = me.permissions.includes("apps.read");
  const canPolicies = me.permissions.includes("policies.read");
  const canRoles = me.permissions.includes("roles.read");
  const items = [
    { key: "/", label: <Link to="/">{t("nav.account")}</Link> },
    { key: "/security", label: <Link to="/security">{t("nav.security")}</Link> },
    ...(canUsers ? [{ key: "/admin/overview", label: <Link to="/admin/overview">{t("nav.overview")}</Link> }] : []),
    ...(canUsers ? [{ key: "/admin/users", label: <Link to="/admin/users">{t("nav.users")}</Link> }] : []),
    ...(canGroups ? [{ key: "/admin/groups", label: <Link to="/admin/groups">{t("nav.groups")}</Link> }] : []),
    ...(canUsers ? [{ key: "/admin/guests", label: <Link to="/admin/guests">{t("nav.guests")}</Link> }] : []),
    ...(canUsers ? [{ key: "/admin/resources", label: <Link to="/admin/resources">{t("nav.resources")}</Link> }] : []),
    ...(canUsers ? [{ key: "/admin/organisation", label: <Link to="/admin/organisation">{t("nav.organisation")}</Link> }] : []),
    ...(canRoles ? [{ key: "/admin/partners", label: <Link to="/admin/partners">{t("nav.partners")}</Link> }] : []),
    ...(canApps ? [{ key: "/admin/apps", label: <Link to="/admin/apps">{t("nav.apps")}</Link> }] : []),
    ...(canApps ? [{ key: "/admin/enterprise-apps", label: <Link to="/admin/enterprise-apps">{t("nav.enterprise_apps")}</Link> }] : []),
    ...(canPolicies ? [{ key: "/admin/access", label: <Link to="/admin/access">{t("nav.access")}</Link> }] : []),
    ...(canPolicies ? [{ key: "/admin/federation", label: <Link to="/admin/federation">{t("nav.federation")}</Link> }] : []),
    ...(canPolicies ? [{ key: "/admin/provisioning", label: <Link to="/admin/provisioning">{t("nav.provisioning")}</Link> }] : []),
    ...(canLogs ? [{ key: "/admin/sign-ins", label: <Link to="/admin/sign-ins">{t("nav.sign_ins")}</Link> }] : []),
    ...(canAudit ? [{ key: "/admin/audit", label: <Link to="/admin/audit">{t("nav.audit")}</Link> }] : []),
    ...(canLogs ? [{ key: "/admin/reports", label: <Link to="/admin/reports">{t("nav.reports")}</Link> }] : []),
    ...(canUsers ? [{ key: "/admin/settings", label: <Link to="/admin/settings">{t("nav.settings")}</Link> }] : []),
    ...(canTenants ? [{ key: "/platform/tenants", label: <Link to="/platform/tenants">{t("nav.tenants")}</Link> }] : []),
    ...(canTenants ? [{ key: "/platform/operations", label: <Link to="/platform/operations">{t("nav.operations")}</Link> }] : []),
  ];
  return (
    <Layout style={{ minHeight: "100vh" }}>
      <Sider breakpoint="lg" collapsedWidth={0} collapsible trigger={null} collapsed={collapsed} onCollapse={setCollapsed} theme="light" width={220}>
        <Typography.Title level={4} style={{ margin: 16 }}>
          BlueID
        </Typography.Title>
        <nav id="main-menu" aria-label={t("nav.main")}>
          {/* title "": no tooltip of a menu row while the menu folds away under the pointer (BUG-150). */}
          <Menu mode="inline" selectedKeys={[location.pathname]} items={items.map((item) => ({ ...item, title: "" }))} />
        </nav>
      </Sider>
      <Layout>
        <Header
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 16,
            paddingInline: 16,
            background: token.colorBgContainer,
            borderBlockEnd: look.data?.accentColor ? `3px solid ${look.data.accentColor}` : `1px solid ${token.colorBorderSecondary}`,
          }}
        >
          {/* antd's own trigger is a span without a name that the keyboard cannot reach (BUG-149). */}
          <Button type="text" aria-label={t("nav.menu")} aria-expanded={!collapsed} aria-controls="main-menu" onClick={() => setCollapsed(!collapsed)}>
            <span aria-hidden="true">☰</span>
          </Button>
          {logo && <img src={logo} alt="" width={28} height={28} style={{ objectFit: "contain", flex: "none" }} />}
          <Typography.Text strong ellipsis style={{ flex: 1 }}>
            {me.tenantName}
          </Typography.Text>
          {me.partnerHomeTenantId && (
            <a href={`/switch?tenant=${me.partnerHomeTenantId}&ReturnUrl=${encodeURIComponent("/portal/admin/partners")}`} style={{ whiteSpace: "nowrap" }}>{t("partners.leave")}</a>
          )}
          <a href="/logout" style={{ whiteSpace: "nowrap" }}>{t("nav.sign_out")}</a>
        </Header>
        <Content style={{ padding: 16 }}>
          {/* antd's Content is the <main> of the page already (BUG-202). */}
          <div>
            {canTenants && <PlatformAlerts prefs={prefs} detailsBelow={location.pathname === "/platform/operations"} />}
            {canApps && <ConnectionAlerts prefs={prefs} canPolicies={canPolicies} />}
            <Routes>
              <Route path="/" element={<AccountPage me={me} prefs={prefs} />} />
              <Route path="/claim-group" element={<ClaimGroupPage prefs={prefs} />} />
              <Route path="/security" element={<SecurityPage prefs={prefs} />} />
              {canUsers && <Route path="/admin/users" element={<UsersPage me={me} prefs={prefs} />} />}
              {canGroups && <Route path="/admin/groups" element={<GroupsPage me={me} prefs={prefs} />} />}
              {canUsers && <Route path="/admin/guests" element={<GuestsPage me={me} prefs={prefs} />} />}
              {canUsers && <Route path="/admin/resources" element={<ResourceAccountsPage me={me} />} />}
              {canUsers && <Route path="/admin/organisation" element={<OrganisationPage me={me} prefs={prefs} />} />}
              {canRoles && <Route path="/admin/partners" element={<PartnersPage me={me} prefs={prefs} />} />}
              {canTenants && <Route path="/platform/tenants" element={<TenantsPage />} />}
              {canTenants && <Route path="/platform/tenants/:id" element={<TenantDetailPage prefs={prefs} />} />}
              {canTenants && <Route path="/platform/operations" element={<PlatformOpsPage me={me} prefs={prefs} />} />}
              {canUsers && <Route path="/admin/overview" element={<OverviewPage />} />}
              {canApps && <Route path="/admin/apps" element={<AppsPage me={me} prefs={prefs} />} />}
              {canPolicies && <Route path="/admin/access" element={<AccessPage me={me} prefs={prefs} />} />}
              {canPolicies && <Route path="/admin/federation" element={<FederationPage me={me} prefs={prefs} />} />}
              {canPolicies && <Route path="/admin/provisioning" element={<ProvisioningPage me={me} prefs={prefs} />} />}
              {canApps && <Route path="/admin/enterprise-apps" element={<EnterpriseAppsPage me={me} prefs={prefs} />} />}
              {canLogs && <Route path="/admin/sign-ins" element={<SignInLogsPage me={me} prefs={prefs} />} />}
              {canAudit && <Route path="/admin/audit" element={<AuditPage prefs={prefs} />} />}
              {canLogs && <Route path="/admin/reports" element={<ReportsPage me={me} prefs={prefs} />} />}
              {canUsers && <Route path="/admin/settings" element={<SettingsPage me={me} prefs={prefs} />} />}
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </div>
        </Content>
      </Layout>
    </Layout>
  );
}

export function App() {
  const { t } = useTranslation();
  const me = useQuery({ queryKey: ["me"], queryFn: () => api<Me>("/me/v1") });
  const lang = me.data ? pickLanguage(me.data.user.locale) : i18n.language;
  useEffect(() => {
    void i18n.changeLanguage(lang);
    document.documentElement.lang = lang;
    document.documentElement.dir = isRtl(lang) ? "rtl" : "ltr";
  }, [lang]);
  const dark = useMemo(() => window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false, []);
  return (
    <ConfigProvider
      locale={lang === "vi" ? viVN : enUS}
      // antd's vi_VN has no text for empty tables and lists: the portal's own translation.
      renderEmpty={() => <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t("common.empty")} />}
      direction={isRtl(lang) ? "rtl" : "ltr"}
      csp={cspNonce ? { nonce: cspNonce } : undefined}
      theme={{ algorithm: dark ? theme.darkAlgorithm : theme.defaultAlgorithm, token: { ...(dark ? DARK_TOKENS : LIGHT_TOKENS), borderRadius: 6 } }}
    >
      <AntApp>
        {me.isPending ? (
          <Spin fullscreen tip={t("common.loading")} />
        ) : me.isError ? (
          <Result status="error" title={t("common.load_failed")} />
        ) : (
          <BrowserRouter basename="/portal">
            <Shell me={me.data} dark={dark} />
          </BrowserRouter>
        )}
      </AntApp>
    </ConfigProvider>
  );
}

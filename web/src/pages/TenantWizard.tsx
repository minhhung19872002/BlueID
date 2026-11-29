import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Checkbox, Descriptions, Form, Input, Modal, Select, Space, Steps, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type PlatformCatalog, type Tenant } from "../api/client";
import { timeZones } from "../format";

interface Draft {
  name: string;
  slug: string;
  defaultLocale: string;
  defaultTimeZone: string;
  dataRegion: string;
  domain: string;
  domainVerified: boolean;
  adminLocal: string;
  adminDisplayName: string;
  adminContactEmail: string;
}

const empty: Draft = {
  name: "", slug: "", defaultLocale: "vi", defaultTimeZone: "Asia/Ho_Chi_Minh", dataRegion: "", domain: "", domainVerified: false,
  adminLocal: "admin", adminDisplayName: "", adminContactEmail: "",
};

/** docs/00 D38: organisation → domain → first administrator → confirm; the result shows the TXT record and where the invitation went. */
export function TenantWizard({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const catalog = useQuery({ queryKey: ["platform-catalog"], queryFn: () => api<PlatformCatalog>("/admin/v1/platform/catalog"), enabled: open });
  const [step, setStep] = useState(0);
  const [d, setD] = useState<Draft>(empty);
  const [created, setCreated] = useState<Tenant | null>(null);
  const region = d.dataRegion || catalog.data?.dataRegions[0] || "default";
  // The first administrator signs in under a verified domain: the initial {slug}.{platform domain} unless the operator vouches for the domain.
  const adminDomain = d.domainVerified ? d.domain : `${d.slug}.${catalog.data?.platformDomain ?? ""}`;
  const create = useMutation({
    mutationFn: () => api<Tenant>("/admin/v1/platform/tenants", {
      method: "POST",
      body: {
        name: d.name, slug: d.slug, domain: d.domain, domainVerified: d.domainVerified, defaultLocale: d.defaultLocale, defaultTimeZone: d.defaultTimeZone,
        dataRegion: region, adminUserPrincipalName: `${d.adminLocal}@${adminDomain}`, adminDisplayName: d.adminDisplayName, adminContactEmail: d.adminContactEmail,
      },
    }),
    onSuccess: async (tenant) => { setCreated(tenant); await qc.invalidateQueries({ queryKey: ["tenants"] }); },
    onError: (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  const close = () => { setStep(0); setD(empty); setCreated(null); onClose(); };
  const slugOk = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(d.slug);
  const canNext = [
    d.name.trim().length > 0 && slugOk,
    d.domain.includes("."),
    d.adminLocal.trim().length > 0 && d.adminDisplayName.trim().length > 0 && d.adminContactEmail.includes("@"),
    true,
  ][step];

  return (
    <Modal open={open} title={t("tenants.wizard_title")} onCancel={close} footer={null} width={680} destroyOnHidden>
      {created ? (
        <Space direction="vertical" style={{ width: "100%" }}>
          <Alert type="success" showIcon message={t("tenants.wizard_done", { name: created.name })} />
          {created.domainVerification && !created.domainVerification.verified && (
            <>
              <Typography.Paragraph>{t("tenants.wizard_txt")}</Typography.Paragraph>
              <Descriptions bordered size="small" column={1}>
                <Descriptions.Item label={t("tenants.txt_type")}>TXT</Descriptions.Item>
                <Descriptions.Item label={t("tenants.txt_name")}><Typography.Text code copyable>{created.domainVerification.txtName}</Typography.Text></Descriptions.Item>
                <Descriptions.Item label={t("tenants.txt_value")}><Typography.Text code copyable>{created.domainVerification.txtValue}</Typography.Text></Descriptions.Item>
              </Descriptions>
            </>
          )}
          {created.invitationSentTo && <Typography.Paragraph>{t("tenants.wizard_invited", { address: created.invitationSentTo })}</Typography.Paragraph>}
          <Button type="primary" onClick={close}>{t("tenants.wizard_close")}</Button>
        </Space>
      ) : (
        <>
          <Steps current={step} size="small" style={{ marginBottom: 24 }} items={[
            { title: t("tenants.step_org") }, { title: t("tenants.step_domain") }, { title: t("tenants.step_admin") }, { title: t("tenants.step_confirm") },
          ]} />
          <Form layout="vertical">
            {step === 0 && (
              <>
                <Form.Item label={t("tenants.name")} htmlFor="w-name" required><Input id="w-name" maxLength={200} value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} /></Form.Item>
                <Form.Item label={t("tenants.slug")} htmlFor="w-slug" required validateStatus={d.slug && !slugOk ? "error" : undefined} extra={t("tenants.slug_help")}>
                  <Input id="w-slug" maxLength={63} value={d.slug} onChange={(e) => setD({ ...d, slug: e.target.value.toLowerCase() })} />
                </Form.Item>
                <Form.Item label={t("tenants.locale")} htmlFor="w-locale">
                  <Select id="w-locale" value={d.defaultLocale} onChange={(v: string) => setD({ ...d, defaultLocale: v })} options={[{ value: "vi", label: "Tiếng Việt" }, { value: "en", label: "English" }]} />
                </Form.Item>
                <Form.Item label={t("tenants.time_zone")} htmlFor="w-tz">
                  <Select id="w-tz" showSearch value={d.defaultTimeZone} onChange={(v: string) => setD({ ...d, defaultTimeZone: v })} options={timeZones().map((z) => ({ value: z, label: z }))} />
                </Form.Item>
                <Form.Item label={t("tenants.data_region")} htmlFor="w-region" extra={t("tenants.data_region_help")}>
                  <Select id="w-region" value={region} onChange={(v: string) => setD({ ...d, dataRegion: v })} options={(catalog.data?.dataRegions ?? [region]).map((r) => ({ value: r, label: r }))} />
                </Form.Item>
              </>
            )}
            {step === 1 && (
              <>
                <Form.Item label={t("tenants.primary_domain")} htmlFor="w-domain" required extra={t("tenants.primary_domain_help")}>
                  <Input id="w-domain" maxLength={253} value={d.domain} onChange={(e) => setD({ ...d, domain: e.target.value.trim().toLowerCase() })} placeholder="contoso.vn" />
                </Form.Item>
                <Checkbox checked={d.domainVerified} onChange={(e) => setD({ ...d, domainVerified: e.target.checked })}>{t("tenants.domain_vouched")}</Checkbox>
                {catalog.data?.platformDomain && (
                  <Typography.Paragraph type="secondary" style={{ marginTop: 12 }}>{t("tenants.initial_domain", { domain: `${d.slug || "…"}.${catalog.data.platformDomain}` })}</Typography.Paragraph>
                )}
              </>
            )}
            {step === 2 && (
              <>
                <Form.Item label={t("tenants.admin_name")} htmlFor="w-admin-name" required><Input id="w-admin-name" maxLength={200} value={d.adminDisplayName} onChange={(e) => setD({ ...d, adminDisplayName: e.target.value })} /></Form.Item>
                <Form.Item label={t("tenants.admin_upn")} htmlFor="w-admin-local" required extra={t("tenants.admin_upn_help")}>
                  <Input id="w-admin-local" maxLength={64} value={d.adminLocal} addonAfter={`@${adminDomain}`} onChange={(e) => setD({ ...d, adminLocal: e.target.value.trim() })} />
                </Form.Item>
                <Form.Item label={t("tenants.admin_contact")} htmlFor="w-admin-mail" required extra={t("tenants.admin_contact_help")}>
                  <Input id="w-admin-mail" type="email" maxLength={320} value={d.adminContactEmail} onChange={(e) => setD({ ...d, adminContactEmail: e.target.value.trim() })} />
                </Form.Item>
              </>
            )}
            {step === 3 && (
              <Descriptions bordered size="small" column={1}>
                <Descriptions.Item label={t("tenants.name")}>{d.name} ({d.slug})</Descriptions.Item>
                <Descriptions.Item label={t("tenants.locale")}>{d.defaultLocale} · {d.defaultTimeZone} · {region}</Descriptions.Item>
                <Descriptions.Item label={t("tenants.primary_domain")}>{d.domain} {d.domainVerified ? `(${t("tenants.verified")})` : `(${t("tenants.txt_pending")})`}</Descriptions.Item>
                <Descriptions.Item label={t("tenants.admin_upn")}>{d.adminLocal}@{adminDomain}</Descriptions.Item>
                <Descriptions.Item label={t("tenants.admin_contact")}>{d.adminContactEmail}</Descriptions.Item>
              </Descriptions>
            )}
          </Form>
          <Space style={{ marginTop: 24 }}>
            {step > 0 && <Button onClick={() => setStep(step - 1)}>{t("tenants.back")}</Button>}
            {step < 3 && <Button type="primary" disabled={!canNext} onClick={() => setStep(step + 1)}>{t("tenants.next")}</Button>}
            {step === 3 && <Button type="primary" loading={create.isPending} onClick={() => create.mutate()}>{t("tenants.create")}</Button>}
          </Space>
        </>
      )}
    </Modal>
  );
}

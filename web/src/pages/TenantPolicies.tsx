import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, Checkbox, Form, Input, InputNumber, Popconfirm, Select, Switch, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type Subscription } from "../api/client";
import { GroupPicker } from "./GroupPicker";

interface GuestInvitations { whoMayInvite: string; domainMode: string; domains: string[]; ownersMayInvite: boolean }
interface SelfReset { enabled: boolean; appliesTo: string; groupIds: string[]; emailMethods: string[]; secondFactor: string }
interface GroupPolicy {
  naming: { prefix: string; suffix: string; blockedWords: string[] };
  expiration: { enabled: boolean; days: number; appliesTo: string; groupIds: string[] };
}
interface AutoClaim { enabled: boolean; rules: { resource: string; sku: string }[] }
interface ProfileFields { pronouns: boolean; namePronunciation: boolean }
interface ReleaseTrack { track: string; groupIds: string[] }

/** One policy of the organisation: read, edited as a draft, written whole. */
function PolicyCard<T>({ name, title, help, canWrite, valid, confirm, children }: {
  name: string; title: string; help: string; canWrite: boolean; valid?: (draft: T) => boolean;
  /** A question before saving when the change takes something away. */
  confirm?: (draft: T, saved: T) => string | null; children: (draft: T, change: (part: Partial<T>) => void) => React.ReactNode;
}) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const policy = useQuery({ queryKey: ["policy", name], queryFn: () => api<T>(`/admin/v1/policies/${name}`) });
  const [draft, setDraft] = useState<T | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  useEffect(() => { if (policy.data) setDraft(policy.data); }, [policy.data]);
  const save = useMutation({
    mutationFn: (x: T) => api<T>(`/admin/v1/policies/${name}`, { method: "PUT", body: x }),
    onSuccess: async () => { setProblem(null); void message.success(t("common.saved")); await qc.invalidateQueries({ queryKey: ["policy", name] }); },
    onError: (e: unknown) => setProblem(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  const question = draft && policy.data ? confirm?.(draft, policy.data) ?? null : null;
  const blocked = !draft || (valid !== undefined && !valid(draft));
  return (
    <Card title={title} loading={policy.isPending}>
      <Typography.Paragraph type="secondary">{help}</Typography.Paragraph>
      {policy.isError && <Alert type="error" showIcon message={t("common.load_failed")} />}
      {problem && <Alert type="error" showIcon message={problem} style={{ marginBottom: 12 }} />}
      {draft && (
        <Form layout="vertical" disabled={!canWrite} style={{ maxWidth: 640 }}>
          {children(draft, (part) => setDraft({ ...draft, ...part }))}
          {canWrite && (question
            ? <Popconfirm title={question} onConfirm={() => save.mutate(draft)} okText={t("common.yes")} cancelText={t("common.no")} disabled={blocked}><Button loading={save.isPending} disabled={blocked}>{t("common.save")}</Button></Popconfirm>
            : <Button loading={save.isPending} disabled={blocked} onClick={() => save.mutate(draft)}>{t("common.save")}</Button>)}
        </Form>
      )}
    </Card>
  );
}

export function GuestInvitationPolicyCard({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation();
  return (
    <PolicyCard<GuestInvitations> name="guest-invitations" title={t("tenant_policies.guests_title")} help={t("tenant_policies.guests_help")} canWrite={canWrite}
      valid={(d) => d.domainMode === "ALL" || d.domains.length > 0}>
      {(d, change) => (
        <>
          <Form.Item label={t("tenant_policies.guests_who")} htmlFor="gi-who">
            <Select id="gi-who" value={d.whoMayInvite} onChange={(v: string) => change({ whoMayInvite: v })}
              options={["NOBODY", "ADMINS", "MEMBERS"].map((v) => ({ value: v, label: t(`tenant_policies.guests_who_${v}`) }))} />
          </Form.Item>
          <Form.Item>
            <Checkbox checked={d.ownersMayInvite} disabled={!canWrite || d.whoMayInvite === "NOBODY"} onChange={(e) => change({ ownersMayInvite: e.target.checked })}>{t("tenant_policies.guests_owners")}</Checkbox>
          </Form.Item>
          <Form.Item label={t("tenant_policies.guests_domains")} htmlFor="gi-mode">
            <Select id="gi-mode" value={d.domainMode} onChange={(v: string) => change({ domainMode: v, domains: v === "ALL" ? [] : d.domains })}
              options={["ALL", "ALLOW", "BLOCK"].map((v) => ({ value: v, label: t(`tenant_policies.guests_mode_${v}`) }))} />
          </Form.Item>
          {d.domainMode !== "ALL" && (
            <Form.Item label={t("tenant_policies.guests_list")} htmlFor="gi-domains" required extra={t("tenant_policies.enter_each")}>
              <Select id="gi-domains" aria-label={t("tenant_policies.guests_list")} mode="tags" open={false} tokenSeparators={[",", " "]} value={d.domains} onChange={(v: string[]) => change({ domains: v })} placeholder="example.com" />
            </Form.Item>
          )}
        </>
      )}
    </PolicyCard>
  );
}

export function SelfServiceResetCard({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation();
  return (
    <PolicyCard<SelfReset> name="self-service-reset" title={t("tenant_policies.reset_title")} help={t("tenant_policies.reset_help")} canWrite={canWrite}
      valid={(d) => !d.enabled || (d.emailMethods.length > 0 && (d.appliesTo === "ALL" || d.groupIds.length > 0))}>
      {(d, change) => (
        <>
          <Form.Item label={t("tenant_policies.reset_enabled")} htmlFor="sr-on"><Switch id="sr-on" checked={d.enabled} onChange={(v) => change({ enabled: v })} /></Form.Item>
          {d.enabled && (
            <>
              <Form.Item label={t("tenant_policies.applies_to")} htmlFor="sr-who">
                <Select id="sr-who" value={d.appliesTo} onChange={(v: string) => change({ appliesTo: v, groupIds: v === "ALL" ? [] : d.groupIds })}
                  options={["ALL", "GROUPS"].map((v) => ({ value: v, label: t(`tenant_policies.people_${v}`) }))} />
              </Form.Item>
              {d.appliesTo === "GROUPS" && (
                <Form.Item label={t("tenant_policies.groups")} htmlFor="sr-groups" required>
                  <GroupPicker id="sr-groups" label={t("tenant_policies.groups")} value={d.groupIds} onChange={(groupIds) => change({ groupIds })} />
                </Form.Item>
              )}
              <Form.Item label={t("tenant_policies.reset_mail")} required>
                <Checkbox.Group value={d.emailMethods} onChange={(v) => change({ emailMethods: v as string[] })}
                  options={["ALTERNATE_EMAIL", "PRIMARY_EMAIL"].map((v) => ({ value: v, label: t(`tenant_policies.reset_${v}`) }))} />
              </Form.Item>
              <Form.Item label={t("tenant_policies.reset_factor")} htmlFor="sr-factor">
                <Select id="sr-factor" value={d.secondFactor} onChange={(v: string) => change({ secondFactor: v })}
                  options={["IF_REGISTERED", "REQUIRED"].map((v) => ({ value: v, label: t(`tenant_policies.reset_factor_${v}`) }))} />
              </Form.Item>
            </>
          )}
        </>
      )}
    </PolicyCard>
  );
}

/** Contract 1.83: who gets new features of the products early. */
/** Contract 1.89 (B-61): one switch over guests in every collaboration group. */
export function CollaborationGuestsCard({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation();
  return (
    <PolicyCard<{ guestsMayAccess: boolean }> name="collaboration-groups" title={t("tenant_policies.collab_title")} help={t("tenant_policies.collab_help")} canWrite={canWrite}
      confirm={(d, saved) => (saved.guestsMayAccess && !d.guestsMayAccess ? t("tenant_policies.collab_off_sure") : null)}>
      {(d, change) => (
        <Form.Item><Checkbox checked={d.guestsMayAccess} onChange={(e) => change({ guestsMayAccess: e.target.checked })}>{t("tenant_policies.collab_guests")}</Checkbox></Form.Item>
      )}
    </PolicyCard>
  );
}

export function ReleaseTrackCard({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation();
  return (
    <PolicyCard<ReleaseTrack> name="release-track" title={t("tenant_policies.track_title")} help={t("tenant_policies.track_help")} canWrite={canWrite}
      valid={(d) => d.track !== "TARGETED_SELECTED" || d.groupIds.length > 0}>
      {(d, change) => (
        <>
          <Form.Item label={t("tenant_policies.track_who")} htmlFor="rt-who">
            <Select id="rt-who" value={d.track} onChange={(v: string) => change({ track: v, groupIds: v === "TARGETED_SELECTED" ? d.groupIds : [] })}
              options={["STANDARD", "TARGETED_ALL", "TARGETED_SELECTED"].map((v) => ({ value: v, label: t(`tenant_policies.track_${v}`) }))} />
          </Form.Item>
          {d.track === "TARGETED_SELECTED" && (
            <Form.Item label={t("tenant_policies.groups")} htmlFor="rt-groups" required>
              <GroupPicker id="rt-groups" label={t("tenant_policies.groups")} value={d.groupIds} onChange={(groupIds) => change({ groupIds })} />
            </Form.Item>
          )}
        </>
      )}
    </PolicyCard>
  );
}

export function GroupPolicyCard({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation();
  return (
    <PolicyCard<GroupPolicy> name="groups" title={t("tenant_policies.groups_title")} help={t("tenant_policies.groups_help")} canWrite={canWrite}
      valid={(d) => !d.expiration.enabled || d.expiration.appliesTo === "ALL" || d.expiration.groupIds.length > 0}>
      {(d, change) => {
        const naming = (part: Partial<GroupPolicy["naming"]>) => change({ naming: { ...d.naming, ...part } });
        const expiry = (part: Partial<GroupPolicy["expiration"]>) => change({ expiration: { ...d.expiration, ...part } });
        return (
          <>
            <Form.Item label={t("tenant_policies.groups_prefix")} htmlFor="gp-prefix" extra={t("tenant_policies.groups_affix_help")}><Input id="gp-prefix" maxLength={64} value={d.naming.prefix} onChange={(e) => naming({ prefix: e.target.value })} /></Form.Item>
            <Form.Item label={t("tenant_policies.groups_suffix")} htmlFor="gp-suffix"><Input id="gp-suffix" maxLength={64} value={d.naming.suffix} onChange={(e) => naming({ suffix: e.target.value })} /></Form.Item>
            <Form.Item label={t("tenant_policies.groups_blocked")} htmlFor="gp-words" extra={t("tenant_policies.enter_each")}>
              <Select id="gp-words" aria-label={t("tenant_policies.groups_blocked")} mode="tags" open={false} tokenSeparators={[","]} value={d.naming.blockedWords} onChange={(v: string[]) => naming({ blockedWords: v })} />
            </Form.Item>
            <Form.Item label={t("tenant_policies.groups_expire")} htmlFor="gp-expire" extra={t("tenant_policies.groups_expire_help")}>
              <Switch id="gp-expire" checked={d.expiration.enabled} onChange={(v) => expiry({ enabled: v })} />
            </Form.Item>
            {d.expiration.enabled && (
              <>
                <Form.Item label={t("tenant_policies.groups_days")} htmlFor="gp-days"><InputNumber id="gp-days" min={30} max={3650} value={d.expiration.days} onChange={(v) => expiry({ days: v ?? 365 })} /></Form.Item>
                <Form.Item label={t("tenant_policies.applies_to")} htmlFor="gp-who">
                  <Select id="gp-who" value={d.expiration.appliesTo} onChange={(v: string) => expiry({ appliesTo: v, groupIds: v === "ALL" ? [] : d.expiration.groupIds })}
                    options={["ALL", "GROUPS"].map((v) => ({ value: v, label: t(`tenant_policies.groups_${v}`) }))} />
                </Form.Item>
                {d.expiration.appliesTo === "GROUPS" && (
                  <Form.Item label={t("tenant_policies.groups")} htmlFor="gp-groups" required>
                    <GroupPicker id="gp-groups" label={t("tenant_policies.groups")} value={d.expiration.groupIds} onChange={(groupIds) => expiry({ groupIds })} />
                  </Form.Item>
                )}
              </>
            )}
          </>
        );
      }}
    </PolicyCard>
  );
}

export function LicenseAutoClaimCard({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation();
  const subs = useQuery({ queryKey: ["subscriptions"], queryFn: () => api<Subscription[]>("/admin/v1/subscriptions") });
  const productOf = new Map((subs.data ?? []).flatMap((s): [string, string][] => (s.resource ? [[s.sku, s.resource]] : [])));
  return (
    <PolicyCard<AutoClaim> name="license-auto-claim" title={t("tenant_policies.claim_title")} help={t("tenant_policies.claim_help")} canWrite={canWrite}
      valid={(d) => !d.enabled || d.rules.length > 0}>
      {(d, change) => (
        <>
          <Form.Item label={t("tenant_policies.claim_enabled")} htmlFor="ac-on"><Switch id="ac-on" checked={d.enabled} onChange={(v) => change({ enabled: v })} /></Form.Item>
          <Form.Item label={t("tenant_policies.claim_skus")} htmlFor="ac-skus" extra={t("tenant_policies.claim_skus_help")}>
            <Select id="ac-skus" aria-label={t("tenant_policies.claim_skus")} mode="multiple" value={d.rules.map((r) => r.sku)}
              // One SKU per product: a newly picked one takes the place of the other.
              onChange={(skus: string[]) => change({ rules: [...new Map(skus.map((sku): [string, { resource: string; sku: string }] => {
                const resource = d.rules.find((r) => r.sku === sku)?.resource ?? productOf.get(sku) ?? "";
                return [resource, { resource, sku }];
              })).values()] })}
              options={[...new Set([...d.rules.map((r) => r.sku), ...productOf.keys()])].map((sku) => ({ value: sku, label: sku }))} />
          </Form.Item>
        </>
      )}
    </PolicyCard>
  );
}

export function ProfileFieldsCard({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation();
  return (
    <PolicyCard<ProfileFields> name="profile-fields" title={t("tenant_policies.fields_title")} help={t("tenant_policies.fields_help")} canWrite={canWrite}
      confirm={(d, saved) => ((saved.pronouns && !d.pronouns) || (saved.namePronunciation && !d.namePronunciation) ? t("tenant_policies.fields_erase") : null)}>
      {(d, change) => (
        <>
          <Form.Item><Checkbox checked={d.pronouns} onChange={(e) => change({ pronouns: e.target.checked })}>{t("tenant_policies.fields_pronouns")}</Checkbox></Form.Item>
          <Form.Item><Checkbox checked={d.namePronunciation} onChange={(e) => change({ namePronunciation: e.target.checked })}>{t("tenant_policies.fields_pronunciation")}</Checkbox></Form.Item>
        </>
      )}
    </PolicyCard>
  );
}

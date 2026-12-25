import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Checkbox, Form, Input, Modal, Select, Space, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type DirectoryUser, type OrgUnit } from "../api/client";

interface Draft {
  local: string; domain: string | null; givenName: string; familyName: string; displayName: string; jobTitle: string; department: string; orgUnitId: string | null; password: string; mustChange: boolean;
}

// Without the characters people mix up when they read a password aloud (0 O, 1 l I).
const LETTERS = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/** Four groups of four from the browser's random source, with every kind of character a password policy may ask for. */
function newPassword(): string {
  for (;;) {
    const picked: string[] = [];
    while (picked.length < 16) {
      const byte = crypto.getRandomValues(new Uint8Array(1))[0] ?? 255;
      // Bytes past the last full round are thrown away: every character stays equally likely.
      if (byte < 256 - (256 % LETTERS.length)) picked.push(LETTERS.charAt(byte % LETTERS.length));
    }
    const raw = picked.join("");
    if (/[a-z]/.test(raw) && /[A-Z]/.test(raw) && /[2-9]/.test(raw)) return raw.replace(/(.{4})(?=.)/g, "$1-");
  }
}

const empty = (): Draft => ({ local: "", domain: null, givenName: "", familyName: "", displayName: "", jobTitle: "", department: "", orgUnitId: null, password: newPassword(), mustChange: true });

/** One new person; the password is shown once more after creating, to hand over. */
export function NewUserButton({ onOpen }: { onOpen: (id: string) => void }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const [d, setD] = useState<Draft | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [made, setMade] = useState<{ id: string; name: string; password: string } | null>(null);
  const domains = useQuery({
    queryKey: ["domains"], enabled: d !== null,
    queryFn: () => api<{ name: string; unicodeName: string; verified: boolean; federated: boolean; isDefault: boolean }[]>("/admin/v1/domains"),
  });
  const units = useQuery({ queryKey: ["org-units"], queryFn: () => api<OrgUnit[]>("/admin/v1/org-units"), enabled: d !== null });
  // People of a federated domain sign in at their own identity provider: a password here would never work.
  const usable = (domains.data ?? []).filter((x) => x.verified && !x.federated);
  const domain = d?.domain ?? (usable.find((x) => x.isDefault) ?? usable[0])?.name ?? null;
  const shown = d ? d.displayName || [d.givenName, d.familyName].filter(Boolean).join(" ") : "";
  const create = useMutation({
    mutationFn: (x: Draft) => api<DirectoryUser>("/admin/v1/users", {
      method: "POST",
      body: {
        userPrincipalName: `${x.local.trim()}@${domain}`, displayName: shown, givenName: x.givenName.trim() || null, familyName: x.familyName.trim() || null, jobTitle: x.jobTitle.trim() || null,
        department: x.department.trim() || null, password: x.password, mustChangePassword: x.mustChange, orgUnitId: x.orgUnitId,
      },
    }),
    onSuccess: async (u, x) => {
      setD(null);
      setProblem(null);
      setMade({ id: u.id, name: u.userPrincipalName, password: x.password });
      void message.success(t("new_user.created"));
      await qc.invalidateQueries({ queryKey: ["users"] });
    },
    onError: (e: unknown) => setProblem(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  const text = (key: "givenName" | "familyName" | "displayName" | "jobTitle" | "department", placeholder?: string) => d && (
    <Form.Item label={t(`user.${key}`)} htmlFor={`nu-${key}`}>
      <Input id={`nu-${key}`} maxLength={256} value={d[key]} placeholder={placeholder} autoComplete="off" onChange={(e) => setD({ ...d, [key]: e.target.value })} />
    </Form.Item>
  );
  return (
    <>
      <Button type="primary" onClick={() => { setProblem(null); setD(empty()); }}>{t("new_user.title")}</Button>
      <Modal open={d !== null} title={t("new_user.title")} onCancel={() => setD(null)} destroyOnClose okText={t("new_user.create")} cancelText={t("common.cancel")}
        okButtonProps={{ loading: create.isPending, disabled: !d?.local.trim() || !domain || !shown || !d.password }} onOk={() => d && create.mutate(d)}>
        {problem && <Alert type="error" showIcon message={problem} style={{ marginBottom: 12 }} />}
        {d && domains.isSuccess && usable.length === 0 && <Alert type="warning" showIcon message={t("new_user.no_domain")} style={{ marginBottom: 12 }} />}
        {d && (
          <Form layout="vertical">
            {text("givenName")}
            {text("familyName")}
            {text("displayName", shown)}
            <Form.Item label={t("new_user.sign_in_name")} htmlFor="nu-local" required>
              <Space.Compact style={{ width: "100%" }}>
                <Input id="nu-local" value={d.local} maxLength={64} autoComplete="off" spellCheck={false} onChange={(e) => setD({ ...d, local: e.target.value })} />
                <Select aria-label={t("new_user.domain")} style={{ minWidth: 160 }} value={domain ?? undefined} onChange={(v: string) => setD({ ...d, domain: v })}
                  options={usable.map((x) => ({ value: x.name, label: `@${x.unicodeName}` }))} />
              </Space.Compact>
            </Form.Item>
            {text("jobTitle")}
            {text("department")}
            {(units.data?.length ?? 0) > 0 && (
              <Form.Item label={t("groups.unit")} htmlFor="nu-unit">
                <Select id="nu-unit" allowClear showSearch optionFilterProp="label" value={d.orgUnitId ?? undefined} onChange={(v?: string) => setD({ ...d, orgUnitId: v ?? null })}
                  options={(units.data ?? []).map((u) => ({ value: u.id, label: u.name }))} />
              </Form.Item>
            )}
            <Form.Item label={t("new_user.password")} htmlFor="nu-password" required>
              <Space.Compact style={{ width: "100%" }}>
                <Input id="nu-password" dir="ltr" value={d.password} autoComplete="off" spellCheck={false} onChange={(e) => setD({ ...d, password: e.target.value })} />
                <Button onClick={() => setD({ ...d, password: newPassword() })}>{t("new_user.another")}</Button>
              </Space.Compact>
            </Form.Item>
            <Checkbox checked={d.mustChange} onChange={(e) => setD({ ...d, mustChange: e.target.checked })}>{t("new_user.must_change")}</Checkbox>
          </Form>
        )}
      </Modal>
      <Modal open={made !== null} title={t("new_user.created")} onCancel={() => setMade(null)} okText={t("new_user.open")} cancelText={t("new_user.close")}
        onOk={() => { if (made) onOpen(made.id); setMade(null); }}>
        {made && (
          <Space direction="vertical">
            <Typography.Text>{t("new_user.hand_over")}</Typography.Text>
            <Typography.Text copyable><bdi>{made.name}</bdi></Typography.Text>
            <Typography.Text code copyable style={{ fontSize: 16 }}>{made.password}</Typography.Text>
          </Space>
        )}
      </Modal>
    </>
  );
}

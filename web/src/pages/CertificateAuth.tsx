import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Button, Card, Form, Input, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure } from "../api/client";
import { formatDate, type DisplayPrefs } from "../format";

interface CertificateAuthPolicy {
  available: boolean;
  enabled: boolean;
  userBinding: "UPN" | "EMAIL";
  multiFactor: boolean;
  checkDevices: boolean;
}

interface CertificateAuthority {
  id: string;
  name: string;
  subject: string;
  thumbprint: string;
  isRoot: boolean;
  notAfter: string;
  crlUrl: string | null;
  crl: "NONE" | "CURRENT" | "PENDING";
  crlNextUpdate: string | null;
  createdAt: string;
  forDevices: boolean;
}

const failure = (e: unknown) => (e instanceof ApiFailure ? e.message : String(e));

/**
 * Contract 1.42 (docs/00 D117, docs/13 row 5i): the organisation's own certificate authorities and whether people may sign in with a
 * certificate (smart card or software certificate) they issue.
 */
export function CertificateAuthCard({ canWrite, prefs }: { canWrite: boolean; prefs: DisplayPrefs }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const policy = useQuery({ queryKey: ["policy", "certificate-auth"], queryFn: () => api<CertificateAuthPolicy>("/admin/v1/policies/certificate-auth") });
  const cas = useQuery({ queryKey: ["certificate-authorities"], queryFn: () => api<CertificateAuthority[]>("/admin/v1/certificate-authorities") });
  const [enabled, setEnabled] = useState(false);
  const [binding, setBinding] = useState<"UPN" | "EMAIL">("UPN");
  const [multiFactor, setMultiFactor] = useState(false);
  const [checkDevices, setCheckDevices] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [editing, setEditing] = useState<CertificateAuthority | "new" | null>(null);
  useEffect(() => {
    if (policy.data) {
      setEnabled(policy.data.enabled);
      setBinding(policy.data.userBinding);
      setMultiFactor(policy.data.multiFactor);
      setCheckDevices(policy.data.checkDevices);
    }
  }, [policy.data]);
  const refresh = async () => {
    await qc.invalidateQueries({ queryKey: ["policy", "certificate-auth"] });
    await qc.invalidateQueries({ queryKey: ["certificate-authorities"] });
  };
  const save = useMutation({
    mutationFn: () => api<CertificateAuthPolicy>("/admin/v1/policies/certificate-auth", { method: "PUT", body: { enabled, userBinding: binding, multiFactor, checkDevices } }),
    onSuccess: async () => {
      setProblem(null);
      void message.success(t("common.saved"));
      await refresh();
    },
    onError: (e) => setProblem(failure(e)),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api<void>(`/admin/v1/certificate-authorities/${id}`, { method: "DELETE" }),
    onSuccess: refresh,
    onError: (e) => setProblem(failure(e)),
  });
  const date = (v: string) => formatDate(v, prefs);

  if (policy.data && !policy.data.available) {
    return (
      <Card title={t("cba.title")}>
        <Typography.Paragraph type="secondary" id="cba-unavailable">{t("cba.unavailable")}</Typography.Paragraph>
      </Card>
    );
  }

  return (
    <Card title={t("cba.title")}>
      <Typography.Paragraph type="secondary">{t("cba.help")}</Typography.Paragraph>
      {problem && <Alert type="error" showIcon message={problem} style={{ marginBottom: 12 }} />}
      <Space style={{ marginBottom: 8 }} wrap>
        <Typography.Text strong>{t("cba.authorities")}</Typography.Text>
        {canWrite && <Button onClick={() => setEditing("new")} id="cba-add">{t("cba.add")}</Button>}
      </Space>
      <Table<CertificateAuthority> rowKey="id" size="small" pagination={false} loading={cas.isLoading} dataSource={cas.data ?? []} scroll={{ x: true }}
        locale={{ emptyText: t("cba.none") }}
        columns={[
          {
            title: t("cba.name"), dataIndex: "name", onCell: () => ({ style: { minWidth: 200 } }),
            render: (_, r) => (
              <>
                <div>{r.name} {r.isRoot ? <Tag>{t("cba.root")}</Tag> : <Tag>{t("cba.intermediate")}</Tag>}{r.forDevices && <Tag color="blue">{t("cba.for_devices_tag")}</Tag>}</div>
                <Typography.Text type="secondary" style={{ fontSize: 12, wordBreak: "break-all" }}>{r.subject}</Typography.Text>
              </>
            ),
          },
          { title: t("cba.expires"), dataIndex: "notAfter", render: (v: string) => date(v) },
          {
            title: t("cba.crl"), dataIndex: "crl",
            render: (_, r) => r.crl === "NONE" ? <Tag color="red">{t("cba.crl_none")}</Tag>
              : r.crl === "PENDING" ? <Tag>{t("cba.crl_pending")}</Tag>
              : <Tag color="success">{t("cba.crl_current", { date: r.crlNextUpdate ? date(r.crlNextUpdate) : "" })}</Tag>,
          },
          ...(canWrite ? [{
            title: t("common.actions"), key: "a",
            render: (_: unknown, r: CertificateAuthority) => (
              <Space>
                <Button size="small" onClick={() => setEditing(r)} aria-label={`${t("common.edit")} ${r.name}`}>{t("common.edit")}</Button>
                <Popconfirm title={t("cba.remove_confirm")} onConfirm={() => remove.mutate(r.id)}>
                  <Button size="small" danger aria-label={`${t("common.delete")} ${r.name}`}>{t("common.delete")}</Button>
                </Popconfirm>
              </Space>
            ),
          }] : []),
        ]} />
      <Form layout="vertical" disabled={!canWrite} style={{ marginTop: 16 }}>
        <Form.Item label={t("cba.enabled")} htmlFor="cba-enabled" extra={t("cba.enabled_help")}>
          <Switch id="cba-enabled" checked={enabled} onChange={setEnabled} />
        </Form.Item>
        <Form.Item label={t("cba.binding")} htmlFor="cba-binding" extra={t("cba.binding_help")}>
          <Select id="cba-binding" value={binding} onChange={setBinding} aria-label={t("cba.binding")} style={{ maxWidth: 320 }}
            options={[{ value: "UPN", label: t("cba.binding_upn") }, { value: "EMAIL", label: t("cba.binding_email") }]} />
        </Form.Item>
        <Form.Item label={t("cba.multi_factor")} htmlFor="cba-mfa" extra={t("cba.multi_factor_help")}>
          <Switch id="cba-mfa" checked={multiFactor} onChange={setMultiFactor} />
        </Form.Item>
        <Form.Item label={t("cba.check_devices")} htmlFor="cba-devices" extra={t("cba.check_devices_help")}>
          <Switch id="cba-devices" checked={checkDevices} onChange={setCheckDevices} />
        </Form.Item>
        <Button onClick={() => save.mutate()} loading={save.isPending} id="cba-save">{t("common.save")}</Button>
      </Form>
      {editing && <AuthorityModal ca={editing === "new" ? null : editing} onClose={() => setEditing(null)} onSaved={refresh} />}
    </Card>
  );
}

function AuthorityModal({ ca, onClose, onSaved }: { ca: CertificateAuthority | null; onClose: () => void; onSaved: () => Promise<void> }) {
  const { t } = useTranslation();
  const [name, setName] = useState(ca?.name ?? "");
  const [certificate, setCertificate] = useState("");
  const [crlUrl, setCrlUrl] = useState(ca?.crlUrl ?? "");
  const [forDevices, setForDevices] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const save = useMutation({
    mutationFn: () => ca
      ? api<CertificateAuthority>(`/admin/v1/certificate-authorities/${ca.id}`, { method: "PUT", body: { name, crlUrl: crlUrl || null } })
      : api<CertificateAuthority>("/admin/v1/certificate-authorities", { method: "POST", body: { name, certificate, crlUrl: crlUrl || null, forDevices } }),
    onSuccess: async () => {
      await onSaved();
      onClose();
    },
    onError: (e) => setProblem(failure(e)),
  });
  return (
    <Modal open title={ca ? t("cba.edit_title") : t("cba.add_title")} onCancel={onClose} onOk={() => save.mutate()} okText={t("common.save")}
      cancelText={t("common.cancel")} confirmLoading={save.isPending}>
      {problem && <Alert type="error" showIcon message={problem} style={{ marginBottom: 12 }} />}
      <Form layout="vertical">
        <Form.Item label={t("cba.name")} htmlFor="cba-name" required>
          <Input id="cba-name" value={name} maxLength={100} onChange={(e) => setName(e.target.value)} />
        </Form.Item>
        {!ca && (
          <Form.Item label={t("cba.certificate")} htmlFor="cba-certificate" extra={t("cba.certificate_help")} required>
            <Input.TextArea id="cba-certificate" rows={6} value={certificate} onChange={(e) => setCertificate(e.target.value)}
              placeholder="-----BEGIN CERTIFICATE-----" spellCheck={false} style={{ fontFamily: "monospace" }} />
          </Form.Item>
        )}
        {!ca && (
          <Form.Item label={t("cba.for_devices")} htmlFor="cba-for-devices" extra={t("cba.for_devices_help")}>
            <Switch id="cba-for-devices" checked={forDevices} onChange={setForDevices} />
          </Form.Item>
        )}
        <Form.Item label={t("cba.crl_url")} htmlFor="cba-crl-url" extra={t("cba.crl_url_help")}>
          <Input id="cba-crl-url" value={crlUrl} type="url" onChange={(e) => setCrlUrl(e.target.value)} placeholder="http://pki.example.com/root.crl" />
        </Form.Item>
      </Form>
    </Modal>
  );
}

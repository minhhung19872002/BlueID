import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { App, Button, Card, Form, Input, InputNumber, Modal, Popconfirm, Segmented, Select, Space, Table, Tag, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure, type Me, type Page } from "../api/client";

type Kind = "SHARED_MAILBOX" | "ROOM" | "EQUIPMENT";

interface ResourceAccount {
  id: string;
  userPrincipalName: string;
  displayName: string;
  addresses: { address: string; type: string }[];
  managerId: string | null;
  status: string;
  resource: { kind: Kind; capacity: number | null; location: string | null } | null;
}

interface Person {
  id: string;
  displayName: string;
  userPrincipalName: string;
}

const kinds: Kind[] = ["SHARED_MAILBOX", "ROOM", "EQUIPMENT"];

/**
 * Resource accounts (contract 1.19): shared mailboxes, rooms and equipment. An identity with addresses and an owner, never a
 * sign-in; who may read, send as or book is decided in the product (BlueMail).
 */
export function ResourceAccountsPage({ me }: { me: Me }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const canWrite = me.permissions.includes("directory.users.write");
  const onError = (e: unknown) => void message.error(e instanceof ApiFailure ? e.message : t("common.load_failed"));
  const [kind, setKind] = useState<Kind | "ALL">("ALL");
  const filter = kind === "ALL" ? 'accountType eq "RESOURCE"' : `resourceKind eq "${kind}"`;
  const list = useQuery({
    queryKey: ["resource-accounts", kind],
    queryFn: () => api<Page<ResourceAccount>>(`/admin/v1/users?top=200&filter=${encodeURIComponent(filter)}`),
  });
  const [ownerSearch, setOwnerSearch] = useState("");
  const people = useQuery({
    queryKey: ["resource-owners", ownerSearch],
    queryFn: () => api<Page<Person>>(`/admin/v1/users?top=20&filter=${encodeURIComponent('accountType eq "MEMBER"')}&search=${encodeURIComponent(ownerSearch)}`),
    enabled: canWrite,
  });

  const [creating, setCreating] = useState(false);
  const [form] = Form.useForm();
  const newKind = Form.useWatch("kind", form) as Kind | undefined;
  const create = useMutation({
    mutationFn: (v: { kind: Kind; userPrincipalName: string; displayName: string; capacity?: number; location?: string; managerId?: string }) =>
      api<ResourceAccount>("/admin/v1/resource-accounts", {
        method: "POST",
        body: { ...v, capacity: v.kind === "ROOM" ? v.capacity ?? null : null, location: v.location || null, managerId: v.managerId ?? null },
      }),
    onSuccess: async () => {
      void message.success(t("resources.created"));
      setCreating(false);
      form.resetFields();
      await qc.invalidateQueries({ queryKey: ["resource-accounts"] });
    },
    onError,
  });

  const [editing, setEditing] = useState<ResourceAccount | null>(null);
  const [editForm] = Form.useForm();
  const save = useMutation({
    mutationFn: (v: { displayName: string; capacity?: number; location?: string }) =>
      api<ResourceAccount>(`/admin/v1/users/${editing!.id}`, {
        method: "PATCH",
        body: { displayName: v.displayName, location: v.location ?? "", capacity: editing!.resource?.kind === "ROOM" ? v.capacity ?? null : null },
      }),
    onSuccess: async () => {
      void message.success(t("resources.saved"));
      setEditing(null);
      await qc.invalidateQueries({ queryKey: ["resource-accounts"] });
    },
    onError,
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`/admin/v1/users/${id}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["resource-accounts"] }),
    onError,
  });
  const setEnabled = useMutation({
    mutationFn: (x: { id: string; enable: boolean }) => api(`/admin/v1/users/${x.id}/${x.enable ? "enable" : "disable"}`, { method: "POST" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["resource-accounts"] }),
    onError,
  });

  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Typography.Title level={2}>{t("resources.title")}</Typography.Title>
      <Typography.Paragraph type="secondary">{t("resources.intro")}</Typography.Paragraph>
      <Card>
        {/* The filter and the action share one row that wraps on a narrow screen; the filter scrolls in its own box when even one
            line is too narrow for it (layout sweep, 375 px). */}
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, justifyContent: "space-between", marginBlockEnd: 16 }}>
          <div style={{ overflowX: "auto", maxWidth: "100%" }}>
            <Segmented
              id="resource-kind-filter"
              value={kind}
              onChange={(v) => setKind(v as Kind | "ALL")}
              options={[{ value: "ALL", label: t("resources.all") }, ...kinds.map((k) => ({ value: k, label: t(`resources.kind.${k}`) }))]}
            />
          </div>
          {canWrite && <Button id="resource-new" type="primary" onClick={() => setCreating(true)}>{t("resources.new")}</Button>}
        </div>
        <Table<ResourceAccount>
          rowKey="id"
          loading={list.isLoading}
          dataSource={list.data?.items ?? []}
          pagination={false}
          scroll={{ x: "max-content" }}
          columns={[
            { title: t("resources.name"), render: (_, r) => <><div>{r.displayName}</div><Typography.Text type="secondary">{r.userPrincipalName}</Typography.Text></> },
            { title: t("resources.kind_label"), render: (_, r) => r.resource && <Tag>{t(`resources.kind.${r.resource.kind}`)}</Tag> },
            { title: t("resources.capacity"), render: (_, r) => r.resource?.capacity ?? "—" },
            { title: t("resources.location"), render: (_, r) => r.resource?.location ?? "—" },
            {
              title: t("resources.status"),
              render: (_, r) => <Tag color={r.status === "ACTIVE" ? "green" : "default"}>{t(r.status === "ACTIVE" ? "resources.active" : "resources.disabled")}</Tag>,
            },
            ...(canWrite
              ? [{
                  title: t("common.actions"),
                  render: (_: unknown, r: ResourceAccount) => (
                    <Space wrap>
                      <Button size="small" onClick={() => {
                        setEditing(r);
                        editForm.setFieldsValue({ displayName: r.displayName, capacity: r.resource?.capacity ?? undefined, location: r.resource?.location ?? "" });
                      }}>{t("resources.edit")}</Button>
                      <Button size="small" onClick={() => setEnabled.mutate({ id: r.id, enable: r.status !== "ACTIVE" })}>
                        {t(r.status === "ACTIVE" ? "resources.disable" : "resources.enable")}
                      </Button>
                      <Popconfirm title={t("resources.delete_confirm")} onConfirm={() => remove.mutate(r.id)}>
                        <Button size="small" danger>{t("resources.delete")}</Button>
                      </Popconfirm>
                    </Space>
                  ),
                }]
              : []),
          ]}
        />
      </Card>

      <Modal open={creating} title={t("resources.new")} onCancel={() => setCreating(false)} onOk={() => form.submit()} confirmLoading={create.isPending}
        okButtonProps={{ id: "resource-create" }} destroyOnHidden>
        <Form form={form} layout="vertical" initialValues={{ kind: "SHARED_MAILBOX" }} onFinish={(v) => create.mutate(v)}>
          <Form.Item name="kind" label={t("resources.kind_label")} rules={[{ required: true }]}>
            <Select id="resource-kind" options={kinds.map((k) => ({ value: k, label: t(`resources.kind.${k}`) }))} />
          </Form.Item>
          <Form.Item name="userPrincipalName" label={t("resources.address")} rules={[{ required: true }]}>
            <Input id="resource-address" placeholder="phonghop.a@company.vn" autoComplete="off" />
          </Form.Item>
          <Form.Item name="displayName" label={t("resources.name")} rules={[{ required: true }]}>
            <Input id="resource-name" autoComplete="off" />
          </Form.Item>
          {newKind === "ROOM" && (
            <Form.Item name="capacity" label={t("resources.capacity")}>
              <InputNumber id="resource-capacity" min={1} max={100000} />
            </Form.Item>
          )}
          <Form.Item name="location" label={t("resources.location")}>
            <Input id="resource-location" maxLength={256} autoComplete="off" />
          </Form.Item>
          <Form.Item name="managerId" label={t("resources.owner")} extra={t("resources.owner_help")}>
            <Select
              id="resource-owner"
              allowClear
              showSearch
              filterOption={false}
              onSearch={setOwnerSearch}
              options={(people.data?.items ?? []).map((p) => ({ value: p.id, label: `${p.displayName} (${p.userPrincipalName})` }))}
            />
          </Form.Item>
        </Form>
      </Modal>

      <Modal open={editing !== null} title={editing?.displayName} onCancel={() => setEditing(null)} onOk={() => editForm.submit()} confirmLoading={save.isPending} destroyOnHidden>
        <Form form={editForm} layout="vertical" onFinish={(v) => save.mutate(v)}>
          <Form.Item name="displayName" label={t("resources.name")} rules={[{ required: true }]}>
            <Input />
          </Form.Item>
          {editing?.resource?.kind === "ROOM" && (
            <Form.Item name="capacity" label={t("resources.capacity")}>
              <InputNumber min={1} max={100000} />
            </Form.Item>
          )}
          <Form.Item name="location" label={t("resources.location")}>
            <Input maxLength={256} />
          </Form.Item>
          <Typography.Paragraph type="secondary">{t("resources.more_in_users")}</Typography.Paragraph>
        </Form>
      </Modal>
    </Space>
  );
}

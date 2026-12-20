import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, App, Input, Modal, Typography } from "antd";
import { useTranslation } from "react-i18next";
import { api, ApiFailure } from "../api/client";

/** Contract 1.41 (docs/00 D111, docs/13 row 9g): the application's registration as JSON, edited as a whole. */
export function AppManifestModal({ app, canWrite, onClose }: { app: { id: string; name: string } | null; canWrite: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const manifest = useQuery({ queryKey: ["app-manifest", app?.id], queryFn: () => api<unknown>(`/admin/v1/applications/${app!.id}/manifest`), enabled: app !== null });
  const [text, setText] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  useEffect(() => {
    if (manifest.data) {
      setText(JSON.stringify(manifest.data, null, 2));
      setProblem(null);
    }
  }, [manifest.data]);
  const save = useMutation({
    mutationFn: (body: unknown) => api(`/admin/v1/applications/${app!.id}/manifest`, { method: "PUT", body }),
    onSuccess: async () => {
      void message.success(t("common.saved"));
      await qc.invalidateQueries({ queryKey: ["apps"] });
      await qc.invalidateQueries({ queryKey: ["app-manifest", app?.id] });
      onClose();
    },
    onError: (e: unknown) => setProblem(e instanceof ApiFailure ? e.message : t("common.load_failed")),
  });
  const submit = () => {
    try {
      save.mutate(JSON.parse(text));
    } catch {
      setProblem(t("manifest.not_json"));
    }
  };

  return (
    <Modal open={app !== null} width={760} title={app ? `${t("manifest.title")}: ${app.name}` : ""} onCancel={onClose} okText={t("common.save")} cancelText={t("common.cancel")}
      okButtonProps={{ loading: save.isPending, disabled: !canWrite || !manifest.data, style: canWrite ? undefined : { display: "none" } }} onOk={submit} destroyOnClose>
      <Typography.Paragraph type="secondary">{t("manifest.help")}</Typography.Paragraph>
      {problem && <Alert type="error" showIcon message={problem} style={{ marginBottom: 12 }} />}
      <Input.TextArea aria-label={t("manifest.title")} value={text} readOnly={!canWrite} onChange={(e) => setText(e.target.value)} autoSize={{ minRows: 12, maxRows: 24 }}
        spellCheck={false} style={{ fontFamily: "ui-monospace, SFMono-Regular, Consolas, monospace", fontSize: 13 }} />
    </Modal>
  );
}

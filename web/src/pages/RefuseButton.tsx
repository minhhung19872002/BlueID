import { useState } from "react";
import { Button, Form, Input, Modal } from "antd";
import { useTranslation } from "react-i18next";

/** Refuses a request, with an optional message the person reads. */
export function RefuseButton({ label, disabled, onRefuse }: { label: string; disabled?: boolean; onRefuse: (note: string | null) => void }) {
  const { t } = useTranslation();
  const [note, setNote] = useState<string | null>(null);
  return (
    <>
      <Button size="small" danger disabled={disabled} onClick={() => setNote("")}>{label}</Button>
      <Modal open={note !== null} title={label} onCancel={() => setNote(null)} destroyOnClose okText={label} cancelText={t("common.cancel")} okButtonProps={{ danger: true }}
        onOk={() => { onRefuse(note?.trim() || null); setNote(null); }}>
        <Form layout="vertical">
          <Form.Item label={t("license_requests.message_optional")} htmlFor="refuse-note"><Input.TextArea id="refuse-note" rows={3} maxLength={500} value={note ?? ""} onChange={(e) => setNote(e.target.value)} /></Form.Item>
        </Form>
      </Modal>
    </>
  );
}

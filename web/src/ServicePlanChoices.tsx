import { Checkbox, Space, Typography } from "antd";
import { useTranslation } from "react-i18next";

export interface ServicePlan {
  id: string;
  name: string;
  /** Of a person's licence: on through one of their assignments. */
  enabled?: boolean;
}

/** Contract 1.54 (docs/00 D132): the apps inside a licence; ticked = this assignment gives it. */
export function ServicePlanChoices({ sku, plans, disabled, readOnly, onChange }: { sku: string; plans: ServicePlan[]; disabled: string[]; readOnly: boolean; onChange: (disabled: string[]) => void }) {
  const { t } = useTranslation();
  if (plans.length === 0) return null;
  return (
    <div role="group" aria-label={t("service_plans.title", { sku })}>
      <Space wrap>
        {plans.map((p) => {
          const off = disabled.includes(p.id);
          return (
            <span key={p.id}>
              <Checkbox checked={!off} disabled={readOnly} onChange={(e) => onChange(e.target.checked ? disabled.filter((x) => x !== p.id) : [...disabled, p.id])}>{p.name}</Checkbox>
              {off && p.enabled && <Typography.Text type="secondary">{t("service_plans.via_group")}</Typography.Text>}
            </span>
          );
        })}
      </Space>
    </div>
  );
}

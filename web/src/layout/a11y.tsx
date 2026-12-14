import type { TFunction } from "i18next";
import { useEffect, type ReactNode } from "react";

// Table rows that open (sign-in and audit logs): antd's own expand control is a button with no name (WCAG 4.1.2, BUG-142).
export function expandIcon(t: TFunction) {
  return function ExpandIcon<T>({ expanded, onExpand, record, expandable }: { expanded: boolean; onExpand: (record: T, e: React.MouseEvent<HTMLElement>) => void; record: T; expandable: boolean }): ReactNode {
    if (!expandable) return null;
    return (
      <button
        type="button"
        className={`ant-table-row-expand-icon ${expanded ? "ant-table-row-expand-icon-expanded" : "ant-table-row-expand-icon-collapsed"}`}
        aria-label={expanded ? t("common.row_collapse") : t("common.row_expand")}
        aria-expanded={expanded}
        onClick={(e) => onExpand(record, e)}
      />
    );
  };
}

// A table wider than the screen scrolls inside its own box (portal.css): keyboard users must be able to reach that box to scroll it
// (WCAG 2.1.1, axe scrollable-region-focusable, BUG-142). Boxes that do not scroll stay out of the tab order.
export function useScrollableRegionsFocusable() {
  useEffect(() => {
    const mark = () => {
      document.querySelectorAll<HTMLElement>(".ant-table-content").forEach((el) => {
        const scrolls = el.scrollWidth > el.clientWidth + 1;
        if (scrolls && !el.hasAttribute("tabindex")) {
          el.setAttribute("tabindex", "0");
          el.setAttribute("role", "region");
          el.setAttribute("aria-label", el.closest(".ant-card")?.querySelector(".ant-card-head-title")?.textContent ?? document.title);
        } else if (!scrolls && el.getAttribute("tabindex") === "0") {
          el.removeAttribute("tabindex");
          el.removeAttribute("role");
          el.removeAttribute("aria-label");
        }
      });
    };
    let queued = 0;
    const schedule = () => {
      if (!queued) queued = window.requestAnimationFrame(() => { queued = 0; mark(); });
    };
    const observer = new MutationObserver(schedule);
    observer.observe(document.body, { childList: true, subtree: true });
    window.addEventListener("resize", schedule);
    schedule();
    return () => { observer.disconnect(); window.removeEventListener("resize", schedule); if (queued) window.cancelAnimationFrame(queued); };
  }, []);
}

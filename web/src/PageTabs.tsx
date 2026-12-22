import { Tabs, type TabsProps } from "antd";

/**
 * antd puts role="tablist" on the whole tab bar, which also holds the "more" button shown when the tabs do not fit (375 px): a tab list may
 * only own tabs (axe aria-required-children, BUG-147). The role moves to the element that holds the tabs and nothing else.
 */
function ownOnlyTabs(bar: HTMLElement | null) {
  const list = bar?.querySelector<HTMLElement>(".ant-tabs-nav-list");
  if (!bar || !list) return;
  bar.removeAttribute("role");
  bar.removeAttribute("aria-orientation");
  list.setAttribute("role", "tablist");
  list.setAttribute("aria-orientation", "horizontal");
}

/** Horizontal tabs; use this instead of antd's Tabs. */
export function PageTabs(props: Omit<TabsProps, "tabPosition" | "renderTabBar">) {
  return <Tabs {...props} renderTabBar={(bar, TabBar) => {
    // The bar forwards its ref to the element with the role; antd's type leaves that out.
    const withRef = { ...bar, ref: ownOnlyTabs } as typeof bar;
    return <TabBar {...withRef} />;
  }} />;
}

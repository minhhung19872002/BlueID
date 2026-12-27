#!/usr/bin/env python3
"""Layout sweep of every BlueID page in a real browser through Caddy: 4 screen sizes x light/dark.

Fails when a page scrolls sideways or a visible element sticks out of the screen (outside any element that scrolls or clips it on purpose,
such as a table body). Sign-in pages are visited signed out and signed in; portal pages as the acme.test administrator; platform pages as
the dev operator (BID_SEED_DEV_OPERATOR) when it can sign in with the sample password.
Needs dev web and api running (scripts/dev-run.sh), portal built (cd web && npm run build, then restart web).
Usage: python scripts/dev-layout-check.py [screenshot-dir] [--only 375x812,1366x768] [--pages /login,/portal/]
Needs: pip install playwright && python -m playwright install chromium
"""
import os
import sys

from playwright.sync_api import sync_playwright

BASE = "https://id.blue.test:54443"
SIZES = [(375, 812), (768, 1024), (1366, 768), (1920, 1080)]
SCHEMES = ["light", "dark"]
SIGNED_OUT = ["/login", "/login#password", "/password/forgot", "/oauth-error?error=invalid_request", "/device"]
SIGNED_IN = ["/accounts", "/device", "/logout",
             "/portal/", "/portal/security", "/portal/admin/overview", "/portal/admin/users", "/portal/admin/groups", "/portal/admin/guests",
             "/portal/admin/resources", "/portal/admin/organisation", "/portal/admin/partners", "/portal/admin/apps", "/portal/admin/access", "/portal/admin/federation",
             "/portal/admin/provisioning", "/portal/admin/enterprise-apps", "/portal/admin/sign-ins", "/portal/admin/audit",
             "/portal/admin/reports", "/portal/admin/settings"]
PLATFORM = ["/portal/platform/tenants", "/portal/platform/tenants#first", "/portal/platform/operations"]

# Elements that stick out of the screen, ignoring what sits inside a box that scrolls or clips on purpose, and what is hidden.
MEASURE = """() => {
  const w = document.documentElement.clientWidth;
  const out = [];
  // A box that scrolls lets people reach what sticks out of it; a box that clips (hidden/clip) cuts it off: that is a fault too,
  // unless the element itself shortens its text on purpose (ellipsis).
  const holder = (el) => {
    for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) {
      const s = getComputedStyle(p);
      if (/(auto|scroll|hidden|clip)/.test(s.overflowX)) return { box: p, scrolls: /(auto|scroll)/.test(s.overflowX) };
    }
    return null;
  };
  const name = (el) => el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') +
      (typeof el.className === 'string' && el.className.trim() ? '.' + el.className.trim().split(/\\s+/).slice(0, 2).join('.') : '');
  for (const el of document.body.querySelectorAll('*')) {
    const r = el.getBoundingClientRect();
    if (r.width === 0 || r.height === 0) continue;
    const s = getComputedStyle(el);
    if (s.visibility === 'hidden' || s.position === 'fixed' && (r.right <= 0 || r.left >= w)) continue;
    if (s.textOverflow === 'ellipsis' || el.closest('.ant-select-selection-overflow, .ant-tabs-nav-list, .ant-menu-overflow, .ant-layout-sider-collapsed, .ant-input-number-handler-wrap, .ant-switch-inner')) continue;
    const h = holder(el);
    const b = h ? h.box.getBoundingClientRect() : { left: 0, right: w };
    const outside = r.right > Math.min(b.right, w) + 1 || r.left < Math.max(b.left, 0) - 1;
    if (!outside) continue;
    if (h && h.scrolls && b.right <= w + 1 && b.left >= -1) continue;
    out.push(`${name(el)} [${Math.round(r.left)}..${Math.round(r.right)}]${h && !h.scrolls ? ' cut off by ' + name(h.box) : ''}`);
    if (out.length >= 4) break;
  }
  // Overlap: two visible children of the same flex or grid box drawn over each other (a title under its action button).
  const skip = '.ant-select, .ant-input-affix-wrapper, .ant-input-number, .ant-table, .ant-switch, .ant-segmented-group, .ant-progress, svg, .ant-layout-sider-collapsed';
  for (const box of document.body.querySelectorAll('*')) {
    if (out.length >= 6) break;
    const d = getComputedStyle(box).display;
    if (!/(flex|grid)/.test(d) || box.closest(skip)) continue;
    const kids = [...box.children].filter((k) => {
      const ks = getComputedStyle(k); const kr = k.getBoundingClientRect();
      return kr.width > 0 && kr.height > 0 && ks.visibility !== 'hidden' && !/(absolute|fixed)/.test(ks.position);
    });
    for (let i = 0; i < kids.length; i++) {
      for (let j = i + 1; j < kids.length; j++) {
        const a = kids[i].getBoundingClientRect(), c = kids[j].getBoundingClientRect();
        const x = Math.min(a.right, c.right) - Math.max(a.left, c.left), y = Math.min(a.bottom, c.bottom) - Math.max(a.top, c.top);
        if (x > 2 && y > 2) out.push(`${name(kids[i])} overlaps ${name(kids[j])}`);
      }
    }
  }
  return { scroll: document.documentElement.scrollWidth > w + 1, width: document.documentElement.scrollWidth, out };
}"""


def env(name):
    for line in open(os.path.join(os.path.dirname(__file__), "..", "deploy", ".env.dev"), encoding="utf-8"):
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip()
    return None


args = [a for a in sys.argv[1:]]
only = None
pages_only = None
if "--only" in args:
    i = args.index("--only"); only = {tuple(int(n) for n in s.split("x")) for s in args[i + 1].split(",")}; del args[i:i + 2]
if "--pages" in args:
    i = args.index("--pages"); pages_only = set(args[i + 1].split(",")); del args[i:i + 2]
if pages_only and (unknown := pages_only - set(SIGNED_OUT + SIGNED_IN + PLATFORM)):
    # Git Bash turns a leading /portal into a Windows path: without this the page would be skipped and the run would look clean.
    sys.exit(f"unknown pages: {', '.join(sorted(unknown))} (in Git Bash put MSYS_NO_PATHCONV=1 in front)")
SHOTS = args[0] if args else None
if SHOTS:
    os.makedirs(SHOTS, exist_ok=True)

failures = []
checked = 0


def sign_in(page, user):
    page.goto(BASE + "/login?fresh=true&ui_locales=en")
    page.fill("#UserName", user)
    page.click("#login-next")
    page.fill("#Password", env("BID_SEED_USER_PASSWORD"))
    page.click("#login-submit")
    try:
        page.wait_for_url("**/portal/**", timeout=20000)
        return True
    except Exception:
        return False


def visit(page, path, label):
    global checked
    if pages_only and path not in pages_only:
        return
    target = path.split("#")[0]
    page.goto(BASE + target)
    page.wait_for_load_state("networkidle")
    if path == "/login#password":
        page.fill("#UserName", "someone@acme.test")
        page.click("#login-next")
        page.wait_for_selector("#Password")
    if path.endswith("#first"):
        link = page.locator("table a[href*='/portal/platform/tenants/']").first
        if link.count() == 0:
            return
        link.click()
        # The network is still idle right after the click: wait for the details page itself, else the check measures an empty page.
        page.locator("main a[href$='/portal/platform/tenants'], .ant-layout-content a[href$='/portal/platform/tenants']").first.wait_for()
        page.locator(".ant-card-body, .ant-descriptions").first.wait_for()
        page.wait_for_load_state("networkidle")
    page.wait_for_timeout(400)
    m = page.evaluate(MEASURE)
    checked += 1
    if m["scroll"] or m["out"]:
        failures.append(f"{label} {path}: page width {m['width']}, {'scrolls sideways; ' if m['scroll'] else ''}{'; '.join(m['out'])}")
    if SHOTS:
        name = (path.strip("/").replace("/", "-").replace("#", "-").replace("?", "-").replace("=", "-") or "root")
        page.screenshot(path=os.path.join(SHOTS, f"{name}-{label}.png"), full_page=True)


with sync_playwright() as p:
    browser = p.chromium.launch(args=["--host-resolver-rules=MAP id.blue.test 127.0.0.1"])
    operator = env("BID_SEED_DEV_OPERATOR")
    for width, height in SIZES:
        if only and (width, height) not in only:
            continue
        for scheme in SCHEMES:
            label = f"{width}x{height}-{scheme}"
            ctx = browser.new_context(ignore_https_errors=True, locale="en-US", color_scheme=scheme, viewport={"width": width, "height": height})
            page = ctx.new_page()
            for path in SIGNED_OUT:
                visit(page, path, label)
            if sign_in(page, "admin@acme.test"):
                for path in SIGNED_IN:
                    visit(page, path, label)
            else:
                failures.append(f"{label}: admin@acme.test could not sign in")
            ctx.close()
            if operator:
                ctx = browser.new_context(ignore_https_errors=True, locale="en-US", color_scheme=scheme, viewport={"width": width, "height": height})
                page = ctx.new_page()
                if sign_in(page, operator):
                    for path in PLATFORM:
                        visit(page, path, label)
                else:
                    print(f"note: {operator} could not sign in with the sample password; platform pages skipped at {label}")
                ctx.close()
    browser.close()

for f in failures:
    print("FAIL " + f)
print(f"LAYOUT: {checked} page views, {len(failures)} problems")
sys.exit(1 if failures else 0)

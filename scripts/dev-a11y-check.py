#!/usr/bin/env python3
"""Accessibility sweep of every BlueID page in a real browser through Caddy (PROMPT 0.2 "WCAG 2.1 AA cho mọi trang", PROMPT 10 "bằng bàn
phím, đo tương phản bằng máy, … RTL"; BUG-142).

1. axe-core (web/node_modules/axe-core, rules tagged wcag2a/wcag2aa/wcag21a/wcag21aa: contrast, names, labels, landmarks, ARIA) on every
   page of dev-layout-check.py, light and dark, at 1366x768 and 375x812.
2. Keyboard: from the top of each page, Tab moves focus forward through visible elements, each one shows a focus indicator, and focus
   never stays stuck; on /login the name step and the password step are completed with the keyboard only.
3. RTL: every page with dir="rtl" forced on <html> (the way an RTL language would set it) still fits the screen.

Needs dev web and api running (scripts/dev-run.sh), portal built and axe-core installed (cd web && npm ci).
Usage: python scripts/dev-a11y-check.py [--only 1366x768] [--pages /login,/portal/]
Needs: pip install playwright && python -m playwright install chromium
"""
import os
import sys

from playwright.sync_api import TimeoutError as PlaywrightTimeout, sync_playwright

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
BASE = "https://id.blue.test:54443"
SIZES = [(1366, 768), (375, 812)]
SCHEMES = ["light", "dark"]
SIGNED_OUT = ["/login", "/login#password", "/password/forgot", "/oauth-error?error=invalid_request", "/device"]
SIGNED_IN = ["/accounts", "/device", "/logout", "/password/change",
             "/portal/", "/portal/security", "/portal/admin/overview", "/portal/admin/users", "/portal/admin/users#drawer", "/portal/admin/groups", "/portal/admin/guests",
             "/portal/admin/resources", "/portal/admin/organisation", "/portal/admin/partners", "/portal/admin/apps", "/portal/admin/access", "/portal/admin/federation",
             "/portal/admin/provisioning", "/portal/admin/enterprise-apps", "/portal/admin/sign-ins", "/portal/admin/audit",
             "/portal/admin/reports", "/portal/admin/settings"]
PLATFORM = ["/portal/platform/tenants", "/portal/platform/tenants#first", "/portal/platform/operations"]
AXE = os.path.join(HERE, "..", "web", "node_modules", "axe-core", "axe.min.js")
TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]

# Each Tab: what has focus, whether it is visible, and whether it looks focused (outline or box-shadow differs from the unfocused state).
FOCUS = """() => {
    const el = document.activeElement;
    if (!el || el === document.body) return { name: "body", id: null, visible: true, indicated: true };
    if (!el.dataset.a11yId) el.dataset.a11yId = String(Math.random()).slice(2);
    // antd draws a field's focus on its wrapper and hides some native inputs under a label: look a few levels up.
    let visible = false, indicated = false;
    for (let n = el, depth = 0; n && n !== document.body && depth < 6; n = n.parentElement, depth++) {
        const r = n.getBoundingClientRect();
        const s = getComputedStyle(n);
        if (r.width > 1 && r.height > 1 && s.visibility !== "hidden" && parseFloat(s.opacity) > 0) visible = true;
        if ((s.outlineStyle !== "none" && parseFloat(s.outlineWidth) > 0) || (s.boxShadow && s.boxShadow !== "none")) indicated = true;
    }
    const name = el.tagName.toLowerCase() + (el.id ? "#" + el.id : "") + (el.getAttribute("aria-label") ? "[" + el.getAttribute("aria-label") + "]" : "")
        + (el.textContent ? " '" + el.textContent.trim().slice(0, 30) + "'" : "");
    return { name, id: el.dataset.a11yId, visible, indicated, hiddenMenu: !!el.closest('.ant-layout-sider-collapsed'), parts: el.type === 'date' };
}"""

FITS = """() => ({ scroll: document.documentElement.scrollWidth > window.innerWidth + 1, width: document.documentElement.scrollWidth })"""


def env(name):
    for line in open(os.path.join(HERE, "..", "deploy", ".env.dev"), encoding="utf-8"):
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip()
    return None


args = list(sys.argv[1:])
only = None
pages_only = None
if "--only" in args:
    i = args.index("--only"); only = {tuple(int(n) for n in s.split("x")) for s in args[i + 1].split(",")}; del args[i:i + 2]
if "--pages" in args:
    i = args.index("--pages"); pages_only = set(args[i + 1].split(",")); del args[i:i + 2]
if pages_only and (unknown := pages_only - set(SIGNED_OUT + SIGNED_IN + PLATFORM)):
    # Git Bash turns a leading /portal into a Windows path: without this the page would be skipped and the run would look clean.
    sys.exit(f"unknown pages: {', '.join(sorted(unknown))} (in Git Bash put MSYS_NO_PATHCONV=1 in front)")

if not os.path.exists(AXE):
    sys.exit("axe-core not installed: cd web && npm ci")
AXE_SOURCE = open(AXE, encoding="utf-8").read()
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


def open_page(page, path):
    page.goto(BASE + path.split("#")[0])
    page.wait_for_load_state("networkidle")
    if path == "/login#password":
        page.fill("#UserName", "someone@acme.test")
        page.click("#login-next")
        page.wait_for_selector("#Password")
    if path.endswith("#first"):
        link = page.locator("table a[href*='/portal/platform/tenants/']").first
        if link.count() == 0:
            return False
        link.click()
        # The network is still idle right after the click: wait for the details page itself, else the check measures an empty page.
        page.locator("main a[href$='/portal/platform/tenants'], .ant-layout-content a[href$='/portal/platform/tenants']").first.wait_for()
        page.locator(".ant-card-body, .ant-descriptions").first.wait_for()
        page.wait_for_load_state("networkidle")
    if path.endswith("#drawer"):
        # The user details drawer: at 375 px its tabs do not fit (BUG-147).
        page.locator("table tbody button.ant-btn-link").first.click()
        page.wait_for_selector(".ant-drawer .ant-tabs-nav")
    page.wait_for_timeout(400)
    return True


def axe(page, path, label):
    page.add_script_tag(content=AXE_SOURCE)
    result = page.evaluate("(tags) => axe.run(document, { runOnly: { type: 'tag', values: tags }, resultTypes: ['violations'] })", TAGS)
    for v in result["violations"]:
        targets = ", ".join(" ".join(n["target"]) for n in v["nodes"][:4])
        failures.append(f"{label} {path}: axe {v['id']} ({v['impact']}) x{len(v['nodes'])}: {targets}")


def keyboard(page, path, label):
    # antd animates outlines (transition: all .3s): read the settled style, not the first frame of the animation.
    page.add_style_tag(content="*, *::before, *::after { transition: none !important; animation: none !important; }")
    page.evaluate("() => { document.activeElement && document.activeElement.blur(); window.scrollTo(0, 0); }")
    seen = []
    for _ in range(25):
        page.keyboard.press("Tab")
        f = page.evaluate(FOCUS)
        if f["name"] == "body":
            break
        if f.get("hiddenMenu"):
            failures.append(f"{label} {path}: keyboard focus in the collapsed menu: {f['name']} (BUG-149)")
        elif not f["visible"]:
            failures.append(f"{label} {path}: keyboard focus on an invisible element {f['name']}")
        elif not f["indicated"]:
            failures.append(f"{label} {path}: no focus indicator on {f['name']}")
        if not f.get("parts") and len(seen) > 1 and seen[-1] == f["id"] and seen[-2] == f["id"]:
            failures.append(f"{label} {path}: keyboard focus stuck on {f['name']}")
            break
        seen.append(f["id"])
    if not seen:
        failures.append(f"{label} {path}: Tab reaches nothing")


def rtl(page, path, label):
    page.evaluate("() => document.documentElement.setAttribute('dir', 'rtl')")
    page.wait_for_timeout(200)
    m = page.evaluate(FITS)
    if m["scroll"]:
        failures.append(f"{label} {path}: in RTL the page scrolls sideways (width {m['width']})")


def visit(page, path, label, with_keyboard):
    global checked
    if pages_only and path not in pages_only:
        return
    if not open_page(page, path):
        return
    checked += 1
    axe(page, path, label)
    if with_keyboard:
        keyboard(page, path, label)
        rtl(page, path, label)


def keyboard_sign_in(page, label):
    """The sign-in itself with the keyboard only: type, Enter, type, Enter."""
    page.goto(BASE + "/login?fresh=true&ui_locales=en")
    page.wait_for_load_state("networkidle")
    page.focus("#UserName")
    page.keyboard.type("admin@acme.test")
    page.keyboard.press("Enter")
    page.wait_for_selector("#Password")
    # The browser applies autofocus at its first rendering, which on a busy machine comes after the field is in the page.
    try:
        page.wait_for_function("() => document.activeElement && document.activeElement.id === 'Password'", timeout=5000)
    except PlaywrightTimeout:
        pass
    focused = page.evaluate("() => document.activeElement && document.activeElement.id")
    if focused != "Password":
        failures.append(f"{label} /login: after the name step focus is on '{focused}', not on the password")
        page.focus("#Password")
    page.keyboard.type(env("BID_SEED_USER_PASSWORD"))
    page.keyboard.press("Enter")
    try:
        page.wait_for_url("**/portal/**", timeout=20000)
    except Exception:
        failures.append(f"{label} /login: keyboard-only sign-in did not reach the portal ({page.url})")


with sync_playwright() as p:
    browser = p.chromium.launch(args=["--host-resolver-rules=MAP id.blue.test 127.0.0.1"])
    operator = env("BID_SEED_DEV_OPERATOR")
    for width, height in SIZES:
        if only and (width, height) not in only:
            continue
        for scheme in SCHEMES:
            label = f"{width}x{height}-{scheme}"
            # Keyboard and RTL once per size (they do not depend on the colour scheme).
            with_keyboard = scheme == "light"
            ctx = browser.new_context(ignore_https_errors=True, bypass_csp=True, locale="en-US", color_scheme=scheme, viewport={"width": width, "height": height})
            page = ctx.new_page()
            for path in SIGNED_OUT:
                visit(page, path, label, with_keyboard)
            if with_keyboard:
                keyboard_sign_in(page, label)
                ok = "/portal/" in page.url
            else:
                ok = sign_in(page, "admin@acme.test")
            if ok:
                for path in SIGNED_IN:
                    visit(page, path, label, with_keyboard)
            else:
                failures.append(f"{label}: admin@acme.test could not sign in")
            ctx.close()
            if operator:
                ctx = browser.new_context(ignore_https_errors=True, bypass_csp=True, locale="en-US", color_scheme=scheme, viewport={"width": width, "height": height})
                page = ctx.new_page()
                if sign_in(page, operator):
                    for path in PLATFORM:
                        visit(page, path, label, with_keyboard)
                ctx.close()
    browser.close()

for f in failures:
    print("FAIL " + f)
print(f"A11Y: {checked} page views, {len(failures)} problems")
sys.exit(1 if failures else 0)

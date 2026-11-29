#!/usr/bin/env python3
"""Portal check against the dev stack, in a real browser through Caddy (docs/06 P7).

Signs in as the acme.test administrator, visits every portal page at 1366x768 and 375x812, and fails on horizontal
scrolling, CSP violations or console errors. Sets a branding for acme.test first and checks the sign-in page wears it.
Needs dev web and api running (scripts/dev-run.sh), portal built (cd web && npm run build).
Usage: python scripts/dev-portal-check.py [screenshot-dir]
Needs: pip install playwright && python -m playwright install chromium
"""
import base64
import os
import struct
import sys
import zlib

from playwright.sync_api import sync_playwright

BASE = "https://id.blue.test:54443"
SHOTS = sys.argv[1] if len(sys.argv) > 1 else None
PAGES = ["/portal/", "/portal/security", "/portal/admin/overview", "/portal/admin/users", "/portal/admin/groups", "/portal/admin/guests",
         "/portal/admin/apps", "/portal/admin/sign-ins", "/portal/admin/audit", "/portal/admin/reports", "/portal/admin/settings",
         "/portal/admin/organisation", "/portal/admin/access", "/portal/admin/federation", "/portal/admin/provisioning", "/portal/admin/enterprise-apps"]


def background_png(width=640, height=360):
    """A real PNG (a blue gradient) for the sign-in background: browsers decode it, unlike a header-only fake."""
    rows = b"".join(b"\x00" + b"".join(bytes((20, 60 + (y * 120 // height), 140 + (x * 100 // width))) for x in range(width)) for y in range(height))

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))


def env(name):
    for line in open(os.path.join(os.path.dirname(__file__), "..", "deploy", ".env.dev"), encoding="utf-8"):
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f"{name} missing in deploy/.env.dev")


failed = False


def check(ok, label):
    global failed
    print(("PASS " if ok else "FAIL ") + label)
    failed |= not ok


def sign_in(page):
    page.goto(BASE + "/login?fresh=true")
    page.fill("#UserName", "admin@acme.test")
    page.click("#login-next")
    page.fill("#Password", env("BID_SEED_USER_PASSWORD"))
    page.click("#login-submit")
    page.wait_for_url("**/portal/**", timeout=20000)


with sync_playwright() as p:
    browser = p.chromium.launch(args=["--host-resolver-rules=MAP id.blue.test 127.0.0.1"])
    for width, height in ((1366, 768), (375, 812)):
        ctx = browser.new_context(ignore_https_errors=True, locale="vi-VN", viewport={"width": width, "height": height})
        page = ctx.new_page()
        problems = []
        page.on("console", lambda m: problems.append(m.text) if m.type == "error" or "Content Security Policy" in m.text else None)
        sign_in(page)
        if width == 1366:
            status = page.evaluate("""async () => (await fetch('/admin/v1/branding', { method: 'PUT', headers: { 'Content-Type': 'application/json',
                'X-BlueID-CSRF': '1' }, body: JSON.stringify({ displayName: 'Acme Corp', accentColor: '#0b4f2a', signInMessage: 'Dùng tài khoản công ty.',
                termsUrl: 'https://acme.test/dieu-khoan', privacyUrl: 'https://acme.test/rieng-tu' }) })).status""")
            check(status == 200, "branding saved through the API")
            status = page.evaluate("""async (img) => (await fetch('/admin/v1/branding/background', { method: 'PUT', headers: { 'Content-Type': 'application/json',
                'X-BlueID-CSRF': '1' }, body: JSON.stringify({ image: img }) })).status""", base64.b64encode(background_png()).decode())
            check(status == 200, "a background picture saved through the API")
        for path in PAGES:
            page.goto(BASE + path)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(300)
            scroll = page.evaluate("document.documentElement.scrollWidth > document.documentElement.clientWidth + 1")
            check(not scroll, f"{path} has no horizontal scroll at {width}px")
            if SHOTS:
                name = path.strip("/").replace("/", "-") or "portal"
                page.screenshot(path=os.path.join(SHOTS, f"p7-{name}-{width}.png"), full_page=True)
        check(len(problems) == 0, f"no console errors or CSP violations at {width}px ({problems[:3]})")
        ctx.close()

    ctx = browser.new_context(ignore_https_errors=True, locale="vi-VN")
    page = ctx.new_page()
    page.goto(BASE + "/login?login_hint=" + "someone%40acme.test")
    check(page.locator("#brand-name").inner_text() == "Acme Corp", "the sign-in page of acme.test shows its name")
    check("Dùng tài khoản công ty." in page.locator("#brand-message").inner_text(), "and its message")
    check(page.locator("#brand-terms").get_attribute("href") == "https://acme.test/dieu-khoan"
          and page.locator("#brand-privacy").get_attribute("href") == "https://acme.test/rieng-tu", "and its terms and privacy links")
    bg = page.evaluate("getComputedStyle(document.body).backgroundImage")
    loaded = page.evaluate("""async () => { const r = await fetch(getComputedStyle(document.body).backgroundImage.slice(5, -2)); return r.ok; }""")
    check("/background" in bg and loaded, f"and its background picture ({bg[:80]})")
    if SHOTS:
        page.screenshot(path=os.path.join(SHOTS, "p7-branded-login.png"), full_page=True)
    page.goto(BASE + "/login")
    check(page.locator("#brand-name").inner_text() == "BlueID", "without a hint the page is BlueID's")
    ctx.close()
    browser.close()

sys.exit(1 if failed else 0)

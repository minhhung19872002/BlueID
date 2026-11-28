#!/usr/bin/env python3
"""Phase 6 guest check against the dev stack, in a real browser through Caddy (docs/06 P6).

The administrator of acme.test invites a new outside address from the portal (Guests page); the invitation mail is read
from Mailpit; a fresh browser opens the link, asks for a code, reads it from Mailpit, accepts and lands in the portal
as a guest. Checks no horizontal scroll and no CSP violation on the pages it visits.
Needs dev web and api running (scripts/dev-run.sh), portal built (cd web && npm run build).
Usage: python scripts/dev-guests-check.py [screenshot-dir]
Needs: pip install playwright && python -m playwright install chromium
"""
import json
import os
import re
import secrets
import sys
import time
import urllib.parse
import urllib.request

from playwright.sync_api import sync_playwright

BASE = "https://id.blue.test:54443"
MAILPIT = "http://127.0.0.1:54025"
SHOTS = sys.argv[1] if len(sys.argv) > 1 else None


def env(name):
    for line in open(os.path.join(os.path.dirname(__file__), "..", "deploy", ".env.dev"), encoding="utf-8"):
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f"{name} missing in deploy/.env.dev")


def mail_to(address, needle, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        q = urllib.parse.quote(f'to:"{address}"')
        found = json.loads(urllib.request.urlopen(f"{MAILPIT}/api/v1/search?query={q}", timeout=10).read())
        for m in found.get("messages", []):
            body = json.loads(urllib.request.urlopen(f"{MAILPIT}/api/v1/message/{m['ID']}", timeout=10).read())
            text = body.get("Text", "") + " " + body.get("Subject", "")
            if re.search(needle, text):
                return text
        time.sleep(0.5)
    raise SystemExit(f"no mail to {address} matching {needle}")


failed = False
violations = []


def check(ok, label):
    global failed
    print(("PASS " if ok else "FAIL ") + label)
    failed |= not ok


def no_scroll(page):
    return page.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth")


guest = f"guest.{secrets.token_hex(3)}@outside.example"
with sync_playwright() as p:
    browser = p.chromium.launch(args=["--host-resolver-rules=MAP id.blue.test 127.0.0.1"])
    for width in (1366, 375):
        ctx = browser.new_context(ignore_https_errors=True, locale="en-US", viewport={"width": width, "height": 800})
        page = ctx.new_page()
        page.on("console", lambda m: violations.append(m.text) if "Content Security Policy" in m.text else None)
        page.goto(BASE + "/login?fresh=true")
        page.fill("#UserName", "admin@acme.test")
        page.click("#login-next")
        page.fill("#Password", env("BID_SEED_USER_PASSWORD"))
        page.click("#login-submit")
        page.wait_for_url("**/portal/**", timeout=20000)
        page.goto(BASE + "/portal/admin/guests")
        page.wait_for_selector("#guest-email", timeout=20000)
        if width == 1366:
            page.fill("#guest-email", guest)
            page.fill("#guest-name", "Outside Partner")
            page.locator("form button[type=submit]").first.click()
            page.wait_for_selector("text=" + guest, timeout=20000)
        check(no_scroll(page), f"guests page has no horizontal scroll at {width}px")
        if SHOTS:
            page.screenshot(path=os.path.join(SHOTS, f"p6-guests-{width}.png"), full_page=True)
        ctx.close()

    link = re.search(r"https://\S+/invite\?token=[A-Za-z0-9_-]+", mail_to(guest, r"/invite\?token=")).group(0)
    ctx = browser.new_context(ignore_https_errors=True, locale="en-US", viewport={"width": 375, "height": 800})
    page = ctx.new_page()
    page.on("console", lambda m: violations.append(m.text) if "Content Security Policy" in m.text else None)
    page.goto(link + "&ui_locales=en")
    page.click("#invite-send-code")
    code = re.search(r"\b(\d{6})\b", mail_to(guest, r"\b\d{6}\b")).group(1)
    page.fill("#Code", code)
    if SHOTS:
        page.screenshot(path=os.path.join(SHOTS, "p6-invite-code-375.png"), full_page=True)
    check(no_scroll(page), "invitation page has no horizontal scroll at 375px")
    page.click("#invite-verify")
    page.wait_for_url("**/portal/**", timeout=20000)
    check("/portal/" in page.url, "the guest lands in the portal after accepting with a code")
    ctx.close()
    browser.close()

check(len(violations) == 0, f"no CSP violations ({len(violations)})")
sys.exit(1 if failed else 0)

#!/usr/bin/env python3
"""Phase 5 end-to-end check against the dev stack (docs/06 P5-01 in a real browser, through Caddy and TLS).

A new person of the seeded tenant acme.test signs in to the sample product (https://sample.blue.test:54443) through
BlueID; the tenant administrator (admin@acme.test, seeded with BID_SEED_USER_PASSWORD) disables them through /admin/v1; the sample product must end its local session within 5 seconds (security event pushed
by BlueID.Web, received by BlueID.AspNetCore in the sample). Needs dev web, api and sample running (scripts/dev-run.sh).
Usage: python scripts/dev-events-check.py [screenshot-dir]
Needs: pip install playwright && python -m playwright install chromium
"""
import http.cookiejar
import json
import os
import re
import secrets
import sys
import time
import urllib.parse
import urllib.request

from playwright.sync_api import sync_playwright

WEB = "http://localhost:5090"
API = "http://localhost:5091"
SAMPLE = "https://sample.blue.test:54443"
SHOTS = sys.argv[1] if len(sys.argv) > 1 else None


def env(name):
    for line in open(os.path.join(os.path.dirname(__file__), "..", "deploy", ".env.dev"), encoding="utf-8"):
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f"{name} missing in deploy/.env.dev")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def admin_session():
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), NoRedirect())

    def post(url, fields):
        try:
            return op.open(urllib.request.Request(url, data=urllib.parse.urlencode(fields).encode(), method="POST"), timeout=20).read().decode()
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303):
                return ""
            raise

    tok = lambda html: re.search(r'name="__RequestVerificationToken" type="hidden" value="([^"]+)"', html).group(1)
    user, password = "admin@acme.test", env("BID_SEED_USER_PASSWORD")
    html = op.open(WEB + "/login?ui_locales=en", timeout=20).read().decode()
    html = post(WEB + "/login?handler=Name&ui_locales=en", {"UserName": user, "__RequestVerificationToken": tok(html)})
    post(WEB + "/login?handler=Password&ui_locales=en", {"UserName": user, "Password": password, "__RequestVerificationToken": tok(html)})
    return op


def api(op, path, body=None):
    req = urllib.request.Request(API + path, method="POST" if body is not None else "GET", data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "X-BlueID-CSRF": "1"})
    try:
        r = op.open(req, timeout=20)
        return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


admin = admin_session()
local = "evcheck." + secrets.token_hex(3)
password = "Kx9-" + secrets.token_urlsafe(12)
status, created = api(admin, "/admin/v1/users", {
    "userPrincipalName": f"{local}@acme.test", "displayName": "Event Check", "password": password, "mustChangePassword": False,
})
if status not in (200, 201):
    raise SystemExit(f"create user: {status} {created}")
user_id = created["data"]["id"]
upn = created["data"]["userPrincipalName"]
print(f"created {upn}")

failed = False
with sync_playwright() as p:
    browser = p.chromium.launch(args=["--host-resolver-rules=MAP id.blue.test 127.0.0.1, MAP sample.blue.test 127.0.0.1"])
    page = browser.new_context(ignore_https_errors=True, locale="en-US").new_page()
    page.goto(SAMPLE + "/signin")
    page.fill("#UserName", upn)
    page.click("#login-next")
    page.fill("#Password", password)
    page.click("#login-submit")
    page.wait_for_url(SAMPLE + "/", timeout=20000)
    signed_in = page.locator("#sub").inner_text() == user_id
    print(("PASS" if signed_in else "FAIL") + " signed in to the sample product")
    failed |= not signed_in
    if SHOTS:
        page.screenshot(path=os.path.join(SHOTS, "p5-sample-signed-in.png"))

    start = time.monotonic()
    status, _ = api(admin, f"/admin/v1/users/{user_id}/disable", {"reason": "dev-events-check"})
    if status not in (200, 204):
        raise SystemExit(f"disable: {status}")
    ended = None
    while time.monotonic() - start < 10:
        page.goto(SAMPLE + "/")
        if page.locator("#signin").count() == 1:
            ended = time.monotonic() - start
            break
        time.sleep(0.2)
    ok = ended is not None and ended < 5
    print(("PASS" if ok else "FAIL") + f" sample session ended after disabling: {ended if ended is None else round(ended, 2)} s (limit 5 s)")
    failed |= not ok
    if SHOTS:
        page.screenshot(path=os.path.join(SHOTS, "p5-sample-signed-out.png"))
    browser.close()

sys.exit(1 if failed else 0)

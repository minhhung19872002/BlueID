#!/usr/bin/env python3
"""R6 of BlueMail / BUG-122, in a real browser (Chromium): an authorization request with response_mode=query, signed in through
BlueID's own sign-in form, must come back to the application's registered redirect URI with a code. Chrome applies the sign-in page's
CSP form-action to every redirect after the form is sent; before contract 1.19 the last hop (/connect/authorize → redirect URI) was
blocked and the browser stayed on BlueID.

The application side need not run: the check records the browser's request to the redirect URI (a blocked form redirect never makes
one; Playwright cannot answer requests that come from a 302, so a refused connection there is expected and fine).
Needs the dev web running (scripts/dev-run.sh web), the product application `bluedrive` (deploy/dev/products) and the sample tenants.
Usage: python scripts/dev-query-mode-check.py [base-url, default https://id.blue.test:54443] [shot-dir]
Needs: pip install playwright && python -m playwright install chromium
"""
import base64
import hashlib
import os
import secrets
import sys
import urllib.parse

from playwright.sync_api import sync_playwright

BASE = (sys.argv[1] if len(sys.argv) > 1 else "https://id.blue.test:54443").rstrip("/")
SHOTS = sys.argv[2] if len(sys.argv) > 2 else None
CLIENT = "bluedrive"
REDIRECT = "http://localhost:5200/signin-oidc"
RESOURCE = "https://api.drive.blue.test"


def env(name):
    for line in open(os.path.join(os.path.dirname(__file__), "..", "deploy", ".env.dev"), encoding="utf-8"):
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f"{name} missing in deploy/.env.dev")


verifier = secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
state = secrets.token_urlsafe(12)
query = urllib.parse.urlencode({
    "client_id": CLIENT, "response_type": "code", "response_mode": "query", "redirect_uri": REDIRECT, "scope": "openid drive.read",
    "resource": RESOURCE, "state": state, "nonce": secrets.token_urlsafe(12), "code_challenge": challenge, "code_challenge_method": "S256",
    "prompt": "login", "ui_locales": "en",
})

arrived = []
violations = []
with sync_playwright() as p:
    browser = p.chromium.launch(args=["--host-resolver-rules=MAP id.blue.test 127.0.0.1"])
    ctx = browser.new_context(ignore_https_errors=True, locale="en-US")
    page = ctx.new_page()
    page.on("console", lambda m: violations.append(m.text) if "Content Security Policy" in m.text or "form-action" in m.text else None)

    page.on("request", lambda r: arrived.append(r.url) if r.url.startswith(REDIRECT) else None)
    page.goto(BASE + "/connect/authorize?" + query)
    page.wait_for_selector("#UserName", timeout=20000)
    page.fill("#UserName", "admin@acme.test")
    page.click("#login-next")
    page.fill("#Password", env("BID_SEED_USER_PASSWORD"))
    page.click("#login-submit")
    for _ in range(40):
        if arrived:
            break
        page.wait_for_timeout(500)
    final = page.url
    if SHOTS:
        page.screenshot(path=os.path.join(SHOTS, "r6-query-mode.png"), full_page=True)
    browser.close()

ok = bool(arrived) and "code=" in arrived[0] and f"state={urllib.parse.quote(state)}" in arrived[0]
print(("PASS " if ok else "FAIL ") + "response_mode=query returns to the redirect URI with a code after the sign-in form" +
      ("" if ok else f" (arrived: {arrived[:1]}, console: {violations[:2]}, at: {final})"))
print("QUERY MODE CHECK: " + ("PASS" if ok else "FAIL"))
sys.exit(0 if ok else 1)

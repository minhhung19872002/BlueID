#!/usr/bin/env python3
"""Passkeys in a real browser: Chrome's virtual WebAuthn authenticator (DevTools protocol) through Playwright.

PROMPT 1/6.1: the server side of WebAuthn is BlueID's own code, so it is checked against a browser BlueID did not write.
Against the dev stack through Caddy (https://id.blue.test:54443; start `scripts/dev-run.sh web` and `... api`, portal
built): a test user adds a passkey in the portal, signs out, signs in with the passkey alone (no name, no password),
then uses it as the second factor after the password; the notice mail arrives in Mailpit; the passkey is removed again
so the script can be rerun. Screenshots of the security page (1366x768, 375x812) go to the scratch directory given.

Usage: python scripts/dev-webauthn-check.py [screenshot-dir]
Needs: pip install playwright && python -m playwright install chromium
"""
import json
import os
import ssl
import sys
import time
import urllib.parse
import urllib.request

from playwright.sync_api import sync_playwright

BASE = "https://id.blue.test:54443"
MAILPIT = "http://127.0.0.1:54025"
ADMIN, PASSWORD = "admin@bluemail.test", os.environ.get("BID_SEED_USER_PASSWORD", "Sample-User-Pass-2026")
USER = "passkey.check@bluemail.test"
USER_PASSWORD = "Lantern-Orchid-Seventy-26"
SHOTS = sys.argv[1] if len(sys.argv) > 1 else None
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + (f" ({detail})" if detail and not ok else ""))


def api(page, method, path, body=None):
    return page.evaluate(
        """async ([method, path, body]) => {
            const r = await fetch(path, { method, credentials: "same-origin",
                headers: { "Accept": "application/json", "Content-Type": "application/json", "X-BlueID-CSRF": "1" },
                body: body === null ? undefined : JSON.stringify(body) });
            return { status: r.status, body: await r.json().catch(() => null) };
        }""",
        [method, path, body],
    )


def password_sign_in(page, upn, password):
    page.goto(BASE + "/login?ui_locales=en&fresh=true")
    page.fill("#UserName", upn)
    page.click("#login-next")
    page.fill("#Password", password)
    page.click("#login-submit")


def sign_out(page):
    page.goto(BASE + "/logout?ui_locales=en")
    if page.locator("form button[type=submit]").count():
        page.click("form button[type=submit]")
        # The confirmed sign-out ends on BlueID's signed-out page (BUG-119), not on /login.
        page.wait_for_selector("#signed-out")


def mailpit_has(subject, to):
    try:
        with urllib.request.urlopen(MAILPIT + "/api/v1/search?query=" + urllib.parse.quote(f'to:"{to}" subject:"{subject}"')) as r:
            return json.load(r).get("messages_count", 0) > 0
    except OSError:
        return False


with sync_playwright() as p:
    browser = p.chromium.launch(args=["--host-resolver-rules=MAP id.blue.test 127.0.0.1"])
    context = browser.new_context(ignore_https_errors=True, viewport={"width": 1366, "height": 768}, locale="en-GB")
    page = context.new_page()
    cdp = context.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    auth = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True,
        "isUserVerified": True, "automaticPresenceSimulation": True}})["authenticatorId"]

    # A user of its own (created once by the tenant administrator).
    password_sign_in(page, ADMIN, PASSWORD)
    page.wait_for_url("**/portal/**")
    created = api(page, "POST", "/admin/v1/users", {"userPrincipalName": USER, "displayName": "Passkey Check", "password": USER_PASSWORD, "mustChangePassword": False})
    check("test user exists", created["status"] in (201, 409), json.dumps(created))
    sign_out(page)

    # 1. Add a passkey in the portal.
    password_sign_in(page, USER, USER_PASSWORD)
    page.wait_for_url("**/portal/**")
    page.goto(BASE + "/portal/security")
    page.get_by_role("button", name="Add a passkey").click()
    page.get_by_text("I have saved them").or_(page.get_by_text("Sign-in method added.")).first.wait_for(timeout=15000)
    if page.get_by_role("button", name="I have saved them").count():
        if SHOTS:
            page.screenshot(path=os.path.join(SHOTS, "security-codes-1366.png"))
        page.get_by_role("button", name="I have saved them").click()
    creds = cdp.send("WebAuthn.getCredentials", {"authenticatorId": auth})["credentials"]
    check("virtual authenticator holds one discoverable credential", len(creds) == 1 and creds[0]["isResidentCredential"], json.dumps(creds)[:200])
    info = api(page, "GET", "/me/v1/security")
    methods = info["body"]["data"]["methods"]
    check("portal lists the passkey", any(m["type"] == "webauthn" and m["isPasskey"] for m in methods), json.dumps(methods))
    if SHOTS:
        page.wait_for_timeout(500)
        page.screenshot(path=os.path.join(SHOTS, "security-1366.png"), full_page=True)
        page.set_viewport_size({"width": 375, "height": 812})
        page.wait_for_timeout(500)
        wide = page.evaluate("document.documentElement.scrollWidth > window.innerWidth")
        check("security page has no horizontal scroll at 375px", not wide)
        page.screenshot(path=os.path.join(SHOTS, "security-375.png"), full_page=True)
        page.set_viewport_size({"width": 1366, "height": 768})
    sign_out(page)

    # 2. Passwordless: the passkey alone.
    page.goto(BASE + "/login?ui_locales=en")
    page.click("#login-passkey")
    page.wait_for_url("**/portal/**", timeout=15000)
    sessions = api(page, "GET", "/me/v1/sessions")["body"]["data"]
    current = next(s for s in sessions if s["current"])
    check("passkey sign-in without name or password", sorted(current["amr"]) == ["hwk", "mfa", "user"], json.dumps(current))
    after = cdp.send("WebAuthn.getCredentials", {"authenticatorId": auth})["credentials"][0]["signCount"]
    check("signature counter moved", after >= 1, str(after))
    sign_out(page)

    # 3. Second factor after the password.
    password_sign_in(page, USER, USER_PASSWORD)
    page.wait_for_url("**/login/mfa**")
    if SHOTS:
        page.screenshot(path=os.path.join(SHOTS, "mfa-1366.png"))
    page.click("#mfa-passkey")
    page.wait_for_url("**/portal/**", timeout=15000)
    sessions = api(page, "GET", "/me/v1/sessions")["body"]["data"]
    current = next(s for s in sessions if s["current"])
    check("password + passkey", "pwd" in current["amr"] and "hwk" in current["amr"] and "mfa" in current["amr"], json.dumps(current))

    # 4. Mail went out through SMTP (Mailpit).
    deadline = time.time() + 15
    while time.time() < deadline and not mailpit_has("A sign-in method was added", USER):
        time.sleep(1)
    check("notice mail delivered over SMTP", mailpit_has("A sign-in method was added", USER))

    # Clean up: remove the passkey (fresh session), so the script can run again.
    for m in api(page, "GET", "/me/v1/security")["body"]["data"]["methods"]:
        r = api(page, "DELETE", f"/me/v1/security/methods/{m['id']}")
        check(f"removed {m['type']}", r["status"] == 200, json.dumps(r))
    browser.close()

print("WEBAUTHN CHECK:", "PASS" if all(results) else "FAIL", f"{sum(results)}/{len(results)}")
sys.exit(0 if all(results) else 1)

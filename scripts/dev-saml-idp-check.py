#!/usr/bin/env python3
"""Phase 11 check: BlueID as SAML 2.0 IdP for a real third-party SP — the reference Keycloak (realm doitac) brokering to BlueID.

Registers Keycloak's broker endpoint as a SAML application of acme.test (assignment required, admin@acme.test assigned),
configures a SAML identity provider "blueid" in Keycloak through its admin API (BlueID metadata: SSO URL and signing
certificate, signatures required), then in Chromium opens Keycloak's account console, picks "BlueID", signs in at BlueID
and must land back in Keycloak signed in as admin@acme.test. An unassigned person is refused at BlueID.
Keycloak is reached over https through Caddy (as a POST-binding SP it needs its Secure session cookies, BUG-037).
Needs dev web and api running, Keycloak up. Usage: python scripts/dev-saml-idp-check.py [shot-dir]
"""
import json
import os
import re
import sys
import urllib.parse
import urllib.request

from playwright.sync_api import sync_playwright

BASE = "https://id.blue.test:54443"
KC = "https://idp.doitac.test:54443"
KC_LOCAL = "http://127.0.0.1:54080"
SP_ENTITY = KC + "/realms/doitac"
ACS = KC + "/realms/doitac/broker/blueid/endpoint"
SHOTS = sys.argv[1] if len(sys.argv) > 1 else None
ARGS = ["--host-resolver-rules=MAP id.blue.test 127.0.0.1, MAP idp.doitac.test 127.0.0.1"]


def env(name, default=None):
    for line in open(os.path.join(os.path.dirname(__file__), "..", "deploy", ".env.dev"), encoding="utf-8"):
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip()
    if default is not None:
        return default
    raise SystemExit(f"{name} missing in deploy/.env.dev")


sys.stdout.reconfigure(encoding="utf-8")
failed = False


def check(ok, label):
    global failed
    print(("PASS " if ok else "FAIL ") + label, flush=True)
    failed |= not ok


def api(page, method, path, body=None):
    r = page.evaluate("""async ([m, p, b]) => {
        const res = await fetch(p, { method: m, headers: { "X-BlueID-CSRF": "1", "Content-Type": "application/json" }, body: b });
        return [res.status, await res.text()];
    }""", [method, path, json.dumps(body) if body is not None else None])
    return r[0], (json.loads(r[1]) if r[1] else None)


def kc(method, path, token, body=None):
    req = urllib.request.Request(KC_LOCAL + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def blueid_login(page, upn):
    page.fill("#UserName", upn)
    page.click("#login-next")
    page.fill("#Password", env("BID_SEED_USER_PASSWORD"))
    page.click("#login-submit")


with sync_playwright() as p:
    browser = p.chromium.launch(args=ARGS)
    admin = browser.new_context(ignore_https_errors=True, locale="en-US").new_page()
    admin.goto(BASE + "/login?fresh=true")
    blueid_login(admin, "admin@acme.test")
    admin.wait_for_url("**/portal/**", timeout=20000)

    # The SAML application in BlueID (fresh each run).
    s, setup = api(admin, "GET", "/admin/v1/enterprise-apps")
    for a in setup["data"]["saml"]:
        if a["entityId"] == SP_ENTITY:
            api(admin, "DELETE", f"/admin/v1/enterprise-apps/saml/{a['id']}")
    s, app = api(admin, "POST", "/admin/v1/enterprise-apps/saml", {
        "name": "Keycloak doitac", "entityId": SP_ENTITY, "acsUrl": ACS, "assignmentRequired": True, "enabled": True,
        "attributes": [{"name": "email", "value": "email"}, {"name": "firstName", "value": "givenName"}, {"name": "lastName", "value": "familyName"}]})
    check(s == 200, f"register Keycloak as a SAML application ({s})")
    app_id = app["data"]["id"]
    s, me = api(admin, "GET", "/me/v1")
    s, _ = api(admin, "POST", f"/admin/v1/enterprise-apps/{app_id}/assignments", {"userId": me["data"]["user"]["id"]})
    check(s == 200, "assign admin@acme.test")
    idp = setup["data"]["idp"]
    metadata = admin.evaluate("async (u) => await (await fetch(u)).text()", idp["metadataUrl"].replace(BASE, ""))
    cert = re.search(r"<ds:X509Certificate>([^<]+)</ds:X509Certificate>", metadata).group(1)

    # Keycloak: a SAML identity provider pointing at BlueID.
    form = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli", "username": env("BID_KEYCLOAK_ADMIN", "admin"),
                                   "password": env("BID_KEYCLOAK_ADMIN_PASSWORD")}).encode()
    token = json.loads(urllib.request.urlopen(KC_LOCAL + "/realms/master/protocol/openid-connect/token", data=form, timeout=15).read())["access_token"]
    kc("DELETE", "/admin/realms/doitac/identity-provider/instances/blueid", token)
    s, text = kc("POST", "/admin/realms/doitac/identity-provider/instances", token, {
        "alias": "blueid", "displayName": "BlueID", "providerId": "saml", "enabled": True, "trustEmail": True, "storeToken": False,
        "config": {"singleSignOnServiceUrl": idp["ssoUrl"], "idpEntityId": idp["entityId"], "entityId": SP_ENTITY,
                   "postBindingResponse": "true", "postBindingAuthnRequest": "false", "wantAuthnRequestsSigned": "false",
                   "validateSignature": "true", "signingCertificate": cert, "wantAssertionsSigned": "true",
                   "nameIDPolicyFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress", "principalType": "SUBJECT", "syncMode": "IMPORT"}})
    check(s == 201, f"Keycloak identity provider 'blueid' with BlueID's metadata ({s} {text[:120]})")
    for attr, field in (("email", "email"), ("firstName", "firstName"), ("lastName", "lastName")):
        kc("POST", "/admin/realms/doitac/identity-provider/instances/blueid/mappers", token, {
            "name": attr, "identityProviderAlias": "blueid", "identityProviderMapper": "saml-user-attribute-idp-mapper",
            "config": {"attribute.name": attr, "user.attribute": field, "syncMode": "INHERIT"}})
    # Earlier runs: the brokered Keycloak user goes, so the first-login path runs every time.
    s, users = kc("GET", "/admin/realms/doitac/users?email=admin@acme.test&exact=true", token)
    for u in json.loads(users) if s == 200 else []:
        kc("DELETE", f"/admin/realms/doitac/users/{u['id']}", token)

    def broker(upn, expect_ok, label):
        ctx = browser.new_context(ignore_https_errors=True, locale="en-US")
        page = ctx.new_page()
        page.goto(KC + "/realms/doitac/account")
        page.click("#social-blueid", timeout=20000)
        page.wait_for_url(BASE + "/login**", timeout=20000)
        blueid_login(page, upn)
        if expect_ok:
            page.wait_for_url(KC + "/realms/doitac/**", timeout=30000)
            # First broker login may ask to review the profile.
            if page.locator("#kc-update-profile-form, form#kc-register-form").count() > 0:
                page.locator("input[type=submit], button[type=submit]").first.click()
            try:
                page.wait_for_url(KC + "/realms/doitac/account**", timeout=30000)
            except Exception:
                if SHOTS:
                    page.screenshot(path=os.path.join(SHOTS, "p11-stuck.png"))
                print("STUCK at", page.url, page.inner_text("body")[:400].replace(chr(10), " | "))
                raise
            page.wait_for_load_state("networkidle")
            if SHOTS:
                page.screenshot(path=os.path.join(SHOTS, "p11-keycloak-account.png"))
            s2, found = kc("GET", "/admin/realms/doitac/users?email=" + urllib.parse.quote(upn) + "&exact=true", token)
            user = json.loads(found)[0] if s2 == 200 and json.loads(found) else None
            check(user is not None and user.get("firstName") is not None, f"{label}: signed in to Keycloak through BlueID as {upn} "
                                                                           f"(Keycloak user {user and user.get('username')}, {user and user.get('firstName')})")
        else:
            page.wait_for_url(BASE + "/oauth-error**", timeout=30000)
            check("saml_not_assigned" in page.url, f"{label}: {upn} refused at BlueID ({page.url.split('?')[-1]})")
        ctx.close()

    broker("admin@acme.test", True, "assigned")
    # acme.test also holds the 10 000 doitac.test people of scripts/dev-connect-check.py: ask for acme.test names only.
    s, users = api(admin, "GET", "/admin/v1/users?top=10&filter=" + urllib.parse.quote('userPrincipalName co "@acme.test" and accountEnabled eq true'))
    other = next(u["userPrincipalName"] for u in users["data"]["items"]
                 if u["userPrincipalName"].endswith("@acme.test") and u["userPrincipalName"] != "admin@acme.test" and u["accountEnabled"])
    broker(other, False, "unassigned")

    kc("DELETE", "/admin/realms/doitac/identity-provider/instances/blueid", token)
    api(admin, "DELETE", f"/admin/v1/enterprise-apps/saml/{app_id}")
    browser.close()

sys.exit(1 if failed else 0)

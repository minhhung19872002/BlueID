#!/usr/bin/env python3
"""Phase 9 federation check against the dev stack and the reference Keycloak (realm doitac), in a real browser (docs/06 P9).

The administrator of acme.test adds the domain doitac.test (marked verified straight in the dev database: dev has no DNS),
imports Keycloak's SAML metadata as a just-in-time provider and sends the domain to it; an.nguyen@doitac.test types the
name on /login, is sent to Keycloak (home realm discovery), signs in there and lands in the BlueID portal. Then the domain
is switched to an OIDC provider (Keycloak client "blueid", PKCE) and maria.garcia@doitac.test, who exists in BlueID, signs
in the same way and is linked. Finally the domain is handed back to passwords and the providers are deleted.
Needs dev web and api running (scripts/dev-run.sh), portal built, Keycloak up (docker compose -p blueid-dev ... up -d keycloak).
Usage: python scripts/dev-federation-check.py [screenshot-dir]
Needs: pip install playwright && python -m playwright install chromium
"""
import json
import os
import secrets
import subprocess
import sys
import urllib.request

from playwright.sync_api import sync_playwright

BASE = "https://id.blue.test:54443"
KC = "http://idp.doitac.test:54080"
KC_LOCAL = "http://127.0.0.1:54080"
SHOTS = sys.argv[1] if len(sys.argv) > 1 else None
RULES = "--host-resolver-rules=MAP id.blue.test 127.0.0.1, MAP idp.doitac.test 127.0.0.1"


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


def psql(sql):
    out = subprocess.run(["docker", "exec", "blueid-dev-postgres-1", "psql", "-U", env("BID_DB_USER"), "-d", env("BID_DB_NAME"), "-tAc", sql],
                         capture_output=True, text=True, env={**os.environ, "MSYS_NO_PATHCONV": "1"}, check=True)
    return out.stdout.strip()


def api(page, method, path, body=None):
    # In-page fetch: Playwright's own request client does not use Chromium's host resolver rules.
    r = page.evaluate("""async ([m, p, b]) => {
        const res = await fetch(p, { method: m, headers: { "X-BlueID-CSRF": "1", "Content-Type": "application/json" }, body: b });
        return [res.status, await res.text()];
    }""", [method, path, json.dumps(body) if body is not None else None])
    return r[0], (json.loads(r[1]) if r[1] else None)


def blueid_login(page, upn, password):
    page.goto(BASE + "/login?fresh=true")
    page.fill("#UserName", upn)
    page.click("#login-next")
    if password:
        page.fill("#Password", password)
        page.click("#login-submit")
    page.wait_for_url("**/portal/**", timeout=20000)


def federated_login(browser, upn, label):
    ctx = browser.new_context(ignore_https_errors=True, locale="en-US", viewport={"width": 1366, "height": 800})
    page = ctx.new_page()
    page.goto(BASE + "/login?fresh=true")
    page.fill("#UserName", upn)
    page.click("#login-next")
    page.wait_for_url(KC + "/realms/doitac/**", timeout=20000)
    check(True, f"{label}: home realm discovery sent {upn} to Keycloak")
    if SHOTS:
        page.screenshot(path=os.path.join(SHOTS, f"p9-{label}-keycloak.png"))
    if page.locator("#username").is_editable():
        page.fill("#username", upn.split("@")[0])
    page.fill("#password", "Doitac-Dev-Pass-1")
    page.click("#kc-login")
    page.wait_for_url(BASE + "/portal/**", timeout=20000)
    page.wait_for_selector(".ant-layout", timeout=20000)
    s, me = api(page, "GET", "/me/v1")
    check(s == 200 and me["data"]["user"]["userPrincipalName"] == upn, f"{label}: signed in to BlueID as {upn}")
    if SHOTS:
        page.screenshot(path=os.path.join(SHOTS, f"p9-{label}-portal.png"))
    ctx.close()


with sync_playwright() as p:
    browser = p.chromium.launch(args=[RULES])
    admin_ctx = browser.new_context(ignore_https_errors=True, locale="en-US")
    admin = admin_ctx.new_page()
    blueid_login(admin, "admin@acme.test", env("BID_SEED_USER_PASSWORD"))

    # Domain doitac.test in acme, verified (dev shortcut for the DNS TXT check).
    s, domains = api(admin, "GET", "/admin/v1/domains")
    domain = next((d for d in domains["data"] if d["name"] == "doitac.test"), None)
    if domain is None:
        s, added = api(admin, "POST", "/admin/v1/domains", {"domain": "doitac.test"})
        check(s == 200, f"add domain doitac.test ({s})")
        domain = added["data"]
    psql(f"UPDATE tenant.domains SET verified_at = now() WHERE id = '{domain['id']}' AND verified_at IS NULL")
    # doitac.test is a partner's domain for sign-in only: its mail lives with the partner (contract 1.21, D53).
    api(admin, "PATCH", f"/admin/v1/domains/{domain['id']}", {"supportedServices": []})

    # Leftovers of an earlier run.
    s, fed = api(admin, "GET", "/admin/v1/federation")
    api(admin, "PUT", f"/admin/v1/federation/domains/{domain['id']}", {"providerId": None})
    for old in fed["data"]["providers"]:
        if old["name"].startswith("Doitac "):
            api(admin, "DELETE", f"/admin/v1/federation/providers/{old['id']}")
    sp = fed["data"]["serviceProvider"]
    check(sp["samlEntityId"] == BASE + "/federation/saml/metadata" and sp["oidcRedirectUri"] == BASE + "/federation/oidc/callback",
          "service provider details match the Keycloak clients")

    # SAML, just in time.
    # Keycloak takes its host name from the request (BUG-037): ask as idp.doitac.test.
    metadata = urllib.request.urlopen(urllib.request.Request(KC_LOCAL + "/realms/doitac/protocol/saml/descriptor",
                                                             headers={"Host": "idp.doitac.test:54080"}), timeout=10).read().decode()
    s, saml = api(admin, "POST", "/admin/v1/federation/providers", {
        "name": "Doitac SAML", "type": "saml", "jitProvisioning": True, "trustMfa": False, "enabled": True, "metadataXml": metadata,
        "mapping": {"givenName": "givenName", "familyName": "surname"}})
    check(s == 200 and saml["data"]["entityId"] == KC + "/realms/doitac", f"import Keycloak SAML metadata ({s})")
    s, _ = api(admin, "PUT", f"/admin/v1/federation/domains/{domain['id']}", {"providerId": saml["data"]["id"]})
    check(s == 200, "send doitac.test to the SAML provider")
    psql("DELETE FROM federation.identities WHERE user_id IN (SELECT id FROM directory.users WHERE user_principal_name = 'an.nguyen@doitac.test')")
    federated_login(browser, "an.nguyen@doitac.test", "saml")
    row = psql("SELECT source FROM directory.users WHERE user_principal_name = 'an.nguyen@doitac.test' AND deleted_at IS NULL")
    linked = psql("SELECT count(*) FROM federation.identities f JOIN directory.users u ON u.id = f.user_id "
                  "WHERE u.user_principal_name = 'an.nguyen@doitac.test' AND f.deleted_at IS NULL")
    # Created just in time, or linked when someone of that name already existed (e.g. synced by scripts/dev-connect-check.py).
    check(linked == "1" and row in ("JIT", "LOCAL", "LDAP_SYNC", "SCIM"), f"an.nguyen is in BlueID and linked to the Keycloak subject ({row})")

    # OIDC, existing person linked (no JIT).
    s, oidc = api(admin, "POST", "/admin/v1/federation/providers", {
        "name": "Doitac OIDC", "type": "oidc", "jitProvisioning": False, "trustMfa": False, "enabled": True,
        "authority": KC + "/realms/doitac", "clientId": "blueid", "clientSecret": "keycloak-blueid-dev-secret"})
    check(s == 200, f"add Keycloak OIDC provider ({s})")
    if psql("SELECT count(*) FROM directory.users WHERE user_principal_name = 'maria.garcia@doitac.test' AND deleted_at IS NULL") == "0":
        s, _ = api(admin, "POST", "/admin/v1/users", {"userPrincipalName": "maria.garcia@doitac.test", "displayName": "María García",
                                                         "password": secrets.token_urlsafe(18) + "-Qx7", "mustChangePassword": False})
        check(s in (200, 201), f"create maria.garcia in BlueID ({s})")
    psql("DELETE FROM federation.identities WHERE user_id IN (SELECT id FROM directory.users WHERE user_principal_name = 'maria.garcia@doitac.test')")
    s, _ = api(admin, "PUT", f"/admin/v1/federation/domains/{domain['id']}", {"providerId": oidc["data"]["id"]})
    check(s == 200, "send doitac.test to the OIDC provider")
    federated_login(browser, "maria.garcia@doitac.test", "oidc")
    linked = psql("SELECT count(*) FROM federation.identities f JOIN directory.users u ON u.id = f.user_id "
                  "WHERE u.user_principal_name = 'maria.garcia@doitac.test' AND f.deleted_at IS NULL")
    check(linked == "1", "maria.garcia linked to her Keycloak subject")

    # Back to passwords.
    api(admin, "PUT", f"/admin/v1/federation/domains/{domain['id']}", {"providerId": None})
    for prov in (saml, oidc):
        s, _ = api(admin, "DELETE", f"/admin/v1/federation/providers/{prov['data']['id']}")
        check(s == 200, f"delete provider {prov['data']['name']}")
    browser.close()

sys.exit(1 if failed else 0)

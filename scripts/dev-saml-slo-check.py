#!/usr/bin/env python3
"""Contract 1.21 check (docs/00 D51) against the reference Keycloak (realm doitac), in a real browser: SAML single logout both ways,
signed AuthnRequests, encrypted assertions.

Part A — BlueID as SP: Keycloak's SAML client for BlueID is switched to "client signature required" and "encrypt assertions" with
BlueID's SP certificate and front-channel logout to /federation/saml/slo; its IdP metadata is imported (SLO address and
WantAuthnRequestsSigned come from it). an.nguyen@doitac.test signs in through Keycloak (signed request out, encrypted assertion
back), then signs out of BlueID: the browser walks to Keycloak and back, and the Keycloak session is gone. Signed in again, the
person signs out at Keycloak: Keycloak's LogoutRequest ends the BlueID session.
Part B — BlueID as IdP: Keycloak brokers to BlueID (identity provider "blueid") with signed requests, encrypted assertions and
SLO; BlueID registers Keycloak from its broker SP metadata. admin@acme.test signs in to Keycloak through BlueID, signs out of
BlueID (Keycloak's brokered session ends), signs in again and signs out at Keycloak (the BlueID session ends).
Keycloak's settings are put back at the end. Needs dev web and api running, Keycloak up, the hosts line of README (or the
resolver rules below). Usage: python scripts/dev-saml-slo-check.py [shot-dir]
"""
import json
import os
import subprocess
import sys
import urllib.parse
import urllib.request

from playwright.sync_api import sync_playwright

BASE = "https://id.blue.test:54443"
KC_HTTP = "http://idp.doitac.test:54080"   # Part A: the IdP BlueID federates with (as scripts/dev-federation-check.py)
KC = "https://idp.doitac.test:54443"       # Part B: the broker SP (Secure cookies, BUG-037)
KC_LOCAL = "http://127.0.0.1:54080"
SP_CLIENT = BASE + "/federation/saml/metadata"
SHOTS = sys.argv[1] if len(sys.argv) > 1 else None
ARGS = ["--host-resolver-rules=MAP id.blue.test 127.0.0.1, MAP idp.doitac.test 127.0.0.1"]

sys.stdout.reconfigure(encoding="utf-8")
failed = False


def env(name, default=None):
    for line in open(os.path.join(os.path.dirname(__file__), "..", "deploy", ".env.dev"), encoding="utf-8"):
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip()
    if default is not None:
        return default
    raise SystemExit(f"{name} missing in deploy/.env.dev")


def check(ok, label):
    global failed
    print(("PASS " if ok else "FAIL ") + label, flush=True)
    failed |= not ok


def shot(page, name):
    if SHOTS:
        page.screenshot(path=os.path.join(SHOTS, f"slo-{name}.png"))


def psql(sql):
    out = subprocess.run(["docker", "exec", "blueid-dev-postgres-1", "psql", "-U", env("BID_DB_USER"), "-d", env("BID_DB_NAME"), "-tAc", sql],
                         capture_output=True, text=True, env={**os.environ, "MSYS_NO_PATHCONV": "1"}, check=True)
    return out.stdout.strip()


def api(page, method, path, body=None):
    r = page.evaluate("""async ([m, p, b]) => {
        const res = await fetch(p, { method: m, headers: { "X-BlueID-CSRF": "1", "Content-Type": "application/json" }, body: b });
        return [res.status, await res.text()];
    }""", [method, path, json.dumps(body) if body is not None else None])
    return r[0], (json.loads(r[1]) if r[1] else None)


def kc_token():
    form = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli", "username": env("BID_KEYCLOAK_ADMIN", "admin"),
                                   "password": env("BID_KEYCLOAK_ADMIN_PASSWORD")}).encode()
    return json.loads(urllib.request.urlopen(KC_LOCAL + "/realms/master/protocol/openid-connect/token", data=form, timeout=15).read())["access_token"]


def kc(method, path, body=None):
    req = urllib.request.Request(KC_LOCAL + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + kc_token(), "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            text = r.read().decode()
            return r.status, (json.loads(text) if text else None)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def xml_of(page, url):
    """Fetches an XML document from a page of its own origin (the browser's resolver rules apply; no CORS; metadata would download)."""
    origin = "/".join(url.split("/")[:3])
    if not page.url.startswith(origin):
        page.goto(origin + "/robots.txt")
    return page.evaluate("async (u) => await (await fetch(u)).text()", url)


def kc_sessions(username):
    s, users = kc("GET", "/admin/realms/doitac/users?username=" + urllib.parse.quote(username) + "&exact=true")
    if s != 200 or not users:
        return None
    s, sessions = kc("GET", f"/admin/realms/doitac/users/{users[0]['id']}/sessions")
    return len(sessions) if s == 200 else None


def blueid_sessions(upn):
    return int(psql("SELECT count(*) FROM auth.sessions s JOIN directory.users u ON u.id = s.user_id "
                    f"WHERE u.user_principal_name = '{upn}' AND s.revoked_at IS NULL AND s.expires_at > now()"))


def blueid_logout(page, label):
    """Signs out on BlueID's own page and follows the SAML walk to its end."""
    page.goto(BASE + "/logout")
    page.locator("form[method=post] button[type=submit]").first.click()
    page.wait_for_url(BASE + "/logout", timeout=30000)
    page.wait_for_load_state("networkidle")
    shot(page, f"{label}-blueid-logout")


def kc_logout(page, kc_base, label):
    """Signs out at Keycloak (OIDC end-session, confirmed), which logs out its SAML parties by front channel."""
    page.goto(kc_base + "/realms/doitac/protocol/openid-connect/logout")
    if page.locator("#kc-logout").count() > 0:
        page.click("#kc-logout")
    page.wait_for_load_state("networkidle")
    page.wait_for_timeout(1500)
    shot(page, f"{label}-keycloak-logout")


with sync_playwright() as p:
    browser = p.chromium.launch(args=ARGS)
    admin = browser.new_context(ignore_https_errors=True, locale="en-US").new_page()
    admin.goto(BASE + "/login?fresh=true")
    admin.fill("#UserName", "admin@acme.test")
    admin.click("#login-next")
    admin.fill("#Password", env("BID_SEED_USER_PASSWORD"))
    admin.click("#login-submit")
    admin.wait_for_url("**/portal/**", timeout=20000)

    # ================= Part A: BlueID as SP =================
    s, domains = api(admin, "GET", "/admin/v1/domains")
    domain = next((d for d in domains["data"] if d["name"] == "doitac.test"), None)
    if domain is None:
        s, added = api(admin, "POST", "/admin/v1/domains", {"domain": "doitac.test"})
        domain = added["data"]
    psql(f"UPDATE tenant.domains SET verified_at = now() WHERE id = '{domain['id']}' AND verified_at IS NULL")
    # doitac.test is a partner's domain for sign-in only: its mail lives with the partner (contract 1.21, D53).
    api(admin, "PATCH", f"/admin/v1/domains/{domain['id']}", {"supportedServices": []})
    s, fed = api(admin, "GET", "/admin/v1/federation")
    api(admin, "PUT", f"/admin/v1/federation/domains/{domain['id']}", {"providerId": None})
    for old in fed["data"]["providers"]:
        if old["name"].startswith("Doitac "):
            api(admin, "DELETE", f"/admin/v1/federation/providers/{old['id']}")
    sp = fed["data"]["serviceProvider"]
    check(sp["samlSloUrl"] == BASE + "/federation/saml/slo" and len(sp["samlCertificates"] or []) > 0, "BlueID shows its SP SLO address and certificate")
    sp_metadata = xml_of(admin, BASE + "/federation/saml/metadata")
    sp_cert = sp_metadata.split("<ds:X509Certificate>")[1].split("</ds:X509Certificate>")[0]
    admin.goto(BASE + "/portal/")

    s, clients = kc("GET", "/admin/realms/doitac/clients?clientId=" + urllib.parse.quote(SP_CLIENT, safe=""))
    client = clients[0]
    original_client = json.loads(json.dumps(client))
    client["frontchannelLogout"] = True
    client["attributes"].update({
        "saml.client.signature": "true", "saml.signing.certificate": sp_cert,
        "saml.encrypt": "true", "saml.encryption.certificate": sp_cert,
        "saml_single_logout_service_url_redirect": BASE + "/federation/saml/slo",
    })
    s, _ = kc("PUT", f"/admin/realms/doitac/clients/{client['id']}", client)
    check(s == 204, f"Keycloak client for BlueID: signed requests required, encrypted assertions, front-channel logout ({s})")

    try:
        idp_metadata = urllib.request.urlopen(urllib.request.Request(KC_LOCAL + "/realms/doitac/protocol/saml/descriptor",
                                                                     headers={"Host": "idp.doitac.test:54080"}), timeout=10).read().decode()
        s, saml = api(admin, "POST", "/admin/v1/federation/providers", {
            "name": "Doitac SAML", "type": "saml", "jitProvisioning": True, "trustMfa": False, "enabled": True, "metadataXml": idp_metadata,
            "mapping": {"givenName": "givenName", "familyName": "surname"}})
        check(s == 200 and saml["data"]["sloUrl"] == KC_HTTP + "/realms/doitac/protocol/saml" and saml["data"]["signAuthnRequests"],
              f"import Keycloak metadata: SLO address and signed requests taken from it ({s} {saml['data'].get('sloUrl') if s == 200 else saml})")
        api(admin, "PUT", f"/admin/v1/federation/domains/{domain['id']}", {"providerId": saml["data"]["id"]})

        def federated_login(page, label):
            page.goto(BASE + "/login?fresh=true")
            page.fill("#UserName", "an.nguyen@doitac.test")
            page.click("#login-next")
            page.wait_for_url(KC_HTTP + "/realms/doitac/**", timeout=20000)
            if page.locator("#username").count() > 0 and page.locator("#username").is_editable():
                page.fill("#username", "an.nguyen")
                page.fill("#password", "Doitac-Dev-Pass-1")
                page.click("#kc-login")
            page.wait_for_url(BASE + "/portal/**", timeout=20000)
            page.wait_for_selector(".ant-layout", timeout=20000)
            s, me = api(page, "GET", "/me/v1")
            check(s == 200 and me["data"]["user"]["userPrincipalName"] == "an.nguyen@doitac.test",
                  f"{label}: signed in through Keycloak (Keycloak checked BlueID's signature, BlueID decrypted the assertion)")
            shot(page, f"a-{label}-portal")

        ctx = browser.new_context(ignore_https_errors=True, locale="en-US")
        page = ctx.new_page()
        federated_login(page, "a1")
        rows = psql("SELECT count(*) FROM auth.federated_sessions f JOIN auth.sessions s ON s.id = f.session_id JOIN directory.users u ON u.id = s.user_id "
                    "WHERE u.user_principal_name = 'an.nguyen@doitac.test' AND s.revoked_at IS NULL")
        check(int(rows) >= 1, f"the upstream login is kept with the session ({rows} live)")
        kc_before = kc_sessions("an.nguyen") or 0
        check(kc_before > 0, "Keycloak has a session for an.nguyen")
        before = blueid_sessions("an.nguyen@doitac.test")
        blueid_logout(page, "a1")
        check(blueid_sessions("an.nguyen@doitac.test") == before - 1, "BlueID sign-out ended the BlueID session")
        check((kc_sessions("an.nguyen") or 0) == kc_before - 1, "… and the walk through Keycloak ended its session too")

        federated_login(page, "a2")
        before = blueid_sessions("an.nguyen@doitac.test")
        kc_logout(page, KC_HTTP, "a2")
        check(blueid_sessions("an.nguyen@doitac.test") < before, "Keycloak sign-out sent a LogoutRequest that ended the BlueID session")
        page.goto(BASE + "/portal/")
        page.wait_for_url(BASE + "/login**", timeout=20000)
        check(True, "the portal asks to sign in again")
        ctx.close()
    finally:
        # Keycloak merges attributes on update: the ones added here are set back explicitly.
        original_client["attributes"] = {**{k: "" for k in ("saml.signing.certificate", "saml.encryption.certificate",
                                                             "saml_single_logout_service_url_redirect")},
                                         "saml.client.signature": "false", "saml.encrypt": "false", **original_client["attributes"]}
        kc("PUT", f"/admin/realms/doitac/clients/{client['id']}", original_client)
        api(admin, "PUT", f"/admin/v1/federation/domains/{domain['id']}", {"providerId": None})
        s, fed = api(admin, "GET", "/admin/v1/federation")
        for old in fed["data"]["providers"]:
            if old["name"].startswith("Doitac "):
                api(admin, "DELETE", f"/admin/v1/federation/providers/{old['id']}")

    # ================= Part B: BlueID as IdP =================
    s, setup = api(admin, "GET", "/admin/v1/enterprise-apps")
    idp = setup["data"]["idp"]
    check(idp["sloUrl"] == idp["ssoUrl"].replace("/sso", "/slo"), "BlueID IdP shows its SLO address")
    for a in setup["data"]["saml"]:
        if a["entityId"] == KC + "/realms/doitac":
            api(admin, "DELETE", f"/admin/v1/enterprise-apps/saml/{a['id']}")
    idp_xml = xml_of(admin, idp["metadataUrl"])
    check(f'SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{idp["sloUrl"]}"' in idp_xml, "… and in its metadata")
    idp_cert = idp_xml.split("<ds:X509Certificate>")[1].split("</ds:X509Certificate>")[0]
    admin.goto(BASE + "/portal/")

    kc("DELETE", "/admin/realms/doitac/identity-provider/instances/blueid")
    s, text = kc("POST", "/admin/realms/doitac/identity-provider/instances", {
        "alias": "blueid", "displayName": "BlueID", "providerId": "saml", "enabled": True, "trustEmail": True, "storeToken": False,
        "config": {"singleSignOnServiceUrl": idp["ssoUrl"], "singleLogoutServiceUrl": idp["sloUrl"], "idpEntityId": idp["entityId"],
                   "entityId": KC + "/realms/doitac", "postBindingResponse": "true", "postBindingAuthnRequest": "false", "postBindingLogout": "false",
                   "backchannelSupported": "false", "wantAuthnRequestsSigned": "true", "signatureAlgorithm": "RSA_SHA256",
                   "xmlSigKeyInfoKeyNameTransformer": "CERT_SUBJECT", "wantAssertionsEncrypted": "true", "validateSignature": "true",
                   "signingCertificate": idp_cert, "wantAssertionsSigned": "true",
                   "nameIDPolicyFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress", "principalType": "SUBJECT", "syncMode": "IMPORT"}})
    check(s == 201, f"Keycloak broker 'blueid': signed requests, encrypted assertions, SLO ({s} {str(text)[:120]})")
    app_id = None
    try:
        for attr, field in (("email", "email"), ("firstName", "firstName"), ("lastName", "lastName")):
            kc("POST", "/admin/realms/doitac/identity-provider/instances/blueid/mappers", {
                "name": attr, "identityProviderAlias": "blueid", "identityProviderMapper": "saml-user-attribute-idp-mapper",
                "config": {"attribute.name": attr, "user.attribute": field, "syncMode": "INHERIT"}})
        s, users = kc("GET", "/admin/realms/doitac/users?email=admin@acme.test&exact=true")
        for u in users if s == 200 else []:
            kc("DELETE", f"/admin/realms/doitac/users/{u['id']}")

        sp_xml = xml_of(admin, KC + "/realms/doitac/broker/blueid/endpoint/descriptor")
        admin.goto(BASE + "/portal/")
        s, app = api(admin, "POST", "/admin/v1/enterprise-apps/saml", {
            "name": "Keycloak doitac (SLO)", "metadataXml": sp_xml, "assignmentRequired": False, "enabled": True,
            "attributes": [{"name": "email", "value": "email"}, {"name": "firstName", "value": "givenName"}, {"name": "lastName", "value": "familyName"}]})
        ok = s == 200 and app["data"]["signingCertificate"] and app["data"]["encryptionCertificate"] and app["data"]["sloUrl"]
        check(bool(ok), f"register Keycloak from its SP metadata: ACS, SLO, signing and encryption certificates ({s} {app if s != 200 else app['data']['sloUrl']})")
        app_id = app["data"]["id"] if s == 200 else None

        def broker_login(page, label):
            # A fresh brokered Keycloak user each time (an unlinked one left by an earlier run would ask to link accounts).
            s, users = kc("GET", "/admin/realms/doitac/users?email=admin@acme.test&exact=true")
            for u in users if s == 200 else []:
                kc("DELETE", f"/admin/realms/doitac/users/{u['id']}")
            page.goto(KC + "/realms/doitac/account")
            page.click("#social-blueid", timeout=20000)
            page.wait_for_url(BASE + "/login**", timeout=20000)
            page.fill("#UserName", "admin@acme.test")
            page.click("#login-next")
            page.fill("#Password", env("BID_SEED_USER_PASSWORD"))
            page.click("#login-submit")
            # Keycloak's first broker login may ask to review the profile (any time it does not find the link): submit it, filling
            # whatever BlueID's attributes left empty.
            for _ in range(60):
                page.wait_for_timeout(500)
                if page.url.startswith(KC + "/realms/doitac/account"):
                    break
                if "first-broker-login" in page.url and page.locator("#firstName").count() > 0:
                    for field, value in (("#username", "admin.acme"), ("#email", "admin@acme.test"), ("#firstName", "Admin"), ("#lastName", "Acme")):
                        if page.locator(field).count() > 0 and page.locator(field).is_editable() and not page.locator(field).input_value():
                            page.fill(field, value)
                    page.locator("input[type=submit], button[type=submit]").first.click()
                    page.wait_for_load_state("networkidle")
            if not page.url.startswith(KC + "/realms/doitac/account"):
                shot(page, f"b-{label}-stuck")
                print("STUCK at", page.url, page.inner_text("body")[:300].replace(chr(10), " | "))
                raise SystemExit(1)
            page.wait_for_load_state("networkidle")
            shot(page, f"b-{label}-keycloak-account")
            n = int(psql(f"SELECT count(*) FROM apps.saml_sessions WHERE app_id = '{app_id}'"))
            check(n > 0, f"{label}: signed in to Keycloak through BlueID (BlueID checked Keycloak's signed request, Keycloak decrypted the assertion)")

        def kc_signed_in(page):
            page.goto(KC + "/realms/doitac/account")
            page.wait_for_load_state("networkidle")
            return "/realms/doitac/account" in page.url and page.locator("#social-blueid").count() == 0

        ctx = browser.new_context(ignore_https_errors=True, locale="en-US")
        page = ctx.new_page()
        broker_login(page, "b1")
        blueid_logout(page, "b1")
        check(blueid_sessions("admin@acme.test") >= 0 and not kc_signed_in(page), "BlueID sign-out walked to Keycloak: its brokered session ended")

        broker_login(page, "b2")
        before = blueid_sessions("admin@acme.test")
        kc_logout(page, KC, "b2")
        page.goto(BASE + "/portal/")
        page.wait_for_url(BASE + "/login**", timeout=20000)
        check(blueid_sessions("admin@acme.test") < before, "Keycloak sign-out sent a signed LogoutRequest that ended the BlueID session")
        ctx.close()
    finally:
        kc("DELETE", "/admin/realms/doitac/identity-provider/instances/blueid")
        if app_id:
            api(admin, "DELETE", f"/admin/v1/enterprise-apps/saml/{app_id}")
    browser.close()

sys.exit(1 if failed else 0)

#!/usr/bin/env python3
"""Phase 10 acceptance against the dev stack: BlueID Connect syncs the sample OpenLDAP (10 000 people, 8 groups) into
acme.test over SCIM through Caddy, a rerun creates nothing twice, a directory change goes up with a delta run, and an
LDAP person signs in to BlueID in a real browser with the LDAP password (pass-through, agent polling outbound).

Before syncing it makes doitac.test (acme) a password domain again and removes people of that domain that did not come
from the directory (left behind by scripts/dev-federation-check.py), so their names are free.
Needs: dev compose up (openldap seeded: scripts/dev-gen-ldap.py), scripts/dev-run.sh web and api, portal built,
`dotnet build src/BlueID.Connect`. Usage: python scripts/dev-connect-check.py [work-dir]   (default .cache/connect-dev)
Needs: pip install playwright && python -m playwright install chromium
"""
import json
import os
import subprocess
import sys
import time

from playwright.sync_api import sync_playwright

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BASE = "https://id.blue.test:54443"
WORK = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, ".cache", "connect-dev"))
DLL = os.path.join(ROOT, "src", "BlueID.Connect", "bin", "Debug", "net10.0", "blueid-connect.dll")
RULES = "--host-resolver-rules=MAP id.blue.test 127.0.0.1"
DOCKER_ENV = {**os.environ, "MSYS_NO_PATHCONV": "1"}


def env(name):
    for line in open(os.path.join(ROOT, "deploy", ".env.dev"), encoding="utf-8"):
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f"{name} missing in deploy/.env.dev")


failed = False


def check(ok, label):
    global failed
    print(("PASS " if ok else "FAIL ") + label, flush=True)
    failed |= not ok


def psql(sql):
    return subprocess.run(["docker", "exec", "blueid-dev-postgres-1", "psql", "-U", env("BID_DB_USER"), "-d", env("BID_DB_NAME"), "-tAc", sql],
                          capture_output=True, text=True, env=DOCKER_ENV, check=True).stdout.strip()


def api(page, method, path, body=None):
    r = page.evaluate("""async ([m, p, b]) => {
        const res = await fetch(p, { method: m, headers: { "X-BlueID-CSRF": "1", "Content-Type": "application/json" }, body: b });
        return [res.status, await res.text()];
    }""", [method, path, json.dumps(body) if body is not None else None])
    return r[0], (json.loads(r[1]) if r[1] else None)


def connect_env(tenant, client):
    return {**os.environ,
            "CONNECT_BlueId__Issuer": BASE, "CONNECT_BlueId__TenantId": tenant, "CONNECT_BlueId__ClientId": client,
            "CONNECT_BlueId__KeyFile": os.path.join(WORK, "agent.pem"), "CONNECT_BlueId__CaFile": os.path.join(WORK, "caddy-root.crt"),
            "CONNECT_BlueId__ResolveTo": "127.0.0.1",
            "CONNECT_Ldap__Host": "127.0.0.1", "CONNECT_Ldap__Port": "54389", "CONNECT_Ldap__Security": "none", "CONNECT_Ldap__AllowPlaintext": "true",
            "CONNECT_Ldap__BindDn": "cn=admin,dc=doitac,dc=test", "CONNECT_Ldap__BindPassword": env("BID_LDAP_ADMIN_PASSWORD"),
            "CONNECT_Ldap__UserBase": "ou=people,dc=doitac,dc=test", "CONNECT_Ldap__GroupBase": "ou=groups,dc=doitac,dc=test",
            "CONNECT_Sync__StateFile": os.path.join(WORK, "state.json"), "CONNECT_Sync__Parallelism": "8",
            "CONNECT_PassThrough__Enabled": "true", "CONNECT_Sync__IntervalSeconds": "3600"}


def sync(e, *extra):
    started = time.monotonic()
    out = subprocess.run(["dotnet", DLL, "sync", *extra], capture_output=True, text=True, env=e, encoding="utf-8")
    took = time.monotonic() - started
    text = out.stdout[out.stdout.index("{"):] if "{" in out.stdout else "{}"
    try:
        report = json.loads(text)
    except json.JSONDecodeError:
        print(out.stdout[-2000:], out.stderr[-2000:])
        raise
    return report, took


os.makedirs(WORK, exist_ok=True)
with open(os.path.join(WORK, "caddy-root.crt"), "w", encoding="ascii") as f:
    f.write(subprocess.run(["docker", "exec", "blueid-dev-caddy-1", "cat", "/data/caddy/pki/authorities/local/root.crt"],
                           capture_output=True, text=True, env=DOCKER_ENV, check=True).stdout)

with sync_playwright() as p:
    browser = p.chromium.launch(args=[RULES])
    admin = browser.new_context(ignore_https_errors=True, locale="en-US").new_page()
    admin.goto(BASE + "/login?fresh=true")
    admin.fill("#UserName", "admin@acme.test")
    admin.click("#login-next")
    admin.fill("#Password", env("BID_SEED_USER_PASSWORD"))
    admin.click("#login-submit")
    admin.wait_for_url("**/portal/**", timeout=20000)

    # doitac.test in acme, verified (dev has no DNS), signing in with passwords.
    s, domains = api(admin, "GET", "/admin/v1/domains")
    domain = next((d for d in domains["data"] if d["name"] == "doitac.test"), None)
    if domain is None:
        s, added = api(admin, "POST", "/admin/v1/domains", {"domain": "doitac.test"})
        domain = added["data"]
    psql(f"UPDATE tenant.domains SET verified_at = now() WHERE id = '{domain['id']}' AND verified_at IS NULL")
    # doitac.test is a partner's domain for sign-in only: its mail lives with the partner (contract 1.21, D53).
    api(admin, "PATCH", f"/admin/v1/domains/{domain['id']}", {"supportedServices": []})
    api(admin, "PUT", f"/admin/v1/federation/domains/{domain['id']}", {"providerId": None})
    tenant = psql(f"SELECT tenant_id FROM tenant.domains WHERE id = '{domain['id']}'")
    for uid in psql("SELECT id FROM directory.users WHERE user_principal_name LIKE '%@doitac.test' AND source <> 'LDAP_SYNC' AND deleted_at IS NULL").split():
        api(admin, "DELETE", f"/admin/v1/users/{uid}")
        api(admin, "DELETE", f"/admin/v1/users/{uid}/permanent")

    # A fresh agent key and registration. keygen never overwrites a key (BUG-111): the dev key of the last run goes first.
    if os.path.exists(os.path.join(WORK, "agent.pem")):
        os.remove(os.path.join(WORK, "agent.pem"))
    jwk =json.loads(subprocess.run(["dotnet", DLL, "keygen", os.path.join(WORK, "agent.pem")], capture_output=True, text=True, check=True).stdout)
    s, setup = api(admin, "GET", "/admin/v1/provisioning")
    for c in setup["data"]["clients"]:
        if c["name"] == "Connect dev":
            api(admin, "DELETE", f"/admin/v1/provisioning/clients/{c['id']}")
    s, created = api(admin, "POST", "/admin/v1/provisioning/clients", {"name": "Connect dev", "kind": "agent", "passThrough": True, "publicKeyJwk": jwk})
    check(s == 200, f"register the agent ({s})")
    client = created["data"]["client"]["id"]
    e = connect_env(tenant, client)
    if os.path.exists(os.path.join(WORK, "state.json")):
        os.remove(os.path.join(WORK, "state.json"))

    # The new agent owns nothing yet: LDAP_SYNC people of earlier dev runs belong to it too (same source), so the first run
    # either creates them all or finds them.
    report, took = sync(e)
    u = report["users"]
    check(u["failed"] == 0 and u["read"] == 10000 and u["created"] + u["unchanged"] + u["updated"] == 10000,
          f"first sync: read {u['read']}, created {u['created']}, updated {u['updated']}, unchanged {u['unchanged']}, failed {u['failed']} in {took:.0f} s "
          f"{report['errors'][:2]}")
    g = report["groups"]
    check(g["failed"] == 0 and g["read"] == 8, f"first sync groups: read {g['read']}, created {g['created']}, updated {g['updated']}")
    count = psql(f"SELECT count(*), count(DISTINCT external_id) FROM directory.users WHERE tenant_id = '{tenant}' AND source = 'LDAP_SYNC' AND deleted_at IS NULL")
    check(count == "10000|10000", f"BlueID has 10000 LDAP_SYNC people with 10000 distinct external ids ({count})")
    members = psql(f"SELECT count(*) FROM directory.group_members m JOIN directory.groups g ON g.id = m.group_id "
                   f"WHERE g.tenant_id = '{tenant}' AND g.source = 'LDAP_SYNC' AND m.deleted_at IS NULL AND g.deleted_at IS NULL")
    check(members == "10000", f"8 department groups hold 10000 memberships ({members})")

    report, took = sync(e)
    u, g = report["users"], report["groups"]
    check(u["created"] == 0 and u["updated"] == 0 and u["unchanged"] == 10000 and g["created"] == 0 and g["updated"] == 0,
          f"rerun writes nothing: created {u['created']}, updated {u['updated']}, unchanged {u['unchanged']}, groups updated {g['updated']} ({took:.0f} s)")
    check(psql(f"SELECT count(*) FROM directory.users WHERE tenant_id = '{tenant}' AND source = 'LDAP_SYNC' AND deleted_at IS NULL") == "10000",
          "still exactly 10000 people after the rerun")

    # A change in the directory, picked up by a delta run.
    ldif = "dn: uid=an.nguyen,ou=people,dc=doitac,dc=test\nchangetype: modify\nreplace: title\ntitle: Team Lead\n"
    subprocess.run(["docker", "exec", "-i", "blueid-dev-openldap-1", "ldapmodify", "-x", "-H", "ldap://localhost", "-D", "cn=admin,dc=doitac,dc=test",
                    "-w", env("BID_LDAP_ADMIN_PASSWORD")], input=ldif, text=True, env=DOCKER_ENV, check=True, capture_output=True)
    report, took = sync(e, "--delta")
    check(report["mode"] == "delta" and report["users"]["updated"] == 1 and report["users"]["read"] < 100,
          f"delta run: read {report['users']['read']}, updated {report['users']['updated']} ({took:.0f} s)")
    check(psql("SELECT job_title FROM directory.users WHERE user_principal_name = 'an.nguyen@doitac.test' AND deleted_at IS NULL") == "Team Lead",
          "the new title is in BlueID")
    subprocess.run(["docker", "exec", "-i", "blueid-dev-openldap-1", "ldapmodify", "-x", "-H", "ldap://localhost", "-D", "cn=admin,dc=doitac,dc=test",
                    "-w", env("BID_LDAP_ADMIN_PASSWORD")], input=ldif.replace("Team Lead", "Staff"), text=True, env=DOCKER_ENV, check=True, capture_output=True)

    # Pass-through in a real browser while the agent runs (it only ever calls out).
    agent = subprocess.Popen(["dotnet", DLL, "run"], env=e, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
    try:
        time.sleep(4)
        for password, expect in (("Ldap-Dev-Pass-1", True), ("Wrong-Pass-123", False)):
            ctx = browser.new_context(ignore_https_errors=True, locale="en-US")
            page = ctx.new_page()
            page.goto(BASE + "/login?fresh=true")
            page.fill("#UserName", "an.nguyen1323@doitac.test")
            page.click("#login-next")
            page.fill("#Password", password)
            page.click("#login-submit")
            try:
                page.wait_for_url("**/portal/**", timeout=20000)
                signed_in = True
            except Exception:
                signed_in = False
            check(signed_in == expect, f"pass-through with {'the LDAP password' if expect else 'a wrong password'}: "
                                       f"{'signed in' if signed_in else 'refused'}")
            ctx.close()
        left = psql("SELECT count(*) FROM provisioning.pass_through_requests WHERE ciphertext IS NOT NULL")
        check(left == "0", f"no password ciphertext left in BlueID ({left})")
    finally:
        agent.terminate()
        try:
            out, _ = agent.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            agent.kill()
            out, _ = agent.communicate()
        check("Ldap-Dev-Pass-1" not in out and "Wrong-Pass-123" not in out, "the agent log holds no password")
    browser.close()

sys.exit(1 if failed else 0)

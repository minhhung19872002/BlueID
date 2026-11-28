#!/usr/bin/env python3
"""Independent SCIM client against BlueID's SCIM server (PROMPT 7: "đối chứng bằng một máy khách SCIM độc lập").

Runs scim2-tester (python-scim project, Apache-2.0) through Caddy against acme.test with a fresh provisioning token.
Adaptations, only where BlueID documents a constraint (docs/05 4.4) that random strings break: userName is an address in
the tenant's verified domain, locale / preferredLanguage a language tag, timezone an IANA zone, phoneNumbers.type mobile or
work, enterprise manager.value left out (it must name an existing person). Every check itself is the tool's own.
Needs dev web and api running; a venv with the tester: python -m venv .cache/venv-scim &&
.cache/venv-scim/Scripts/python -m pip install scim2-tester "scim2-client[httpx]"
Usage: .cache/venv-scim/Scripts/python scripts/dev-scim-conformance.py
"""
import json
import os
import socket
import ssl
import subprocess
import sys
import uuid

import httpx2
from playwright.sync_api import sync_playwright
import scim2_tester
import scim2_tester.filling as filling
import scim2_tester.checkers.patch_add as patch_add
import scim2_tester.checkers.patch_replace as patch_replace
from scim2_client.engines.httpx2 import SyncSCIMClient

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BASE = "https://id.blue.test:54443"
DOMAIN = "acme.test"
DOCKER_ENV = {**os.environ, "MSYS_NO_PATHCONV": "1"}


def env(name):
    for line in open(os.path.join(ROOT, "deploy", ".env.dev"), encoding="utf-8"):
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f"{name} missing in deploy/.env.dev")


# id.blue.test → 127.0.0.1 for this process (no hosts-file line needed); TLS still checks the name against Caddy's CA.
_resolve = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: _resolve("127.0.0.1" if host == "id.blue.test" else host, *a, **k)

_generate = filling.generate_random_value


def generate(context, path, mutability=None, required=None):
    value = _generate(context, path, mutability, required)
    binding = path.resolve()
    owner = (binding.target_model if binding else path.model).__name__ if (binding or path.model) else ""
    p = str(path)
    if owner == "Manager":
        return None
    if owner == "PhoneNumber" and p.endswith("type"):
        return context.random.choice(["mobile", "work"])
    if p.endswith("userName") and isinstance(value, str):
        return f"scim-{uuid.uuid4().hex[:12]}@{DOMAIN}"
    if p.endswith(("locale", "preferredLanguage")) and isinstance(value, str):
        return context.random.choice(["en-US", "vi-VN", "fr-FR"])
    if p.endswith("timezone") and isinstance(value, str):
        return context.random.choice(["Asia/Ho_Chi_Minh", "Europe/Paris", "UTC"])
    if p.endswith("phoneNumbers.type"):
        return context.random.choice(["mobile", "work"])
    if p.endswith("manager.value") or p.endswith("manager"):
        return None
    return value


filling.generate_random_value = generate
patch_add.generate_random_value = generate
patch_replace.generate_random_value = generate


def admin_token():
    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--host-resolver-rules=MAP id.blue.test 127.0.0.1"])
        page = browser.new_context(ignore_https_errors=True).new_page()
        page.goto(BASE + "/login?fresh=true")
        page.fill("#UserName", "admin@" + DOMAIN)
        page.click("#login-next")
        page.fill("#Password", env("BID_SEED_USER_PASSWORD"))
        page.click("#login-submit")
        page.wait_for_url("**/portal/**", timeout=20000)

        def api(method, path, body=None):
            r = page.evaluate("""async ([m, p, b]) => {
                const res = await fetch(p, { method: m, headers: { "X-BlueID-CSRF": "1", "Content-Type": "application/json" }, body: b });
                return [res.status, await res.text()];
            }""", [method, path, json.dumps(body) if body is not None else None])
            return r[0], (json.loads(r[1]) if r[1] else None)

        _, setup = api("GET", "/admin/v1/provisioning")
        for c in setup["data"]["clients"]:
            if c["name"] == "SCIM conformance":
                api("DELETE", f"/admin/v1/provisioning/clients/{c['id']}")
        _, created = api("POST", "/admin/v1/provisioning/clients", {"name": "SCIM conformance", "kind": "token"})
        browser.close()
        return setup["data"]["scimBaseUrl"], created["data"]["token"]


ca = subprocess.run(["docker", "exec", "blueid-dev-caddy-1", "cat", "/data/caddy/pki/authorities/local/root.crt"],
                    capture_output=True, text=True, env=DOCKER_ENV, check=True).stdout
context = ssl.create_default_context(cadata=ca)
url, token = admin_token()
http = httpx2.Client(base_url=url, headers={"Authorization": f"Bearer {token}"}, verify=context, timeout=30)
client = SyncSCIMClient(http)
client.discover()
results = scim2_tester.check_server(client, seed=20261129)
counts = {}
for r in results:
    outcome = r.status.outcome.name
    counts[outcome] = counts.get(outcome, 0) + 1
    if outcome != "PASSED":
        print(f"{outcome:8} {r.status.name:10} {r.title}: {r.reason}")
print("SUMMARY", json.dumps(counts))
sys.exit(1 if counts.get("FAILED") else 0)

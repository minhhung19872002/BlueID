#!/usr/bin/env python3
"""Prepares a performance run (PROMPT 7 targets, docs/06 P12): a measurement database copied from the latest dev backup
(scripts/ops/backup.sh), acme.test grown to 100 000 people (inflate.sql), BlueID web and api built in Release on
5190 / 5191 against it, and the credentials the k6 scripts need (tests/perf/out/tokens.json):
  - 100 refresh-token chains of the conformance tenant's client (client_secret_basic), one per virtual user;
  - an access token for /directory/v1 on behalf of admin@acme.test (an application registered and consented by the admin).
Usage: python tests/perf/prepare.py   (then the k6 scripts, then python tests/perf/prepare.py stop)
"""
import base64
import glob
import hashlib
import http.cookiejar
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
OUT = os.path.join(ROOT, "tests", "perf", "out")
DB = "blueid_perf"
# PERF_BASE: one origin through a proxy instead (e.g. https://localhost:59443, the production trial; TLS not verified).
WEB = os.environ.get("PERF_BASE", "http://localhost:5190").rstrip("/")
API = os.environ.get("PERF_BASE", "http://localhost:5191").rstrip("/")
DOCKER_ENV = {**os.environ, "MSYS_NO_PATHCONV": "1"}


def env(name, default=None):
    for line in open(os.path.join(ROOT, "deploy", ".env.dev"), encoding="utf-8"):
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip()
    if default is not None:
        return default
    raise SystemExit(f"{name} missing in deploy/.env.dev")


def psql(db, sql):
    return subprocess.run(["docker", "exec", "blueid-dev-postgres-1", "psql", "-U", env("BID_DB_USER"), "-d", db, "-tAc", sql],
                          capture_output=True, text=True, env=DOCKER_ENV, check=True).stdout.strip()


def stop():
    subprocess.run(["powershell", "-Command",
                    "Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ? LocalPort -in 5190,5191 | "
                    "% { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }"], capture_output=True)


if len(sys.argv) > 1 and sys.argv[1] == "stop":
    stop()
    psql("postgres", f'DROP DATABASE IF EXISTS "{DB}" WITH (FORCE)')
    print("stopped, measurement database dropped")
    sys.exit(0)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


TLS = __import__("ssl")._create_unverified_context()


def opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), NoRedirect(),
                                       urllib.request.HTTPSHandler(context=TLS))


def call(o, url, data=None, headers=None, method=None):
    body = data if isinstance(data, bytes) or data is None else urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with o.open(req, timeout=60) as r:
            return r.status, r.headers, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode()


def sign_in(user, password):
    o = opener()
    _, _, page = call(o, WEB + "/login?ui_locales=en")
    tok = re.search(r'name="__RequestVerificationToken" type="hidden" value="([^"]+)"', page).group(1)
    _, _, step = call(o, WEB + "/login?handler=Name&ui_locales=en", {"UserName": user, "__RequestVerificationToken": tok})
    tok = re.search(r'name="__RequestVerificationToken" type="hidden" value="([^"]+)"', step).group(1)
    s, _, _ = call(o, WEB + "/login?handler=Password&ui_locales=en", {"UserName": user, "Password": password, "__RequestVerificationToken": tok})
    if s != 302:
        raise SystemExit(f"sign-in of {user} failed ({s})")
    return o


def code_for(o, client_id, redirect, scope, extra=None):
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    q = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect, "scope": scope, "state": secrets.token_hex(8),
         "nonce": secrets.token_hex(8), "code_challenge": challenge, "code_challenge_method": "S256", **(extra or {})}
    s, h, body = call(o, WEB + "/connect/authorize?" + urllib.parse.urlencode(q))
    loc = h.get("Location", "") if h else ""
    m = re.search(r"[?&]code=([^&]+)", loc)
    if not m:
        raise SystemExit(f"authorize of {client_id} gave no code ({s} {loc[:200]} {body[:200]})")
    return urllib.parse.unquote(m.group(1)), verifier


def token(form, basic=None):
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if basic:
        headers["Authorization"] = "Basic " + base64.b64encode(f"{basic[0]}:{basic[1]}".encode()).decode()
    s, _, body = call(urllib.request.build_opener(urllib.request.HTTPSHandler(context=TLS)), WEB + "/connect/token", urllib.parse.urlencode(form).encode(), headers)
    if s != 200:
        raise SystemExit(f"token request failed ({s} {body[:300]})")
    return json.loads(body)


def wait(url, seconds=300):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(2)
    return False


if len(sys.argv) > 1 and sys.argv[1] == "public":
    # Refresh chains of a PUBLIC application (SPA / native app: PKCE, no client secret) on the running measurement stack.
    admin = sign_in("admin@acme.test", os.environ.get("PERF_PASSWORD") or env("BID_SEED_USER_PASSWORD"))
    csrf = {"X-BlueID-CSRF": "1", "Content-Type": "application/json"}
    s, _, body = call(admin, API + "/admin/v1/applications", json.dumps({"name": "Perf public app", "kind": "public",
                      "redirectUris": ["https://perf-public.example/cb"], "scopes": ["openid", "offline_access"]}).encode(), csrf)
    if s not in (200, 201):
        raise SystemExit(f"register public app: {s} {body[:300]}")
    app = json.loads(body)["data"]["app"]
    s, _, body = call(admin, API + "/admin/v1/consents", json.dumps({"applicationId": app["id"], "scopes": ["openid", "offline_access"]}).encode(), csrf)
    if s != 200:
        raise SystemExit(f"admin consent: {s} {body[:300]}")
    chains = []
    for _ in range(100):
        code, verifier = code_for(admin, app["clientId"], "https://perf-public.example/cb", "openid offline_access")
        chains.append(token({"grant_type": "authorization_code", "code": code, "redirect_uri": "https://perf-public.example/cb", "code_verifier": verifier,
                             "client_id": app["clientId"]})["refresh_token"])
    with open(os.path.join(OUT, "tokens-public.json"), "w", encoding="utf-8") as f:
        json.dump({"client_id": app["clientId"], "refresh": chains}, f)
    print("public chains written: 100")
    sys.exit(0)

os.makedirs(OUT, exist_ok=True)
stop()
subprocess.run(["sh", "scripts/ops/backup.sh", "blueid-dev-postgres-1", env("BID_DB_USER"), env("BID_DB_NAME"), ".cache/backups"], cwd=ROOT,
               check=True, capture_output=True, env=DOCKER_ENV)
dump = sorted(glob.glob(os.path.join(ROOT, ".cache", "backups", "*.dump")))[-1]
psql("postgres", f'DROP DATABASE IF EXISTS "{DB}" WITH (FORCE)')
subprocess.run(["sh", "scripts/ops/restore.sh", "blueid-dev-postgres-1", env("BID_DB_USER"), DB, dump], cwd=ROOT, check=True, capture_output=True,
               env=DOCKER_ENV)
with open(os.path.join(ROOT, "tests", "perf", "inflate.sql"), encoding="utf-8") as f:
    out = subprocess.run(["docker", "exec", "-i", "blueid-dev-postgres-1", "psql", "-U", env("BID_DB_USER"), "-d", DB, "-tA"], input=f.read(),
                         capture_output=True, text=True, env=DOCKER_ENV, check=True).stdout.split()
print(f"measurement database ready: acme.test has {out[-1]} people", flush=True)

run_env = {**os.environ, "BID_RUN_DB": DB, "BID_RUN_WEB_PORT": "5190", "BID_RUN_API_PORT": "5191", "BID_RUN_CONFIGURATION": "Release"}
log = open(os.path.join(OUT, "web.log"), "w")
subprocess.Popen(["sh", "scripts/dev-run.sh", "web"], cwd=ROOT, env=run_env, stdout=log, stderr=subprocess.STDOUT)
if not wait(WEB + "/health/ready", 600):
    raise SystemExit("web did not start")
subprocess.Popen(["sh", "scripts/dev-run.sh", "api"], cwd=ROOT, env=run_env, stdout=open(os.path.join(OUT, "api.log"), "w"), stderr=subprocess.STDOUT)
if not wait(API + "/health/ready", 600):
    raise SystemExit("api did not start")
print("web and api (Release) running on 5190 / 5191", flush=True)

# Refresh-token chains: the conformance tenant's first client (client_secret_basic).
suite = env("BID_CONFORMANCE_SUITE_URL", "https://localhost.emobix.co.uk:8443").rstrip("/") + "/test/a/blueid/callback"
client = ("conformance-1", env("BID_CONFORMANCE_CLIENT1_SECRET"))
tester = sign_in("oidc.tester@conformance.test", env("BID_CONFORMANCE_USER_PASSWORD"))
chains = []
for i in range(100):
    code, verifier = code_for(tester, client[0], suite, "openid offline_access")
    t = token({"grant_type": "authorization_code", "code": code, "redirect_uri": suite, "code_verifier": verifier}, client)
    chains.append(t["refresh_token"])

# Directory token on behalf of admin@acme.test.
admin = sign_in("admin@acme.test", env("BID_SEED_USER_PASSWORD"))
csrf = {"X-BlueID-CSRF": "1", "Content-Type": "application/json"}
s, _, body = call(admin, API + "/admin/v1/applications", json.dumps({"name": "Perf directory reader", "kind": "confidential",
                  "redirectUris": ["https://perf.example/cb"], "scopes": ["openid", "directory.read"]}).encode(), csrf)
if s not in (200, 201):
    raise SystemExit(f"register app: {s} {body[:300]}")
app = json.loads(body)["data"]
s, _, body = call(admin, API + "/admin/v1/consents", json.dumps({"applicationId": app["app"]["id"], "scopes": ["openid", "directory.read"]}).encode(), csrf)
if s != 200:
    raise SystemExit(f"admin consent: {s} {body[:300]}")
issuer = json.loads(urllib.request.urlopen(WEB + "/.well-known/openid-configuration").read())["issuer"].rstrip("/")
code, verifier = code_for(admin, app["app"]["clientId"], "https://perf.example/cb", "openid directory.read", {"resource": issuer + "/directory"})
directory = token({"grant_type": "authorization_code", "code": code, "redirect_uri": "https://perf.example/cb", "code_verifier": verifier,
                   "resource": issuer + "/directory"}, (app["app"]["clientId"], app["clientSecret"]))["access_token"]
with open(os.path.join(OUT, "tokens.json"), "w", encoding="utf-8") as f:
    json.dump({"client_id": client[0], "client_secret": client[1], "refresh": chains, "directory": directory}, f)
print("tokens written: 100 refresh chains, 1 directory token", flush=True)

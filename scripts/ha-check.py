#!/usr/bin/env python3
"""High-availability check of a deployment with several web and api copies (docs/00 D27, docs/04).

Keeps a steady load through the proxy — password sign-ins (web), OIDC discovery (web), /me/v1 with the session (api) — while
one web copy and then one api copy are stopped (docker stop: SIGTERM, graceful) and started again. Every request must
succeed: a stopping copy says it is not ready, drains, and the proxy retries another copy.
Usage: python scripts/ha-check.py <base-url> <compose-project> <user> <password> [seconds]
  e.g. python scripts/ha-check.py https://localhost:59443 blueid-trial admin@acme.test '…' 60
"""
import http.cookiejar
import json
import re
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

BASE, PROJECT, USER, PASSWORD = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3], sys.argv[4]
SECONDS = int(sys.argv[5]) if len(sys.argv) > 5 else 60
TLS = ssl._create_unverified_context()
lock = threading.Lock()
counts = {"ok": 0, "failed": 0}
failures = []
stop = threading.Event()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def opener():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect(), urllib.request.HTTPSHandler(context=TLS))


def call(o, url, data=None, headers=None):
    req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode() if data else None, headers=headers or {})
    try:
        with o.open(req, timeout=30) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def record(ok, what):
    with lock:
        counts["ok" if ok else "failed"] += 1
        if not ok and len(failures) < 20:
            failures.append(f"{time.strftime('%H:%M:%S')} {what}")


def token(html):
    m = re.search(r'name="__RequestVerificationToken" type="hidden" value="([^"]+)"', html)
    return m.group(1) if m else ""


def sign_in():
    o = opener()
    s, page = call(o, BASE + "/login?ui_locales=en")
    if s != 200:
        return None, f"GET /login {s}"
    s, step2 = call(o, BASE + "/login?handler=Name&ui_locales=en", {"UserName": USER, "__RequestVerificationToken": token(page)})
    if s != 200:
        return None, f"name step {s}"
    s, _ = call(o, BASE + "/login?handler=Password&ui_locales=en", {"UserName": USER, "Password": PASSWORD, "__RequestVerificationToken": token(step2)})
    return (o, None) if s == 302 else (None, f"password step {s}")


def worker(kind):
    o = None
    while not stop.is_set():
        try:
            if kind == "signin":
                o2, err = sign_in()
                record(o2 is not None, err or "")
                # Stay under the per-address sign-in limit (300 requests/min, 3 per sign-in): everything here comes
                # through one proxy address. The limit itself is tested by tests/perf/guessing.js.
                time.sleep(0.8)
            elif kind == "discovery":
                s, body = call(opener(), BASE + "/.well-known/openid-configuration")
                record(s == 200 and '"issuer"' in body, f"discovery {s}")
            else:
                if o is None:
                    o, err = sign_in()
                    if o is None:
                        record(False, "api worker sign-in: " + err)
                        continue
                s, body = call(o, BASE + "/me/v1")
                record(s == 200, f"/me/v1 {s}")
        except Exception as e:  # connection reset, timeout: exactly what must not happen
            record(False, f"{kind}: {type(e).__name__} {e}")
        time.sleep(0.05)


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True).stdout.strip()


threads = [threading.Thread(target=worker, args=(k,), daemon=True) for k in ["signin"] * 1 + ["discovery"] * 4 + ["api"] * 4]
for t in threads:
    t.start()
start = time.monotonic()
events = [(SECONDS * 0.2, "stop", f"{PROJECT}-web-a-1"), (SECONDS * 0.4, "start", f"{PROJECT}-web-a-1"),
          (SECONDS * 0.55, "stop", f"{PROJECT}-api-a-1"), (SECONDS * 0.75, "start", f"{PROJECT}-api-a-1")]
for at, action, container in events:
    time.sleep(max(0, at - (time.monotonic() - start)))
    print(f"{time.strftime('%H:%M:%S')} docker {action} {container}: {docker(action, container) or '?'}", flush=True)
time.sleep(max(0, SECONDS - (time.monotonic() - start)))
stop.set()
for t in threads:
    t.join(timeout=40)
print(json.dumps(counts))
for f in failures:
    print("  " + f)
print(("PASS" if counts["failed"] == 0 and counts["ok"] > 100 else "FAIL") + f" high availability: {counts['ok']} requests succeeded, "
      f"{counts['failed']} failed while a web and an api copy were stopped and started")
sys.exit(0 if counts["failed"] == 0 else 1)

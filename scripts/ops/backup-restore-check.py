#!/usr/bin/env python3
"""Backup and restore, tried for real (PROMPT 7, docs/03): the dev database is backed up with scripts/ops/backup.sh,
restored with scripts/ops/restore.sh into a NEW database, and a second BlueID (web 5190, api 5191, same master key) is
started on the restored copy. It must: start (migrations up to date, key ring decrypted with the master key), publish the
same signing keys, hold the same people, and let a sample person sign in and call the API (dev-smoke-login.py).
Needs: dev compose up (postgres), nothing listening on 5190/5191; it stops its own processes at the end.
Usage: python scripts/ops/backup-restore-check.py
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
OUT = os.path.join(ROOT, ".cache", "backups")
RESTORED = "blueid_restore_check"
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


def psql(db, sql):
    return subprocess.run(["docker", "exec", "blueid-dev-postgres-1", "psql", "-U", env("BID_DB_USER"), "-d", db, "-tAc", sql],
                          capture_output=True, text=True, env=DOCKER_ENV, check=True).stdout.strip()


def wait(url, seconds=180):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                return r.status, r.read().decode()
        except Exception:
            time.sleep(2)
    return None, ""


user, db = env("BID_DB_USER"), env("BID_DB_NAME")
dump = subprocess.run(["sh", "scripts/ops/backup.sh", "blueid-dev-postgres-1", user, db, OUT], cwd=ROOT, capture_output=True, text=True, env=DOCKER_ENV)
check(dump.returncode == 0, f"backup written and listed by pg_restore ({dump.stdout.strip() or dump.stderr.strip()[-200:]})")
file = dump.stdout.strip()
psql("postgres", f'DROP DATABASE IF EXISTS "{RESTORED}" WITH (FORCE)')
restore = subprocess.run(["sh", "scripts/ops/restore.sh", "blueid-dev-postgres-1", user, RESTORED, file], cwd=ROOT, capture_output=True, text=True, env=DOCKER_ENV)
check(restore.returncode == 0, f"restored into a new database, checksum verified ({(restore.stdout + restore.stderr).strip()[-200:]})")

counts = "SELECT (SELECT count(*) FROM directory.users) || '/' || (SELECT count(*) FROM directory.groups) || '/' || (SELECT count(*) FROM auth.sessions)"
check(psql(db, counts) == psql(RESTORED, counts), f"same people / groups / sessions in the copy ({psql(RESTORED, counts)})")

ahead = "SELECT (SELECT min(r.last_seq) FROM events.subject_sequences r) >= 1000000 AND (SELECT min(last_seq) FROM directory.tenant_sequences) >= 1000000"
check(psql(RESTORED, ahead) == "t", "event and change numbers are past those products may have seen (BUG-181)")

procs = []
try:
    run_env = {**os.environ, "BID_RUN_DB": RESTORED, "BID_RUN_WEB_PORT": "5190", "BID_RUN_API_PORT": "5191"}
    procs.append(subprocess.Popen(["sh", "scripts/dev-run.sh", "web"], cwd=ROOT, env=run_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    status, disco = wait("http://127.0.0.1:5190/.well-known/openid-configuration")
    check(status == 200, "BlueID starts on the restored database (migrations current, key ring decrypted with the master key)")
    procs.append(subprocess.Popen(["sh", "scripts/dev-run.sh", "api"], cwd=ROOT, env=run_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    wait("http://127.0.0.1:5191/health")
    jwks_uri = json.loads(disco)["jwks_uri"].replace("https://id.blue.test:54443", "http://127.0.0.1:5190")
    _, restored_keys = wait(jwks_uri)
    stored = psql(RESTORED, "SELECT string_agg(kid, ',' ORDER BY kid) FROM keys.signing_keys WHERE status <> 'RETIRED'")
    kids = sorted(k["kid"] for k in json.loads(restored_keys)["keys"])
    check(set(kids) <= set(stored.split(",")) and len(kids) > 0, f"the copy publishes the backed-up signing keys ({len(kids)} keys)")
    smoke = subprocess.run([sys.executable, "scripts/dev-smoke-login.py", "http://localhost:5190", "http://localhost:5191"], cwd=ROOT,
                           capture_output=True, text=True)
    last = [l for l in smoke.stdout.splitlines() if l.strip()][-1:] or [smoke.stderr[-200:]]
    check(smoke.returncode == 0, f"a sample person signs in on the copy and calls the API ({last[0]})")
    if smoke.returncode != 0:
        print(smoke.stdout[-1500:], smoke.stderr[-800:])
finally:
    for p in procs:
        p.terminate()
    subprocess.run(["powershell", "-Command",
                    "Get-CimInstance Win32_Process | ? { $_.CommandLine -match 'BlueID\\.(Web|Api)' -and $_.CommandLine -notmatch 'dev-run' } | "
                    "? { (Get-NetTCPConnection -OwningProcess $_.ProcessId -State Listen -ErrorAction SilentlyContinue | ? LocalPort -in 5190,5191) } | "
                    "% { Stop-Process -Id $_.ProcessId -Force }"], capture_output=True)
    psql("postgres", f'DROP DATABASE IF EXISTS "{RESTORED}" WITH (FORCE)')

sys.exit(1 if failed else 0)

#!/usr/bin/env python3
"""Keep BlueID's master key in HashiCorp Vault or OpenBao (docs/00 D48, docs/03 "Khoá chủ trong Vault").

  setup   Prepares Vault once: the Transit engine and a non-exportable key, a policy that may ONLY decrypt with it, and an AppRole
          for BlueID with that policy (short-lived tokens). Prints BID_VAULT_TRANSIT_KEY, BID_VAULT_ROLE_ID, BID_VAULT_SECRET_ID.
  wrap    Wraps the existing master key (env BID_MASTER_KEY — the same key, so everything already encrypted stays readable) with the
          Transit key and prints BID_MASTER_KEY_WRAPPED. Then remove BID_MASTER_KEY from the deployment's env file.
  check   Unwraps BID_MASTER_KEY_WRAPPED with the AppRole (as BlueID does at start) and says whether it is a 32-byte key; prints no key.

Needs: env VAULT_ADDR, and VAULT_TOKEN (an operator token) for setup and wrap. Secrets are read from the environment, never from the
command line (process lists). Output lines are env-file lines: put them in the deployment's env file, never in the repository.
Usage: python scripts/ops/vault-master-key.py setup|wrap|check [--transit-key blueid-master] [--role blueid]
       [--transit-mount transit] [--approle-mount approle] [--ca-file path]
"""
import argparse
import base64
import json
import os
import ssl
import sys
import urllib.error
import urllib.request


def call(method, path, token=None, body=None, ok_statuses=(200, 204)):
    req = urllib.request.Request(os.environ["VAULT_ADDR"].rstrip("/") + "/v1/" + path, method=method,
                                 data=None if body is None else json.dumps(body).encode())
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("X-Vault-Token", token)
    try:
        with urllib.request.urlopen(req, context=CONTEXT, timeout=15) as r:
            text = r.read().decode()
            return r.status, (json.loads(text) if text else {})
    except urllib.error.HTTPError as e:
        text = e.read().decode()
        if e.code in ok_statuses:
            return e.code, {}
        raise SystemExit(f"Vault {method} {path}: {e.code} {text}")


def setup(a, token):
    mounts = call("GET", "sys/mounts", token)[1]
    data = mounts.get("data", mounts)
    if f"{a.transit_mount}/" not in data:
        call("POST", f"sys/mounts/{a.transit_mount}", token, {"type": "transit"})
    # Non-exportable, no plaintext backup: the key never leaves Vault.
    call("POST", f"{a.transit_mount}/keys/{a.transit_key}", token, {"type": "aes256-gcm96", "exportable": False, "allow_plaintext_backup": False})
    policy = f'path "{a.transit_mount}/decrypt/{a.transit_key}" {{ capabilities = ["update"] }}\n'
    call("PUT", f"sys/policies/acl/{a.role}-master-key", token, {"policy": policy})
    auths = call("GET", "sys/auth", token)[1]
    if f"{a.approle_mount}/" not in auths.get("data", auths):
        call("POST", f"sys/auth/{a.approle_mount}", token, {"type": "approle"})
    call("POST", f"auth/{a.approle_mount}/role/{a.role}", token, {
        "token_policies": [f"{a.role}-master-key"], "token_ttl": "5m", "token_max_ttl": "10m", "token_num_uses": 3, "secret_id_num_uses": 0,
    })
    role_id = call("GET", f"auth/{a.approle_mount}/role/{a.role}/role-id", token)[1]["data"]["role_id"]
    secret_id = call("POST", f"auth/{a.approle_mount}/role/{a.role}/secret-id", token, {})[1]["data"]["secret_id"]
    print(f"BID_VAULT_ADDR={os.environ['VAULT_ADDR'].rstrip('/')}")
    print(f"BID_VAULT_TRANSIT_KEY={a.transit_key}")
    if a.transit_mount != "transit":
        print(f"BID_VAULT_TRANSIT_MOUNT={a.transit_mount}")
    if a.approle_mount != "approle":
        print(f"BID_VAULT_APPROLE_MOUNT={a.approle_mount}")
    print(f"BID_VAULT_ROLE_ID={role_id}")
    print(f"BID_VAULT_SECRET_ID={secret_id}")


def wrap(a, token):
    key = os.environ.get("BID_MASTER_KEY", "")
    try:
        raw = base64.b64decode(key, validate=True)
    except ValueError:
        raise SystemExit("BID_MASTER_KEY is not base64.")
    if len(raw) != 32:
        raise SystemExit("BID_MASTER_KEY must be the deployment's 32-byte key (base64) — wrap the existing key, never a new one.")
    out = call("POST", f"{a.transit_mount}/encrypt/{a.transit_key}", token, {"plaintext": base64.b64encode(raw).decode()})[1]
    print(f"BID_MASTER_KEY_WRAPPED={out['data']['ciphertext']}")


def check(a):
    login = call("POST", f"auth/{a.approle_mount}/login", None,
                 {"role_id": os.environ["BID_VAULT_ROLE_ID"], "secret_id": os.environ["BID_VAULT_SECRET_ID"]})[1]
    token = login["auth"]["client_token"]
    try:
        plain = call("POST", f"{a.transit_mount}/decrypt/{a.transit_key}", token, {"ciphertext": os.environ["BID_MASTER_KEY_WRAPPED"]})[1]
        ok = len(base64.b64decode(plain["data"]["plaintext"])) == 32
    finally:
        call("POST", "auth/token/revoke-self", token, {})
    print("OK: the AppRole unwraps a 32-byte master key" if ok else "FAIL: the unwrapped value is not a 32-byte key")
    sys.exit(0 if ok else 1)


p = argparse.ArgumentParser()
p.add_argument("command", choices=["setup", "wrap", "check"])
p.add_argument("--transit-key", default=os.environ.get("BID_VAULT_TRANSIT_KEY", "blueid-master"))
p.add_argument("--role", default="blueid")
p.add_argument("--transit-mount", default=os.environ.get("BID_VAULT_TRANSIT_MOUNT", "transit"))
p.add_argument("--approle-mount", default=os.environ.get("BID_VAULT_APPROLE_MOUNT", "approle"))
p.add_argument("--ca-file", default=os.environ.get("BID_VAULT_CA_FILE"))
args = p.parse_args()
if "VAULT_ADDR" not in os.environ:
    raise SystemExit("VAULT_ADDR is required.")
CONTEXT = ssl.create_default_context(cafile=args.ca_file) if args.ca_file else ssl.create_default_context()
if args.command == "check":
    check(args)
else:
    operator = os.environ.get("VAULT_TOKEN") or sys.exit("VAULT_TOKEN (an operator token) is required for setup and wrap.")
    setup(args, operator) if args.command == "setup" else wrap(args, operator)

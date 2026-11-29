#!/usr/bin/env python3
"""Check a product application registered through BID_PRODUCT_CLIENTS_FILE against a running BlueID (docs/12 6):
discovery, a client credentials token signed with the product's key (private_key_jwt, RFC 7523) for its resource, the token's
aud/scope, and the internal API it may call. Signs with openssl (no Python packages needed).

Usage: python scripts/dev-product-check.py <client-id> <resource> "<scopes>" [issuer, default https://id.blue.test:54443]
       e.g. python scripts/dev-product-check.py bluedrive https://api.drive.blue.test "drive.read drive.write"
The key is read from deploy/dev/products/<client-id>.key.pem (scripts/dev-product-key.py).
Without the hosts-file line of docs/12 1, add --resolve id.blue.test=127.0.0.1 (like curl --resolve) as the first argument.
"""
import base64
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import socket
import uuid

TLS = ssl._create_unverified_context()  # dev Caddy's internal CA; the product itself trusts it explicitly (docs/12 3)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def assertion(client_id: str, audience: str, key: str, kid: str) -> str:
    header = b64(json.dumps({"alg": "RS256", "typ": "client-authentication+jwt", "kid": kid}).encode())
    now = int(time.time())
    claims = b64(json.dumps({"iss": client_id, "sub": client_id, "aud": audience, "jti": uuid.uuid4().hex, "iat": now, "exp": now + 120}).encode())
    signed = (header + "." + claims).encode()
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key], input=signed, check=True, capture_output=True).stdout
    return header + "." + claims + "." + b64(sig)


def post(url: str, form: dict) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=urllib.parse.urlencode(form).encode(), method="POST")
    try:
        with urllib.request.urlopen(req, context=TLS, timeout=20) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def get(url: str, token: str) -> int:
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(req, context=TLS, timeout=20) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def claims_of(jwt: str) -> dict:
    part = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def main() -> int:
    if len(sys.argv) > 2 and sys.argv[1] == "--resolve":
        name, address = sys.argv[2].split("=", 1)
        real = socket.getaddrinfo
        socket.getaddrinfo = lambda host, *a, **k: real(address if host == name else host, *a, **k)
        del sys.argv[1:3]
    if len(sys.argv) < 4:
        print(__doc__, file=sys.stderr)
        return 2
    client_id, resource, scopes = sys.argv[1], sys.argv[2], sys.argv[3]
    issuer = (sys.argv[4] if len(sys.argv) > 4 else "https://id.blue.test:54443").rstrip("/")
    key = os.path.join("deploy", "dev", "products", client_id + ".key.pem")
    kid = json.load(open(os.path.join("deploy", "dev", "products", client_id + ".jwks.json"), encoding="utf-8"))["keys"][0]["kid"]
    failed = False

    def check(ok: bool, label: str) -> None:
        nonlocal failed
        print(("PASS " if ok else "FAIL ") + label)
        failed |= not ok

    with urllib.request.urlopen(issuer + "/.well-known/openid-configuration", context=TLS, timeout=20) as r:
        discovery = json.loads(r.read())
    check(discovery["issuer"].rstrip("/") == issuer, f"discovery issuer {discovery['issuer']}")
    token_endpoint = discovery["token_endpoint"]

    def token(scope: str, res: str) -> tuple[int, dict]:
        return post(token_endpoint, {"grant_type": "client_credentials", "client_id": client_id, "scope": scope, "resource": res,
                                     "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                                     "client_assertion": assertion(client_id, discovery["issuer"], key, kid)})

    status, body = token(scopes, resource)
    check(status == 200, f"client credentials for {resource} ({status} {body.get('error', '')})")
    if status == 200:
        c = claims_of(body["access_token"])
        check(c.get("aud") in (resource, [resource]), f"aud = {c.get('aud')}")
        check(sorted(c.get("scope", "").split()) == sorted(scopes.split()), f"scope = {c.get('scope')}")

    status, body = token("internal.users.lookup", issuer + "/directory")
    check(status == 200, f"directory token with internal.users.lookup ({status} {body.get('error', '')})")
    if status == 200:
        found = get(issuer + "/internal/v1/users/by-address?address=" + urllib.parse.quote("admin@acme.test"), body["access_token"])
        check(found == 200, f"/internal/v1/users/by-address answers the product ({found})")

    status, body = token("directory.read.all", "https://api.not-registered.invalid")
    check(status == 400, f"a resource the product is not bound to is refused ({status} {body.get('error', '')})")
    print("PRODUCT CHECK: " + ("FAIL" if failed else "PASS"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

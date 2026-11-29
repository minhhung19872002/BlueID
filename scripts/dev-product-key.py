#!/usr/bin/env python3
"""Key pair of a product's application for private_key_jwt (docs/12 4): <client-id>.key.pem stays with the product,
<client-id>.jwks.json (public key only) is named by jwksFile in BID_PRODUCT_CLIENTS_FILE. Needs openssl on PATH.

Usage: python scripts/dev-product-key.py <client-id> [out-dir, default deploy/dev/products]
"""
import base64
import json
import os
import re
import subprocess
import sys


def b64url(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def main() -> int:
    if len(sys.argv) < 2 or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,62}", sys.argv[1]):
        print(__doc__, file=sys.stderr)
        return 2
    client_id = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join("deploy", "dev", "products")
    os.makedirs(out, exist_ok=True)
    key = os.path.join(out, client_id + ".key.pem")
    if os.path.exists(key):
        print(f"{key} exists: keeping it (delete it to issue a new key)")
    else:
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", key], check=True,
                       capture_output=True)
    text = subprocess.run(["openssl", "rsa", "-in", key, "-noout", "-text"], check=True, capture_output=True, text=True).stdout
    modulus = re.search(r"modulus:\s*\n((?:\s+[0-9a-f:]+\n)+)", text).group(1)
    n = int(re.sub(r"[\s:]", "", modulus), 16)
    e = int(re.search(r"publicExponent: (\d+)", text).group(1))
    jwks = {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": client_id + "-1", "n": b64url(n), "e": b64url(e)}]}
    path = os.path.join(out, client_id + ".jwks.json")
    with open(path, "w", encoding="utf-8", newline="") as f:
        json.dump(jwks, f)
    print(f"private key: {key}\npublic JWKS: {path} (kid {client_id}-1)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

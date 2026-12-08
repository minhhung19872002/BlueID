#!/usr/bin/env python3
"""Checks a deployed BlueID before and after an upgrade (docs/04 4b): nothing a product relies on may change.

  1. discovery answers with the same issuer;
  2. the signing keys (JWKS kids) of before are all still published (--save before, --compare after);
  3. every product client named with --client still starts an authorization request (registered, redirect URI exact);
  4. with BID_CHECK_USER / BID_CHECK_PASSWORD in the environment (never on the command line): that person signs in through
     the pages and the first public client (loopback redirect) gets tokens with PKCE, then refreshes them.

Usage: python scripts/ops/upgrade-check.py <url> [--issuer <expected, default url>] [--save state.json | --compare state.json]
                                          [--client <id>=<redirect>]...
  e.g. python scripts/ops/upgrade-check.py https://id.bluestar.com.vn --save .cache/upgrade/before.json \
         --client bluedrive=https://bluedrive.bluestar.com.vn/signin-oidc --client bluedrive-desktop=http://127.0.0.1/oauth/callback
BID_CHECK_INSECURE=1 skips TLS verification (local trial with Caddy's internal CA only). Exit code 0 = every check passed.
"""
import base64
import hashlib
import http.cookiejar
import json
import os
import re
import secrets
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

TLS = ssl._create_unverified_context() if os.environ.get("BID_CHECK_INSECURE") == "1" else ssl.create_default_context()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def browser():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect(), urllib.request.HTTPSHandler(context=TLS))


def call(opener, url, form=None):
    """Returns (status, location, body text) without following redirects."""
    data = None if form is None else urllib.parse.urlencode(form).encode()
    try:
        r = opener.open(urllib.request.Request(url, data=data, method="GET" if form is None else "POST"), timeout=30)
        return r.status, None, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Location"), e.read().decode(errors="replace")


def absolute(base, location):
    return urllib.parse.urljoin(base + "/", location) if location else None


def meta_refresh(html):
    m = re.search(r'http-equiv="refresh" content="0;\s*url=([^"]+)"', html, re.I)
    return m.group(1).replace("&amp;", "&") if m else None


def antiforgery(html):
    m = re.search(r'name="__RequestVerificationToken" type="hidden" value="([^"]+)"', html)
    return m.group(1) if m else None


def pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def jwt_header(token):
    part = token.split(".")[0]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def main():
    args = sys.argv[1:]
    if not args or args[0].startswith("--"):
        print(__doc__)
        return 2
    issuer = args[0].rstrip("/")
    save = compare = None
    expected = issuer
    clients = []
    i = 1
    while i < len(args):
        if args[i] == "--save":
            save = args[i + 1]
        elif args[i] == "--compare":
            compare = args[i + 1]
        elif args[i] == "--issuer":
            expected = args[i + 1].rstrip("/")
        elif args[i] == "--client":
            cid, _, redirect = args[i + 1].partition("=")
            clients.append((cid, redirect))
        else:
            print(f"unknown argument {args[i]}")
            return 2
        i += 2

    failures = []

    def check(ok, label):
        print(("ok   " if ok else "FAIL ") + label)
        if not ok:
            failures.append(label)

    op = browser()
    status, _, body = call(op, issuer + "/.well-known/openid-configuration")
    check(status == 200, f"discovery answers ({status})")
    if status != 200:
        return 1
    disco = json.loads(body)
    actual = disco.get("issuer", "").rstrip("/")
    check(actual == expected, f"issuer is {disco.get('issuer')}")
    status, _, body = call(op, disco["jwks_uri"])
    kids = sorted(k["kid"] for k in json.loads(body).get("keys", [])) if status == 200 else []
    check(status == 200 and kids, f"JWKS publishes {len(kids)} keys")

    if compare:
        with open(compare, encoding="utf-8") as f:
            before = json.load(f)
        check(before["issuer"] == actual, "same issuer as before")
        missing = [k for k in before["kids"] if k not in kids]
        check(not missing, "every signing key of before is still published" + (f" (missing {missing})" if missing else ""))

    for cid, redirect in clients:
        _, challenge = pkce()
        query = urllib.parse.urlencode({"response_type": "code", "client_id": cid, "redirect_uri": redirect, "scope": "openid",
                                        "code_challenge": challenge, "code_challenge_method": "S256", "state": "check"})
        status, location, body = call(browser(), disco["authorization_endpoint"] + "?" + query)
        target = absolute(issuer, location) or ""
        # A registered client with an exact redirect URI is sent to sign in; anything else is an error page or an error redirect.
        started = status in (302, 303) and "/login" in target and not target.startswith(redirect)
        check(started, f"client {cid} starts an authorization request ({status} {target[:80]})")

    user, password = os.environ.get("BID_CHECK_USER"), os.environ.get("BID_CHECK_PASSWORD")
    public = next(((c, r) for c, r in clients if r.startswith("http://127.0.0.1")), None)
    if user and password and public:
        signed_in_flow(issuer, disco, user, password, public, check)
    elif user and password:
        print("skip sign-in: no --client with a loopback redirect (public client)")
    else:
        print("skip sign-in: BID_CHECK_USER / BID_CHECK_PASSWORD not set")

    if save:
        with open(save, "w", encoding="utf-8", newline="") as f:
            json.dump({"issuer": actual, "kids": kids, "clients": [c for c, _ in clients]}, f, indent=2)
        print(f"saved {save}")

    print("UPGRADE CHECK: " + ("PASS" if not failures else f"FAIL ({len(failures)})"))
    return 0 if not failures else 1


def signed_in_flow(issuer, disco, user, password, client, check):
    cid, redirect = client
    op = browser()
    verifier, challenge = pkce()
    authorize = disco["authorization_endpoint"] + "?" + urllib.parse.urlencode(
        {"response_type": "code", "client_id": cid, "redirect_uri": redirect, "scope": "openid profile offline_access",
         "code_challenge": challenge, "code_challenge_method": "S256", "state": "check"})
    status, location, html = call(op, authorize)
    login = absolute(issuer, location)
    status, _, html = call(op, login)
    status, location, html = call(op, re.sub(r"(\?|$)", r"?handler=Name&", login, count=1).rstrip("&"),
                                  {"UserName": user, "__RequestVerificationToken": antiforgery(html) or ""})
    if status in (302, 303):
        status, _, html = call(op, absolute(issuer, location))
    token = antiforgery(html)
    check(token is not None and "Password" in html, "sign-in page asks for the password")
    if token is None:
        return
    status, location, html = call(op, re.sub(r"(\?|$)", r"?handler=Password&", login, count=1).rstrip("&"),
                                  {"UserName": user, "Password": password, "__RequestVerificationToken": token})
    # Follow redirects and meta-refresh pages until the loopback redirect URI receives the code.
    url = absolute(issuer, location) if status in (302, 303) else absolute(issuer, meta_refresh(html))
    for _ in range(8):
        if url is None or url.startswith(redirect):
            break
        if "/login/mfa" in url or "/login/enrol" in url:
            print("skip tokens: this person needs a second step (use a test person without MFA)")
            return
        status, location, html = call(op, url)
        url = absolute(issuer, location) if status in (302, 303) else absolute(issuer, meta_refresh(html))
    code = urllib.parse.parse_qs(urllib.parse.urlparse(url or "").query).get("code", [None])[0]
    check(code is not None, f"{cid} receives an authorization code")
    if code is None:
        return
    status, _, body = call(browser(), disco["token_endpoint"], {"grant_type": "authorization_code", "client_id": cid, "code": code,
                                                               "redirect_uri": redirect, "code_verifier": verifier})
    tokens = json.loads(body) if status == 200 else {}
    check(status == 200 and "access_token" in tokens and "id_token" in tokens, f"code redeemed for tokens ({status})")
    if "refresh_token" in tokens:
        status, _, body = call(browser(), disco["token_endpoint"], {"grant_type": "refresh_token", "client_id": cid,
                                                                   "refresh_token": tokens["refresh_token"]})
        refreshed = json.loads(body) if status == 200 else {}
        check("access_token" in refreshed, f"refresh token works ({status})")
        # The refresh token rotates: the caller gets the live one.
        tokens = {**tokens, **refreshed}
    if "id_token" in tokens:
        print(f"     id_token signed with kid {jwt_header(tokens['id_token']).get('kid')}")
    return tokens


if __name__ == "__main__":
    sys.exit(main())

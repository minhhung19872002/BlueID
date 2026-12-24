import { describe, expect, it } from "vitest";
import { BlueIdClient, BlueIdError, mergeClaims, parseChallenge } from "../src/index";

const issuer = "https://id.blue.test/";

function b64url(s: string): string {
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function memoryStorage() {
  const m = new Map<string, string>();
  return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k) };
}

/** A fake BlueID: discovery, token endpoint and one API; records requests. */
function fakeBlueId(opts: { api?: (auth: string | null) => Response } = {}) {
  const calls: { url: string; body?: URLSearchParams }[] = [];
  let refreshCount = 0;
  const fetchImpl = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    const body = init?.body instanceof URLSearchParams ? init.body : undefined;
    calls.push({ url, body });
    if (url.endsWith("/.well-known/openid-configuration")) {
      return Response.json({
        issuer,
        authorization_endpoint: issuer + "connect/authorize",
        token_endpoint: issuer + "connect/token",
        end_session_endpoint: issuer + "connect/endsession",
        revocation_endpoint: issuer + "connect/revoke",
      });
    }

    if (url.endsWith("/connect/token")) {
      if (body?.get("grant_type") === "refresh_token") {
        refreshCount++;
        await new Promise((r) => setTimeout(r, 10));
        if (body.get("refresh_token") === "revoked") return Response.json({ error: "invalid_grant" }, { status: 400 });
        return Response.json({ access_token: `at-${refreshCount + 1}`, refresh_token: `rt-${refreshCount + 1}`, expires_in: 3600 });
      }

      const idToken = `x.${b64url(JSON.stringify({ nonce: pendingNonce }))}.y`;
      return Response.json({ access_token: "at-1", refresh_token: "rt-1", id_token: idToken, expires_in: 3600 });
    }

    if (url.endsWith("/connect/revoke")) return new Response(null, { status: 200 });
    if (url.startsWith("https://api.test/")) return (opts.api ?? (() => new Response("ok")))(new Headers(init?.headers).get("Authorization"));
    return new Response(null, { status: 404 });
  };
  let pendingNonce = "";
  return {
    fetchImpl,
    calls,
    setNonce: (n: string) => (pendingNonce = n),
    refreshes: () => refreshCount,
  };
}

async function signedIn(fake: ReturnType<typeof fakeBlueId>, now = () => Date.now()) {
  const storage = memoryStorage();
  const client = new BlueIdClient({
    issuer, clientId: "spa", redirectUri: "https://app.test/cb", scope: "openid offline_access mail.read", resource: "https://api.test",
    fetch: fake.fetchImpl, storage, navigate: () => undefined, now,
  });
  const href = new URL(await client.signIn({ navigate: false }));
  fake.setNonce(href.searchParams.get("nonce")!);
  await client.handleCallback(`https://app.test/cb?code=c1&state=${href.searchParams.get("state")}&iss=${encodeURIComponent(issuer)}`);
  return { client, href, storage };
}

describe("@blueid/client", () => {
  it("asks for code + PKCE S256 with the resource and declares cp1", async () => {
    const fake = fakeBlueId();
    const { href } = await signedIn(fake);
    expect(href.searchParams.get("response_type")).toBe("code");
    expect(href.searchParams.get("code_challenge_method")).toBe("S256");
    expect(href.searchParams.get("code_challenge")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(href.searchParams.get("resource")).toBe("https://api.test");
    expect(JSON.parse(href.searchParams.get("claims")!)).toEqual({ access_token: { xms_cc: { values: ["cp1"] } } });
    const token = fake.calls.find((c) => c.body?.get("grant_type") === "authorization_code")!.body!;
    expect(token.get("code_verifier")).toMatch(/^[A-Za-z0-9_-]{43,128}$/);
    expect(token.get("resource")).toBe("https://api.test");
  });

  it("refuses a callback whose state does not match", async () => {
    const fake = fakeBlueId();
    const client = new BlueIdClient({ issuer, clientId: "spa", redirectUri: "https://app.test/cb", scope: "openid", fetch: fake.fetchImpl, storage: memoryStorage() });
    await client.signIn({ navigate: false });
    await expect(client.handleCallback("https://app.test/cb?code=c&state=forged")).rejects.toMatchObject({ code: "state_mismatch" });
  });

  it("refreshes once for parallel callers when the token is about to expire", async () => {
    const fake = fakeBlueId();
    let now = Date.now();
    const { client } = await signedIn(fake, () => now);
    now += 3600 * 1000;
    const [a, b] = await Promise.all([client.getAccessToken(), client.getAccessToken()]);
    expect(a).toBe("at-2");
    expect(b).toBe("at-2");
    expect(fake.refreshes()).toBe(1);
  });

  it("sends the person back to BlueID with the API's claims on insufficient_claims", async () => {
    const demand = JSON.stringify({ access_token: { nbf: { essential: true, value: "1767225600" } } });
    const fake = fakeBlueId({
      api: () => new Response(null, {
        status: 401,
        headers: { "WWW-Authenticate": `Bearer error="insufficient_claims", error_description="token revoked: user_disabled", claims="${b64url(demand)}"` },
      }),
    });
    const { client } = await signedIn(fake);
    let seen: string | undefined;
    const res = await client.fetch("https://api.test/mail", { onReChallenge: (c) => void (seen = c.claims) });
    expect(res.status).toBe(401);
    expect(seen).toBe(demand);
    expect(client.signedIn).toBe(false);
    const again = new URL(await client.signIn({ claims: seen, navigate: false }));
    expect(JSON.parse(again.searchParams.get("claims")!)).toEqual({
      access_token: { xms_cc: { values: ["cp1"] }, nbf: { essential: true, value: "1767225600" } },
    });
  });

  it("forgets the tokens when the refresh chain was revoked", async () => {
    const fake = fakeBlueId();
    let now = Date.now();
    const { client } = await signedIn(fake, () => now);
    (client as unknown as { tokens: { refreshToken: string } }).tokens.refreshToken = "revoked";
    now += 3600 * 1000;
    await expect(client.getAccessToken()).rejects.toBeInstanceOf(BlueIdError);
    expect(client.signedIn).toBe(false);
  });

  it("parses the challenge BlueID.AspNetCore writes", () => {
    const claims = JSON.stringify({ access_token: { nbf: { essential: true, value: "1" } } });
    expect(parseChallenge(`Bearer error="insufficient_claims", error_description="token revoked: sessions_revoked", claims="${b64url(claims)}"`)).toEqual({
      error: "insufficient_claims",
      description: "token revoked: sessions_revoked",
      claims,
    });
    expect(parseChallenge("Bearer")).toBeUndefined();
    expect(parseChallenge('Basic realm="x"')).toBeUndefined();
    expect(mergeClaims()).toBe('{"access_token":{"xms_cc":{"values":["cp1"]}}}');
  });

  it("asks for the metadata again after a lost connection", async () => {
    const fake = fakeBlueId();
    let offline = true;
    const client = new BlueIdClient({
      issuer, clientId: "spa", redirectUri: "https://app.test/cb", scope: "openid", storage: memoryStorage(),
      fetch: (i, init) => (offline ? Promise.reject(new TypeError("Failed to fetch")) : fake.fetchImpl(i, init)),
    });
    await expect(client.signIn({ navigate: false })).rejects.toBeInstanceOf(TypeError);
    offline = false;
    expect(await client.signIn({ navigate: false })).toContain("/connect/authorize");
  });

  it("refreshes again after a refresh without a session failed", async () => {
    const fake = fakeBlueId();
    const { client } = await signedIn(fake);
    const inner = client as unknown as { tokens: unknown };
    const tokens = inner.tokens;
    inner.tokens = undefined;
    await expect(client.refresh()).rejects.toMatchObject({ code: "login_required" });
    inner.tokens = tokens;
    expect((await client.refresh()).accessToken).toBe("at-2");
  });

  it("stays signed out when a refresh was under way", async () => {
    const fake = fakeBlueId();
    const { client } = await signedIn(fake);
    const refresh = client.refresh();
    const outcome = expect(refresh).rejects.toMatchObject({ code: "login_required" });
    await client.signOut({ navigate: false });
    await outcome;
    expect(client.signedIn).toBe(false);
  });

  it("revokes the refresh token and ends the BlueID session on sign-out", async () => {
    const fake = fakeBlueId();
    const { client } = await signedIn(fake);
    const href = new URL((await client.signOut({ navigate: false }))!);
    expect(href.pathname).toBe("/connect/endsession");
    expect(href.searchParams.get("id_token_hint")).not.toBeNull();
    expect(fake.calls.some((c) => c.url.endsWith("/connect/revoke") && c.body?.get("token") === "rt-1")).toBe(true);
    expect(client.signedIn).toBe(false);
  });
});

/**
 * @blueid/client — BlueID for single-page and progressive web apps without a BFF (docs/05 11).
 * Authorization Code + PKCE (S256), refresh tokens (rotated by BlueID), and the re-challenge of docs/05 7.6:
 * an API answering 401 `insufficient_claims` sends the person back to BlueID with the claims it names.
 * No dependencies; uses fetch, Web Crypto and sessionStorage, which a test can replace.
 */

export interface BlueIdClientOptions {
  /** BlueID's issuer, as in its discovery document. */
  issuer: string;
  clientId: string;
  redirectUri: string;
  /** Space-separated scopes, e.g. "openid profile offline_access mail.read". */
  scope: string;
  /** The resource (API) the access token is for: its "aud". */
  resource?: string;
  postLogoutRedirectUri?: string;
  /** Replaceable for tests and non-browser hosts. */
  fetch?: typeof fetch;
  storage?: Pick<Storage, "getItem" | "setItem" | "removeItem">;
  navigate?: (url: string) => void;
  /** Refresh this many seconds before the access token expires (default 60). */
  refreshLeewaySeconds?: number;
  now?: () => number;
}

export interface Tokens {
  accessToken: string;
  refreshToken?: string;
  idToken?: string;
  /** Milliseconds since the epoch. */
  expiresAt: number;
  scope?: string;
}

export interface Challenge {
  error: string;
  description?: string;
  /** Decoded `claims` request (JSON text) of an insufficient_claims challenge. */
  claims?: string;
}

interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  end_session_endpoint?: string;
  revocation_endpoint?: string;
}

interface PendingSignIn {
  state: string;
  nonce: string;
  verifier: string;
  returnTo?: string;
}

export class BlueIdError extends Error {
  constructor(
    public readonly code: string,
    message?: string,
  ) {
    super(message ?? code);
    this.name = "BlueIdError";
  }
}

/** The client capability every @blueid/client app declares (docs/05 5.3): it handles re-challenges. */
export const CLIENT_CAPABILITIES = { access_token: { xms_cc: { values: ["cp1"] } } };

const PENDING_KEY = "blueid.pending";

export class BlueIdClient {
  private readonly o: Required<Pick<BlueIdClientOptions, "refreshLeewaySeconds">> & BlueIdClientOptions;
  private discovery?: Promise<Discovery>;
  private tokens?: Tokens;
  private refreshing?: Promise<Tokens>;

  constructor(options: BlueIdClientOptions) {
    this.o = { refreshLeewaySeconds: 60, ...options };
  }

  private get http(): typeof fetch {
    return this.o.fetch ?? fetch.bind(globalThis);
  }

  private get storage() {
    return this.o.storage ?? sessionStorage;
  }

  private now(): number {
    return this.o.now ? this.o.now() : Date.now();
  }

  private metadata(): Promise<Discovery> {
    if (this.discovery) return this.discovery;
    const loading = (async () => {
      const base = this.o.issuer.endsWith("/") ? this.o.issuer : this.o.issuer + "/";
      const res = await this.http(base + ".well-known/openid-configuration");
      if (!res.ok) throw new BlueIdError("discovery_failed", `discovery: HTTP ${res.status}`);
      const d = (await res.json()) as Discovery;
      if (d.issuer.replace(/\/$/, "") !== this.o.issuer.replace(/\/$/, "")) throw new BlueIdError("issuer_mismatch");
      return d;
    })();
    this.discovery = loading;
    // One lost connection must not last: the next call asks again.
    loading.catch(() => {
      if (this.discovery === loading) this.discovery = undefined;
    });
    return loading;
  }

  /** Builds the authorization request and stores what the callback needs; navigates unless told not to. */
  async signIn(opts: { claims?: string; returnTo?: string; prompt?: string; loginHint?: string; navigate?: boolean } = {}): Promise<string> {
    const d = await this.metadata();
    const verifier = randomString(64);
    const pending: PendingSignIn = { state: randomString(32), nonce: randomString(32), verifier, returnTo: opts.returnTo };
    this.storage.setItem(PENDING_KEY, JSON.stringify(pending));
    const url = new URL(d.authorization_endpoint);
    const p = url.searchParams;
    p.set("response_type", "code");
    p.set("client_id", this.o.clientId);
    p.set("redirect_uri", this.o.redirectUri);
    p.set("scope", this.o.scope);
    p.set("state", pending.state);
    p.set("nonce", pending.nonce);
    p.set("code_challenge", await s256(verifier));
    p.set("code_challenge_method", "S256");
    p.set("claims", mergeClaims(opts.claims));
    if (this.o.resource) p.set("resource", this.o.resource);
    if (opts.prompt) p.set("prompt", opts.prompt);
    if (opts.loginHint) p.set("login_hint", opts.loginHint);
    const href = url.toString();
    if (opts.navigate !== false) (this.o.navigate ?? ((u) => window.location.assign(u)))(href);
    return href;
  }

  /** Completes the sign-in on the redirect URI; returns where the app wanted to go. */
  async handleCallback(callbackUrl: string): Promise<{ tokens: Tokens; returnTo?: string }> {
    const raw = this.storage.getItem(PENDING_KEY);
    this.storage.removeItem(PENDING_KEY);
    const q = new URL(callbackUrl).searchParams;
    if (q.get("error")) throw new BlueIdError(q.get("error")!, q.get("error_description") ?? undefined);
    if (!raw) throw new BlueIdError("no_pending_sign_in");
    const pending = JSON.parse(raw) as PendingSignIn;
    // RFC 9700 4.7: the state ties the answer to this browser's request.
    if (!q.get("state") || q.get("state") !== pending.state) throw new BlueIdError("state_mismatch");
    const d = await this.metadata();
    if (q.get("iss") && q.get("iss")!.replace(/\/$/, "") !== d.issuer.replace(/\/$/, "")) throw new BlueIdError("issuer_mismatch");
    const code = q.get("code");
    if (!code) throw new BlueIdError("invalid_response");
    const body: Record<string, string> = {
      grant_type: "authorization_code",
      code,
      redirect_uri: this.o.redirectUri,
      client_id: this.o.clientId,
      code_verifier: pending.verifier,
    };
    if (this.o.resource) body.resource = this.o.resource;
    const tokens = await this.tokenRequest(body);
    if (tokens.idToken && idTokenNonce(tokens.idToken) !== pending.nonce) throw new BlueIdError("nonce_mismatch");
    this.tokens = tokens;
    return { tokens, returnTo: pending.returnTo };
  }

  /** A valid access token, refreshed when about to expire (one refresh at a time: BlueID rotates refresh tokens). */
  async getAccessToken(): Promise<string> {
    const t = this.tokens;
    if (!t) throw new BlueIdError("not_signed_in");
    if (t.expiresAt - this.o.refreshLeewaySeconds * 1000 > this.now()) return t.accessToken;
    return (await this.refresh()).accessToken;
  }

  refresh(): Promise<Tokens> {
    if (this.refreshing) return this.refreshing;
    const running = (async () => {
      const before = this.tokens;
      try {
        const rt = before?.refreshToken;
        if (!rt) throw new BlueIdError("login_required");
        const body: Record<string, string> = { grant_type: "refresh_token", refresh_token: rt, client_id: this.o.clientId };
        if (this.o.resource) body.resource = this.o.resource;
        const next = await this.tokenRequest(body);
        if (this.tokens !== before) {
          // Signed out (or in again) meanwhile: this answer must not bring the old sign-in back.
          if (!this.tokens) throw new BlueIdError("login_required");
          return this.tokens;
        }

        this.tokens = { ...next, refreshToken: next.refreshToken ?? rt, idToken: next.idToken ?? before?.idToken };
        return this.tokens;
      } catch (e) {
        // invalid_grant: the chain was revoked (sign-out elsewhere, password change, reuse); sign in again.
        if (e instanceof BlueIdError && e.code === "invalid_grant" && this.tokens === before) this.tokens = undefined;
        throw e;
      }
    })();
    this.refreshing = running;
    const done = () => {
      if (this.refreshing === running) this.refreshing = undefined;
    };
    running.then(done, done);
    return running;
  }

  /**
   * fetch with the access token. A 401 insufficient_claims (docs/05 7.6) means the token was issued before a revocation:
   * the person signs in again with the claims the API named (onReChallenge decides; default = sign in now).
   */
  async fetch(input: RequestInfo | URL, init: RequestInit & { onReChallenge?: (c: Challenge) => Promise<void> | void } = {}): Promise<Response> {
    const send = async (token: string) => {
      const headers = new Headers(init.headers);
      headers.set("Authorization", `Bearer ${token}`);
      return this.http(input, { ...init, headers });
    };
    let res = await send(await this.getAccessToken());
    if (res.status !== 401) return res;
    const challenge = parseChallenge(res.headers.get("WWW-Authenticate"));
    if (challenge?.error === "insufficient_claims") {
      this.tokens = undefined;
      const handler = init.onReChallenge ?? (async (c: Challenge) => void (await this.signIn({ claims: c.claims, returnTo: currentLocation() })));
      await handler(challenge);
      return res;
    }

    if (challenge?.error === "invalid_token" && this.tokens?.refreshToken) {
      // The token expired between the check and the call: one refresh, one retry.
      res = await send((await this.refresh()).accessToken);
    }

    return res;
  }

  /** Ends the BlueID session too (RP-initiated logout) and forgets the tokens. */
  async signOut(opts: { navigate?: boolean } = {}): Promise<string | undefined> {
    // Forgotten first: signed out here even when BlueID cannot be reached, and a refresh under way cannot undo it.
    const { idToken, refreshToken } = this.tokens ?? {};
    this.tokens = undefined;
    const d = await this.metadata();
    if (refreshToken && d.revocation_endpoint) {
      await this.http(d.revocation_endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ token: refreshToken, token_type_hint: "refresh_token", client_id: this.o.clientId }),
      }).catch(() => undefined);
    }

    if (!d.end_session_endpoint) return undefined;
    const url = new URL(d.end_session_endpoint);
    url.searchParams.set("client_id", this.o.clientId);
    if (idToken) url.searchParams.set("id_token_hint", idToken);
    if (this.o.postLogoutRedirectUri) url.searchParams.set("post_logout_redirect_uri", this.o.postLogoutRedirectUri);
    const href = url.toString();
    if (opts.navigate !== false) (this.o.navigate ?? ((u) => window.location.assign(u)))(href);
    return href;
  }

  get signedIn(): boolean {
    return this.tokens !== undefined;
  }

  private async tokenRequest(body: Record<string, string>): Promise<Tokens> {
    const d = await this.metadata();
    const res = await this.http(d.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: new URLSearchParams(body),
    });
    const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) throw new BlueIdError(String(json.error ?? "token_request_failed"), json.error_description as string | undefined);
    if (typeof json.access_token !== "string") throw new BlueIdError("invalid_response");
    return {
      accessToken: json.access_token,
      refreshToken: typeof json.refresh_token === "string" ? json.refresh_token : undefined,
      idToken: typeof json.id_token === "string" ? json.id_token : undefined,
      expiresAt: this.now() + (typeof json.expires_in === "number" ? json.expires_in : 300) * 1000,
      scope: typeof json.scope === "string" ? json.scope : undefined,
    };
  }
}

/** Parses a Bearer WWW-Authenticate header (RFC 6750 3); `claims` is base64url-decoded (docs/05 7.6). */
export function parseChallenge(header: string | null | undefined): Challenge | undefined {
  if (!header) return undefined;
  const m = /^\s*Bearer\s+(.*)$/i.exec(header);
  if (!m) return undefined;
  const params: Record<string, string> = {};
  for (const p of m[1].matchAll(/([a-zA-Z_]+)\s*=\s*"((?:[^"\\]|\\.)*)"/g)) params[p[1].toLowerCase()] = p[2].replace(/\\(.)/g, "$1");
  if (!params.error) return undefined;
  let claims: string | undefined;
  if (params.claims) {
    try {
      claims = base64UrlDecode(params.claims);
      JSON.parse(claims);
    } catch {
      claims = undefined;
    }
  }

  return { error: params.error, description: params.error_description, claims };
}

/** The `claims` request parameter: the API's demand (if any) plus this client's capability (cp1). */
export function mergeClaims(demand?: string): string {
  const merged: { access_token: Record<string, unknown> } = { access_token: { ...CLIENT_CAPABILITIES.access_token } };
  if (demand) {
    const parsed = JSON.parse(demand) as { access_token?: Record<string, unknown> };
    Object.assign(merged.access_token, parsed.access_token ?? {});
  }

  return JSON.stringify(merged);
}

function currentLocation(): string | undefined {
  return typeof window === "undefined" ? undefined : window.location.pathname + window.location.search;
}

function randomString(bytes: number): string {
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b);
  return base64UrlEncode(b);
}

async function s256(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64UrlEncode(new Uint8Array(digest));
}

function base64UrlEncode(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecode(s: string): string {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=");
  const bin = atob(b64);
  return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
}

/**
 * The nonce of an ID token. The token came straight from the token endpoint over TLS, so OIDC Core 3.1.3.7 (6) lets the
 * client rely on TLS instead of checking the signature; the nonce still ties it to this sign-in.
 */
function idTokenNonce(idToken: string): string | undefined {
  const part = idToken.split(".")[1];
  if (!part) return undefined;
  try {
    return (JSON.parse(base64UrlDecode(part)) as { nonce?: string }).nonce;
  } catch {
    return undefined;
  }
}

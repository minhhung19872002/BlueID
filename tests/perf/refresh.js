// Token issuance by refresh (PROMPT 7): >= 500 per second. Each virtual user owns one rotating refresh-token chain
// (tests/perf/prepare.py); a reused token would revoke its chain, so a chain is only ever used by its own user.
import http from 'k6/http';
import { check } from 'k6';
import encoding from 'k6/encoding';

const base = __ENV.BASE || 'http://host.docker.internal:5190';
// PUBLIC=1: a public application's chains (no client secret), tests/perf/prepare.py public.
const publicClient = __ENV.PUBLIC === '1';
const tokens = JSON.parse(open(publicClient ? '/perf/out/tokens-public.json' : '/perf/out/tokens.json'));
const basic = publicClient ? null : 'Basic ' + encoding.b64encode(`${tokens.client_id}:${tokens.client_secret}`);
// CHAINS = how many chains (virtual users), OFFSET = first chain: a chain is spent by one run (it rotates).
const offset = parseInt(__ENV.OFFSET || '0', 10);
const chains = parseInt(__ENV.CHAINS || String(tokens.refresh.length), 10);
export const options = {
  insecureSkipTLSVerify: true,
  // HOST_IP: reach a proxy that only answers to its own name (HOST_NAME, default "localhost") without a DNS entry for it.
  hosts: __ENV.HOST_IP ? { [__ENV.HOST_NAME || 'localhost']: __ENV.HOST_IP } : {},
  scenarios: { refresh: { executor: 'per-vu-iterations', vus: chains, iterations: 600, maxDuration: '3m' } },
  thresholds: { http_reqs: ['rate>=500'], checks: ['rate>0.999'] },
};

let current = null;
let reported = false;
export default function () {
  if (current === null) current = tokens.refresh[offset + __VU - 1];
  const body = { grant_type: 'refresh_token', refresh_token: current };
  if (publicClient) body.client_id = tokens.client_id;
  const r = http.post(`${base}/connect/token`, body, { headers: basic ? { Authorization: basic } : {}, tags: { name: 'refresh' } });
  const ok = check(r, { 'new tokens': (x) => x.status === 200 && x.json('refresh_token') !== undefined });
  if (ok) current = r.json('refresh_token');
  else if (!reported) { reported = true; console.warn(`VU ${__VU} iteration ${__ITER}: ${r.status} ${String(r.body).substring(0, 160)}`); }
}

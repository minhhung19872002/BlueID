// Sign-in page (PROMPT 7): p95 < 300 ms. Run: docker run --rm -v "$PWD/tests/perf:/perf" grafana/k6 run /perf/login.js
import http from 'k6/http';
import { check } from 'k6';

const base = __ENV.BASE || 'http://host.docker.internal:5190';
export const options = {
  scenarios: { page: { executor: 'constant-arrival-rate', rate: 200, timeUnit: '1s', duration: '60s', preAllocatedVUs: 50, maxVUs: 200 } },
  thresholds: { 'http_req_duration{name:login}': ['p(95)<300'], checks: ['rate>0.999'] },
};

// Many people behind the trusted proxy (X-Forwarded-For): the per-address sign-in limit (300/min) is not what is measured here,
// it is tested by guessing.js.
export default function () {
  const ip = `198.51.100.${(__VU * 31 + __ITER) % 250 + 1}`.replace('100.', `${100 + (__ITER % 2)}.`);
  const r = http.get(`${base}/login?ui_locales=en`, { tags: { name: 'login' }, headers: { 'X-Forwarded-For': ip } });
  check(r, { 'login page 200': (x) => x.status === 200 && x.body.includes('__RequestVerificationToken') });
}

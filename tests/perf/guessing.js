// Anti-guessing (PROMPT 7): one address spraying passwords at many names is stopped by the per-address limit, while real
// people at other addresses keep signing in. Run against the measurement web (tests/perf/prepare.py).
import http from 'k6/http';
import { check } from 'k6';
import { Counter } from 'k6/metrics';

const base = __ENV.BASE || 'http://host.docker.internal:5190';
const user = __ENV.REAL_USER || 'admin@acme.test';
const password = __ENV.REAL_PASSWORD;
const limited = new Counter('attacker_limited');
const attempts = new Counter('attacker_attempts');
export const options = {
  scenarios: {
    attacker: { executor: 'constant-arrival-rate', rate: 30, timeUnit: '1s', duration: '40s', preAllocatedVUs: 20, exec: 'attack' },
    people: { executor: 'constant-arrival-rate', rate: 2, timeUnit: '1s', duration: '40s', preAllocatedVUs: 10, exec: 'person', startTime: '10s' },
  },
  thresholds: {
    'checks{who:person}': ['rate==1'],
    attacker_limited: ['count>400'],
  },
};

function token(body) {
  const m = body.match(/name="__RequestVerificationToken" type="hidden" value="([^"]+)"/);
  return m ? m[1] : '';
}

export function attack() {
  const headers = { 'X-Forwarded-For': '203.0.113.66' };
  const page = http.get(`${base}/login?ui_locales=en`, { headers });
  attempts.add(1);
  if (page.status === 429) { limited.add(1); return; }
  const name = `user${Math.floor(Math.random() * 100000)}@acme.test`;
  const step = http.post(`${base}/login?handler=Name&ui_locales=en`, { UserName: name, __RequestVerificationToken: token(page.body) }, { headers, redirects: 0 });
  if (step.status === 429) { limited.add(1); return; }
  const r = http.post(`${base}/login?handler=Password&ui_locales=en`,
    { UserName: name, Password: 'Spring2026!', __RequestVerificationToken: token(step.body) }, { headers, redirects: 0 });
  if (r.status === 429) limited.add(1);
}

export function person() {
  const jar = http.cookieJar();
  jar.clear(base);
  const headers = { 'X-Forwarded-For': `192.0.2.${(__ITER % 200) + 1}` };
  const page = http.get(`${base}/login?ui_locales=en`, { headers });
  const step = http.post(`${base}/login?handler=Name&ui_locales=en`, { UserName: user, __RequestVerificationToken: token(page.body) }, { headers, redirects: 0 });
  const r = http.post(`${base}/login?handler=Password&ui_locales=en`,
    { UserName: user, Password: password, __RequestVerificationToken: token(step.body) }, { headers, redirects: 0 });
  check(r, { 'a real person signs in during the attack': (x) => x.status === 302 && (x.headers.Location || '').startsWith('/portal') }, { who: 'person' });
}

// Directory API on a 100 000-person tenant (PROMPT 7): p95 < 200 ms. Pages, a filter, one person, a search.
import http from 'k6/http';
import { check } from 'k6';

const base = __ENV.API || 'http://host.docker.internal:5191';
const tokens = JSON.parse(open('/perf/out/tokens.json'));
const auth = { headers: { Authorization: `Bearer ${tokens.directory}` } };
export const options = {
  scenarios: { reads: { executor: 'constant-arrival-rate', rate: 100, timeUnit: '1s', duration: '60s', preAllocatedVUs: 50, maxVUs: 200 } },
  thresholds: { 'http_req_duration{kind:directory}': ['p(95)<200'], checks: ['rate>0.999'] },
};

const queries = [
  '/directory/v1/users?top=50',
  '/directory/v1/users?top=50&filter=' + encodeURIComponent('department eq "Sales"'),
  '/directory/v1/users?top=20&filter=' + encodeURIComponent('userPrincipalName sw "x3.an"'),
  '/directory/v1/users?top=50&count=true',
  '/directory/v1/groups?top=50',
];

export default function () {
  const q = queries[Math.floor(Math.random() * queries.length)];
  const r = http.get(base + q, Object.assign({ tags: { kind: 'directory' } }, auth));
  check(r, { 'directory 200': (x) => x.status === 200 });
}

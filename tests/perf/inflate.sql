-- Measurement data only (tests/perf, never a live database): makes acme.test a 100 000-person tenant by copying its
-- directory-synced people nine times under new names (x1.…, x2.…). Bypasses the application on purpose: this is load
-- for the measurement database, created and dropped by tests/perf/prepare.py.
INSERT INTO directory.users (id, user_principal_name, display_name, given_name, family_name, job_title, department, employee_id, account_type,
    source, status, locale, time_zone, security_stamp, tenant_id, created_at, updated_at, display_name_skeleton, upn_skeleton)
SELECT gen_random_uuid(), 'x' || n || '.' || u.user_principal_name, u.display_name || ' ' || n, u.given_name, u.family_name, u.job_title, u.department,
       'X' || n || coalesce(u.employee_id, ''), u.account_type, 'SCIM', u.status, u.locale, u.time_zone, md5(random()::text), u.tenant_id,
       now(), now(), u.display_name_skeleton || n, 'x' || n || '.' || u.upn_skeleton
FROM directory.users u CROSS JOIN generate_series(1, 9) AS n
WHERE u.source = 'LDAP_SYNC' AND u.deleted_at IS NULL
  AND u.tenant_id = (SELECT tenant_id FROM tenant.domains WHERE domain = 'acme.test' AND deleted_at IS NULL);

INSERT INTO directory.user_addresses (id, user_id, address, type, tenant_id, created_at, updated_at)
SELECT gen_random_uuid(), u.id, u.user_principal_name, 'PRIMARY', u.tenant_id, now(), now()
FROM directory.users u
WHERE u.user_principal_name LIKE 'x_.%' AND u.deleted_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM directory.user_addresses a WHERE a.user_id = u.id);

ANALYZE;
SELECT count(*) AS acme_people FROM directory.users
WHERE tenant_id = (SELECT tenant_id FROM tenant.domains WHERE domain = 'acme.test' AND deleted_at IS NULL) AND deleted_at IS NULL;

-- Run by restore.sh on a freshly restored BlueID database (docs/03 3, docs/00 D150, BUG-181). Products have already seen events and delta
-- tokens with higher numbers than the backup knows. Counting on from the backup would give the same numbers to new changes: products
-- skip an event whose bid_seq is not above the last one (a user.disabled, say), and a delta would leave changes out.
-- So every counter jumps far ahead (gaps are allowed, docs/05 7.1), and the numbers that were given out after the backup are noted:
-- a delta token from there gets 410 delta_token_expired, and the product synchronises from the start.
INSERT INTO directory.change_log (tenant_id, object_type, object_id, change, change_seq, occurred_at, payload)
SELECT tenant_id, 'restore', tenant_id, 'restored', last_seq + 1000000, now(), jsonb_build_object('from', last_seq)
FROM directory.tenant_sequences;
UPDATE directory.tenant_sequences SET last_seq = last_seq + 1000000;

-- Also those without an event so far: their first ones may have been sent after the backup.
INSERT INTO events.subject_sequences (subject_type, subject_id, last_seq)
SELECT 'user', id, 0 FROM directory.users
UNION ALL SELECT 'group', id, 0 FROM directory.groups
UNION ALL SELECT 'org_unit', id, 0 FROM directory.org_units
UNION ALL SELECT 'tenant', id, 0 FROM tenant.tenants
ON CONFLICT (subject_type, subject_id) DO NOTHING;
UPDATE events.subject_sequences SET last_seq = last_seq + 1000000;

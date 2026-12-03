-- Step ATP-4: unified ATP score, response and security incidents
-- (docs/plan/steps/44-atp-score-response-incidents.md §3, A1, A5–A7; ADR-0115, ADR-0116).
-- Migration 51.
--
-- What changes (no new table: 201 tables, 43 partitioned):
--   * security_incidents: appended ENUM values (append-only vocabularies, ADR-0075) — `category`
--     + `email_threat`, `subject_type` + `message`, `origin` + `policy` (A6). The generated
--     `active_marker` and the one-active-incident unique key are unchanged.
--   * email_messages.atp_severity ENUM('low','medium','high','critical') NULL (after
--     `risk_score`; A7): the ATP severity of the deciding risk revision's level, written by the
--     policy-engine at evaluation next to `risk_score`. No index (the explorer filter is a
--     residual predicate), no backfill: messages evaluated before ATP-4 keep NULL.
--   * RBAC data (section 3): permissions `threat_incidents:read` / `threat_incidents:manage`
--     (category `threat_incidents`) and their idempotent, additive grants.
--
-- No content: an enum on the message row, enum values and permission rows. Incidents of category
-- `email_threat` store codes, ids and public ids only (never subject, addresses, body or
-- attachment names). Organization purge: `email_messages` is pruned with its partitions; the
-- incident tables are already covered by docs/runbooks/organization-deletion.md (8.4).
--
-- Locking (online DDL; MySQL 8.4):
--   1. Appending ENUM values at the end of the list (fewer than 256 members, so the 1-byte storage
--      is unchanged) is a metadata-only change: ALGORITHM=INSTANT.
--   2. ADD COLUMN … NULL on the partitioned email_messages (ADR-0014): ALGORITHM=INSTANT
--      (metadata only, every partition; verified by the clean-schema check).
--   3. Data only (two permission rows, a handful of role_permissions rows).
--
-- Deploy order: this migration, then the email-worker, policy-engine, webhook-worker,
-- notification-worker, api and portal of ATP-4. Older releases never write the new values or the
-- column, and read the unknown category/subject/origin as unknown (consumers ignore them).
--
-- Rollback (never automatic; after rolling those services back to ATP-3 and deleting or closing
-- the `email_threat` incidents):
--   DELETE e FROM security_incident_events e JOIN security_incidents i ON i.id = e.incident_id
--     WHERE i.category = 'email_threat';   -- and the same for security_incident_links
--   DELETE FROM security_incidents WHERE category = 'email_threat' OR origin = 'policy';
--   ALTER TABLE email_messages DROP COLUMN atp_severity, ALGORITHM=INSTANT;
--   The appended ENUM values may stay (append-only; an older release never writes them).
--   RBAC: DELETE the role_permissions rows of threat_incidents:read and threat_incidents:manage,
--   then their permissions rows (custom roles lose them too); delete the migration's
--   `_prisma_migrations` row.

-- 1. security_incidents: appended category, subject type and origin (A6).
ALTER TABLE `security_incidents`
    MODIFY `category` ENUM('account_takeover', 'email_threat') NOT NULL,
    MODIFY `subject_type` ENUM('ato_account', 'message') NOT NULL,
    MODIFY `origin` ENUM('detection', 'manual', 'policy') NOT NULL,
    ALGORITHM=INSTANT;

-- 2. email_messages.atp_severity (A7).
ALTER TABLE `email_messages`
    ADD COLUMN `atp_severity` ENUM('low', 'medium', 'high', 'critical') NULL AFTER `risk_score`,
    ALGORITHM=INSTANT;

-- ---------------------------------------------------------------------------------------------
-- 3. RBAC data migration (§3). Idempotent and additive only (upsert, INSERT IGNORE); no
--    role_permissions or user_roles row is deleted or changed, so no user loses a permission.
--    The values equal the seed catalog (packages/database/src/seed/catalog.ts), so `pnpm db:seed`
--    afterwards is a no-op for these rows. On a fresh database (no system roles yet) the grants
--    touch no row and the seed grants them.
-- ---------------------------------------------------------------------------------------------

-- 3a. Permissions (category `threat_incidents`).
INSERT INTO `permissions` (`key`, `description`, `category`, `created_at`, `updated_at`) VALUES
    ('threat_incidents:read', 'View advanced threat protection security incidents (step ATP-4)', 'threat_incidents', NOW(3), NOW(3)),
    ('threat_incidents:manage', 'Triage, assign, annotate and open advanced threat protection security incidents (step ATP-4)', 'threat_incidents', NOW(3), NOW(3))
AS new
ON DUPLICATE KEY UPDATE
    `description` = new.`description`,
    `category` = new.`category`,
    `updated_at` = IF(`permissions`.`description` <=> new.`description` AND `permissions`.`category` <=> new.`category`, `permissions`.`updated_at`, new.`updated_at`);

-- 3b. threat_incidents:read and threat_incidents:manage: super_admin (every permission),
--     organization_admin (every tenant permission except the archive access set) and
--     security_analyst (the system role holding ato:manage). Not in TENANT_READ_PERMISSIONS.
INSERT IGNORE INTO `role_permissions` (`role_id`, `permission_id`, `created_at`)
SELECT r.`id`, p.`id`, NOW(3)
FROM `roles` r
JOIN `permissions` p ON p.`key` IN ('threat_incidents:read', 'threat_incidents:manage')
WHERE r.`organization_id` IS NULL
  AND r.`key` IN ('super_admin', 'organization_admin', 'security_analyst');

-- 3c. threat_incidents:read only: compliance_auditor and platform_admin (the system roles holding
--     ato:read without ato:manage). Never read_only_user.
INSERT IGNORE INTO `role_permissions` (`role_id`, `permission_id`, `created_at`)
SELECT r.`id`, p.`id`, NOW(3)
FROM `roles` r
JOIN `permissions` p ON p.`key` = 'threat_incidents:read'
WHERE r.`organization_id` IS NULL
  AND r.`key` IN ('compliance_auditor', 'platform_admin');

-- Step ATP-9: ATP monitoring, performance and acceptance — false-positive reviews
-- (docs/plan/steps/48-atp-monitoring-acceptance.md §3, M3, M4, M6). Migration 55.
--
-- What changes (one new table: 210 tables, 45 partitioned):
--   * false_positive_reviews: an analyst's decision on a false-positive signal. Candidates are
--     computed on read from bec_feedback (kind false_positive), quarantine_release_logs (released
--     entries with origin policy) and url_click_events (decision continued); only the decision is
--     stored, one row per (organization_id, source, source_public_id) (UNIQUE; the api upserts on
--     it). message_id / message_received_at reference the partitioned email_messages without a
--     foreign key (ADR-0014). The content-free snapshot (detector: bec, url or a
--     QuarantinePrimaryEngine value; reason_codes: JSON array of at most 16 codes) keeps reports
--     independent of source rows that expire. FK organizations ON DELETE RESTRICT (purged by the
--     organization purge, FalsePositiveTenantDataRepository in apps/api tenant-data), FK users ON
--     DELETE SET NULL (reviewed_by_user_id, with its supporting index). Indexes: (organization_id,
--     reviewed_at, id) for the review lists and report, (organization_id, verdict, reviewed_at)
--     for the review counts by verdict.
--   * RBAC data (section 7 below, M6): permissions `false_positives:read` and
--     `false_positives:review` (category `threat_incidents`) and their grants.
--
-- No content: no subject, body, address, URL or file name; the optional analyst note
-- (≤ 500 characters) is the only free text. Retention: rows live with the organization; an age
-- sweep (24 months, as bec_feedback) is follow-up ATP-9F.
--
-- Locking (online DDL; MySQL 8.4):
--   1. One new empty table and two foreign keys to existing tables (shared metadata locks on
--      organizations and users only; no copy of an existing table).
--   2. Data only (two permission rows and a handful of role_permissions rows).
--
-- Deploy order: this migration, then the api (FP review backend, report, routes) and the portal
-- of ATP-9. Older releases never read or write the new table.
--
-- Rollback (never automatic; after rolling the api and portal back to ATP-8):
--   DROP TABLE false_positive_reviews;
--   RBAC: DELETE the role_permissions rows of false_positives:read and false_positives:review,
--   then their permissions rows (custom roles lose them too); delete the migration's
--   `_prisma_migrations` row.

-- 1. false_positive_reviews (§3, M4).
CREATE TABLE `false_positive_reviews` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `public_id` CHAR(36) NOT NULL,
    `organization_id` BIGINT UNSIGNED NOT NULL,
    `source` ENUM('bec_feedback', 'quarantine_release', 'url_warn_continue') NOT NULL,
    `source_public_id` CHAR(36) NOT NULL,
    `message_id` BIGINT UNSIGNED NULL,
    `message_received_at` DATETIME(3) NULL,
    `detector` VARCHAR(32) NOT NULL,
    `reason_codes` JSON NULL,
    `verdict` ENUM('confirmed_false_positive', 'not_false_positive', 'inconclusive') NOT NULL,
    `note` VARCHAR(500) NULL,
    `reviewed_by_user_id` BIGINT UNSIGNED NULL,
    `reviewed_at` DATETIME(3) NOT NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    `updated_at` DATETIME(3) NOT NULL,

    UNIQUE INDEX `false_positive_reviews_public_id_key`(`public_id`),
    INDEX `false_positive_reviews_organization_id_reviewed_at_id_idx`(`organization_id`, `reviewed_at`, `id`),
    INDEX `false_positive_reviews_organization_id_verdict_reviewed_at_idx`(`organization_id`, `verdict`, `reviewed_at`),
    INDEX `false_positive_reviews_reviewed_by_user_id_idx`(`reviewed_by_user_id`),
    UNIQUE INDEX `false_positive_reviews_organization_id_source_source_public__key`(`organization_id`, `source`, `source_public_id`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- Foreign keys.
ALTER TABLE `false_positive_reviews` ADD CONSTRAINT `false_positive_reviews_organization_id_fkey` FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE `false_positive_reviews` ADD CONSTRAINT `false_positive_reviews_reviewed_by_user_id_fkey` FOREIGN KEY (`reviewed_by_user_id`) REFERENCES `users`(`id`) ON DELETE SET NULL ON UPDATE CASCADE;

-- ---------------------------------------------------------------------------------------------
-- 2. RBAC data migration (M6). Idempotent and additive only (upsert, INSERT IGNORE); no
--    role_permissions or user_roles row is deleted or changed, so no user loses a permission.
--    The values equal the seed catalog (packages/database/src/seed/catalog.ts), so `pnpm db:seed`
--    afterwards is a no-op for these rows. On a fresh database (no roles yet) the grants touch no
--    row and the seed grants them.
-- ---------------------------------------------------------------------------------------------

-- 2a. Permissions (category `threat_incidents`, like the ATP-4/ATP-5 incident and campaign
--     permissions).
INSERT INTO `permissions` (`key`, `description`, `category`, `created_at`, `updated_at`) VALUES
    ('false_positives:read', 'View false-positive signals and reviews (step ATP-9)', 'threat_incidents', NOW(3), NOW(3)),
    ('false_positives:review', 'Record false-positive review decisions (step ATP-9)', 'threat_incidents', NOW(3), NOW(3))
AS new
ON DUPLICATE KEY UPDATE
    `description` = new.`description`,
    `category` = new.`category`,
    `updated_at` = IF(`permissions`.`description` <=> new.`description` AND `permissions`.`category` <=> new.`category`, `permissions`.`updated_at`, new.`updated_at`);

-- 2b. Both permissions: super_admin (every permission), organization_admin (every tenant
--     permission except the archive access set) and security_analyst (explicitly).
INSERT IGNORE INTO `role_permissions` (`role_id`, `permission_id`, `created_at`)
SELECT r.`id`, p.`id`, NOW(3)
FROM `roles` r
JOIN `permissions` p ON p.`key` IN ('false_positives:read', 'false_positives:review')
WHERE r.`organization_id` IS NULL
  AND r.`key` IN ('super_admin', 'organization_admin', 'security_analyst');

-- 2c. false_positives:read only: compliance_auditor and platform_admin (explicitly; read-only
--     roles of the ATP incident data). Never read_only_user (not in TENANT_READ_PERMISSIONS).
INSERT IGNORE INTO `role_permissions` (`role_id`, `permission_id`, `created_at`)
SELECT r.`id`, p.`id`, NOW(3)
FROM `roles` r
JOIN `permissions` p ON p.`key` = 'false_positives:read'
WHERE r.`organization_id` IS NULL
  AND r.`key` IN ('compliance_auditor', 'platform_admin');

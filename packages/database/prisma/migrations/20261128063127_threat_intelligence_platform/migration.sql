-- Step ATP-1: threat intelligence platform (feed framework, intel worker, tenant indicators,
-- confidence-gated lookups, portal) (docs/plan/steps/39-atp-threat-intelligence.md §3, TI1–TI18;
-- ADR-0108, ADR-0109, ADR-0110). Migration 48.
--
-- What changes (three new tables, none partitioned: 200 tables, 42 partitioned):
--   * threat_indicators: IndicatorType + `cidr` (appended; TI2), the feed source `source_id`
--     (FK threat_intel_sources RESTRICT; feed rows only), the suppression columns `status`
--     ENUM('active','suppressed') NOT NULL DEFAULT 'active', `suppressed_at`,
--     `suppressed_by_user_id` (FK users SET NULL), `suppression_reason` (TI13), `tags` JSON,
--     `listed_at` NOT NULL DEFAULT CURRENT_TIMESTAMP(3) (TI14), the sightings `hit_count`,
--     `last_hit_at` (TI12) and `external_id` (revocations); indexes (source_id, last_seen_at),
--     (source_id, external_id), (listed_at, id); the step API-3 index (created_at, id) is dropped
--     (replaced by (listed_at, id)).
--   * malware_signatures: UNIQUE (sha256) replaced by UNIQUE (sha256, source) (one row per hash
--     and source; its prefix serves `sha256 IN (…)`), `confidence` TINYINT UNSIGNED NOT NULL
--     DEFAULT 100, `source_id` (FK RESTRICT), the same suppression, tags, listing, sightings and
--     external id columns and the same three indexes; (created_at, id) dropped.
--   * New tables: threat_intel_sources (platform feed sources: format, config, credential
--     ciphertext, trust, defaults, schedule, licence fields, run state; FKs users SET NULL),
--     threat_intel_sync_runs (FK threat_intel_sources CASCADE, users SET NULL),
--     threat_intel_generations (cache generations, PK scope_key, no FK).
--   * Data: `listed_at = created_at` for existing rows of both tables, sandbox hashes confidence 90
--     (ATP1-19), the platform generation row, and the idempotent, additive RBAC section 13
--     (threat_intel:manage and its grants; the platform:threat_intel_manage description).
--
-- No source is seeded or enabled (D2, TI-I5); no feed content; credentials only as AES-256-GCM
-- ciphertext (TI11). Indicator values are normalized intelligence (URLs, domains, IPs, CIDRs,
-- hashes, addresses), never message content.
--
-- Backfill (sections 10–12): existing analyst, sandbox and tenant-less rows get
-- `listed_at = created_at` (so the stored positions of the mailbox-worker sweep cursor — keyed by
-- `created_at` until ATP-1 — keep their meaning on `(listed_at, id)`), sandbox rows confidence 90
-- (trust `high` + 90 keeps today's malicious verdict through the gate), analyst rows keep the
-- default 100. Every other new column takes its default (active, no tags, no hits, no source).
--
-- Locking (online DDL; MySQL 8.4; recorded in docs/database/schema-reference.md):
--   1.-2. ADD COLUMN (appended at the end, nullable or with a default) and the appended ENUM value
--      `cidr`: ALGORITHM=INSTANT (metadata only; an ENUM with < 256 members keeps its 1-byte
--      storage). `listed_at` has the expression default CURRENT_TIMESTAMP(3); MySQL 8.4 adds it
--      INSTANT too (existing rows read the instant of the ALTER until section 10 backfills them).
--      threat_indicators has a VIRTUAL generated column (`org_scope`), which does not prevent
--      INSTANT. MySQL refuses rather than copies if INSTANT were impossible (fallback:
--      ALGORITHM=INPLACE, LOCK=NONE, an online rebuild).
--   3.-5. New tables created empty.
--   6. Secondary indexes on existing tables: ALGORITHM=INPLACE, LOCK=NONE (online index build,
--      including the new UNIQUE (sha256, source), built before the old UNIQUE (sha256) is
--      dropped, so the table is never without a uniqueness guarantee; the existing rows are
--      unique by sha256, hence by (sha256, source)).
--   7. DROP INDEX: ALGORITHM=INPLACE, LOCK=NONE (metadata only).
--   8. Foreign keys of the new tables (empty; the parent tables take a short metadata lock).
--   9. Foreign keys added to threat_indicators and malware_signatures: ALGORITHM=COPY (MySQL adds
--      a foreign key with foreign_key_checks = 1 only by copying; precedent: steps 4.2, 4.3, 5.2,
--      8.2). One statement per table carries both keys, so each table is copied once; both are
--      small platform catalogs (analyst rows and sandbox hashes), and the copy blocks writes to
--      them (reads continue) for its duration.
--   10.-12. Data: two UPDATEs per table over at most the catalog size (row locks only) and one
--      INSERT.
--   13. RBAC data: small idempotent statements on permissions / role_permissions.
-- Each algorithm is stated explicitly, so an unexpected rebuild fails instead of copying
-- silently. DDL auto-commits: if the migration fails part-way, inspect, fix and resolve it
-- (`prisma migrate resolve`) as for any failed migration; sections 10–13 are idempotent.
--
-- Deploy order: the migration first, then the ATP-1 releases. Older api / mailbox-worker /
-- email-worker / click-service releases keep working on the migrated schema (every new column
-- has a default; the api's analyst hash insert never sets `source_id`); the API-3 sweep's
-- `(created_at, id)` keyset loses its index (it falls back to a scan of these small catalogs)
-- until the ATP-1 mailbox-worker moves to `(listed_at, id)`.
--
-- Rollback (never automatic; after rolling the api, intel-worker (removed), email-worker,
-- click-service, ato-worker, mailbox-worker and the portal back to API-4):
--   UPDATE threat_indicators SET source_id = NULL;  -- or DELETE the feed rows (source_id NOT NULL)
--   UPDATE malware_signatures SET source_id = NULL; -- or DELETE the feed rows
--   ALTER TABLE threat_indicators DROP FOREIGN KEY threat_indicators_source_id_fkey,
--       DROP FOREIGN KEY threat_indicators_suppressed_by_user_id_fkey;
--   ALTER TABLE malware_signatures DROP FOREIGN KEY malware_signatures_source_id_fkey,
--       DROP FOREIGN KEY malware_signatures_suppressed_by_user_id_fkey;
--   DROP TABLE threat_intel_sync_runs, threat_intel_sources, threat_intel_generations;
--   CREATE INDEX threat_indicators_created_at_id_idx ON threat_indicators (created_at, id)
--       ALGORITHM=INPLACE LOCK=NONE;  -- and the same for malware_signatures
--   Restore UNIQUE (sha256) only after removing duplicate hashes (keep one row per sha256, the
--   analyst row first): CREATE UNIQUE INDEX malware_signatures_sha256_key ON malware_signatures
--   (sha256) ALGORITHM=INPLACE LOCK=NONE; then DROP INDEX malware_signatures_sha256_source_key.
--   Drop the added columns and their indexes (DROP INDEX …, then ALTER TABLE … DROP COLUMN …,
--   ALGORITHM=INSTANT; the FK-backing indexes go with the columns).
--   The appended `cidr` value stays (append-only; delete or convert `cidr` rows first if an
--   older release must never read one).
--   RBAC: DELETE the role_permissions rows of threat_intel:manage, then its permissions row
--   (custom roles lose it too); the platform:threat_intel_manage description may stay (or set
--   it back to "Manage the platform's known-threat file hashes"); delete the migration's
--   `_prisma_migrations` row.

-- 1. threat_indicators: the cidr type (TI2), feed source, suppression (TI13), tags, listing time
--    (TI14), sightings (TI12) and the feed's external id.
ALTER TABLE `threat_indicators` ADD COLUMN `external_id` VARCHAR(128) NULL,
    ADD COLUMN `hit_count` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    ADD COLUMN `last_hit_at` DATETIME(3) NULL,
    ADD COLUMN `listed_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    ADD COLUMN `source_id` BIGINT UNSIGNED NULL,
    ADD COLUMN `status` ENUM('active', 'suppressed') NOT NULL DEFAULT 'active',
    ADD COLUMN `suppressed_at` DATETIME(3) NULL,
    ADD COLUMN `suppressed_by_user_id` BIGINT UNSIGNED NULL,
    ADD COLUMN `suppression_reason` VARCHAR(512) NULL,
    ADD COLUMN `tags` JSON NULL,
    MODIFY `indicator_type` ENUM('ip', 'domain', 'url', 'email', 'file_sha256', 'cidr') NOT NULL,
    ALGORITHM=INSTANT;

-- 2. malware_signatures: confidence (ATP1-19), feed source, suppression, tags, listing time,
--    sightings and the feed's external id.
ALTER TABLE `malware_signatures` ADD COLUMN `confidence` TINYINT UNSIGNED NOT NULL DEFAULT 100,
    ADD COLUMN `external_id` VARCHAR(128) NULL,
    ADD COLUMN `hit_count` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    ADD COLUMN `last_hit_at` DATETIME(3) NULL,
    ADD COLUMN `listed_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    ADD COLUMN `source_id` BIGINT UNSIGNED NULL,
    ADD COLUMN `status` ENUM('active', 'suppressed') NOT NULL DEFAULT 'active',
    ADD COLUMN `suppressed_at` DATETIME(3) NULL,
    ADD COLUMN `suppressed_by_user_id` BIGINT UNSIGNED NULL,
    ADD COLUMN `suppression_reason` VARCHAR(512) NULL,
    ADD COLUMN `tags` JSON NULL,
    ALGORITHM=INSTANT;

-- 3. threat_intel_sources (§3.1, TI1, TI3, TI5, TI11; ADR-0108). Platform feed sources, every one
--    disabled by default (D2); `source_key` immutable (rows carry `source = 'feed:<source_key>'`);
--    `credential_ciphertext` never readable by the click account (column grants, 01-users.sh).
--    (enabled, status, next_run_at) serves the scheduler's due-source scan.
CREATE TABLE `threat_intel_sources` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `public_id` CHAR(36) NOT NULL,
    `source_key` VARCHAR(40) NOT NULL,
    `display_name` VARCHAR(128) NOT NULL,
    `description` VARCHAR(1000) NULL,
    `format` ENUM('plain_list', 'csv', 'json', 'stix_taxii', 'misp_feed') NOT NULL,
    `url` VARCHAR(2048) NOT NULL,
    `config` JSON NOT NULL,
    `auth_kind` ENUM('none', 'header', 'basic', 'bearer') NOT NULL DEFAULT 'none',
    `auth_header_name` VARCHAR(64) NULL,
    `credential_ciphertext` TEXT NULL,
    `credential_key_id` VARCHAR(8) NULL,
    `credential_version` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    `credential_set_at` DATETIME(3) NULL,
    `trust` ENUM('authoritative', 'high', 'medium', 'low') NOT NULL DEFAULT 'low',
    `default_confidence` TINYINT UNSIGNED NOT NULL DEFAULT 50,
    `default_severity` ENUM('low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'medium',
    `default_category` ENUM('phishing', 'malware', 'spam', 'scam', 'c2', 'other') NULL,
    `default_ttl_days` SMALLINT UNSIGNED NULL,
    `removal_mode` ENUM('expire_missing', 'keep_until_expiry') NOT NULL,
    `schedule_minutes` INTEGER UNSIGNED NOT NULL DEFAULT 360,
    `enabled` BOOLEAN NOT NULL DEFAULT false,
    `status` ENUM('active', 'deleting') NOT NULL DEFAULT 'active',
    `rspamd_export` BOOLEAN NOT NULL DEFAULT false,
    `licence_name` VARCHAR(128) NULL,
    `licence_url` VARCHAR(2048) NULL,
    `terms_note` VARCHAR(2000) NULL,
    `licence_confirmed_at` DATETIME(3) NULL,
    `licence_confirmed_by_user_id` BIGINT UNSIGNED NULL,
    `licence_terms_sha256` CHAR(64) NULL,
    `sync_cursor` JSON NULL,
    `next_run_at` DATETIME(3) NULL,
    `sync_requested_at` DATETIME(3) NULL,
    `last_run_id` BIGINT UNSIGNED NULL,
    `last_success_at` DATETIME(3) NULL,
    `last_failure_at` DATETIME(3) NULL,
    `consecutive_failures` SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    `last_error_code` VARCHAR(64) NULL,
    `active_indicator_count` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    `version` INTEGER UNSIGNED NOT NULL DEFAULT 1,
    `created_by_user_id` BIGINT UNSIGNED NULL,
    `updated_by_user_id` BIGINT UNSIGNED NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    `updated_at` DATETIME(3) NOT NULL,

    UNIQUE INDEX `threat_intel_sources_public_id_key`(`public_id`),
    UNIQUE INDEX `threat_intel_sources_source_key_key`(`source_key`),
    INDEX `threat_intel_sources_enabled_status_next_run_at_idx`(`enabled`, `status`, `next_run_at`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- 4. threat_intel_sync_runs (§3.1, TI3): one row per sync run; deleted with the source (CASCADE)
--    and after TI_SYNC_RUN_RETENTION_DAYS (90) by the intel-worker maintenance.
CREATE TABLE `threat_intel_sync_runs` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `source_id` BIGINT UNSIGNED NOT NULL,
    `trigger` ENUM('schedule', 'manual', 'retry') NOT NULL,
    `requested_by_user_id` BIGINT UNSIGNED NULL,
    `status` ENUM('running', 'succeeded', 'partial', 'failed', 'cancelled') NOT NULL,
    `started_at` DATETIME(3) NOT NULL,
    `finished_at` DATETIME(3) NULL,
    `duration_ms` INTEGER UNSIGNED NULL,
    `http_status` SMALLINT UNSIGNED NULL,
    `bytes_downloaded` BIGINT UNSIGNED NOT NULL DEFAULT 0,
    `pages` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    `entries_total` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    `entries_accepted` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    `entries_rejected` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    `inserted` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    `updated` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    `unchanged` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    `reactivated` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    `removed` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    `rejected_by_reason` JSON NULL,
    `error_code` VARCHAR(64) NULL,
    `warnings` JSON NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    INDEX `threat_intel_sync_runs_source_id_started_at_idx`(`source_id`, `started_at`),
    INDEX `threat_intel_sync_runs_started_at_idx`(`started_at`),
    INDEX `threat_intel_sync_runs_status_started_at_idx`(`status`, `started_at`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- 5. threat_intel_generations (§3.1, TI9; ADR-0110): cache generations, `platform` or
--    `org:<id>`, bumped in the writer's transaction. `organization_id` is a plain column (no FK).
CREATE TABLE `threat_intel_generations` (
    `scope_key` VARCHAR(32) NOT NULL,
    `organization_id` BIGINT UNSIGNED NULL,
    `generation` BIGINT UNSIGNED NOT NULL,
    `updated_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    INDEX `threat_intel_generations_organization_id_idx`(`organization_id`),
    PRIMARY KEY (`scope_key`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- 6. Secondary indexes on existing tables (online: INPLACE, LOCK=NONE).
-- 6a. threat_indicators: removal pass of a source (rows of the source not seen in the run),
--     revocations by the feed's id, and the keyset of the TI sweep (TI14).
CREATE INDEX `threat_indicators_source_id_last_seen_at_idx` ON `threat_indicators`(`source_id`, `last_seen_at`)
    ALGORITHM=INPLACE LOCK=NONE;

CREATE INDEX `threat_indicators_source_id_external_id_idx` ON `threat_indicators`(`source_id`, `external_id`)
    ALGORITHM=INPLACE LOCK=NONE;

CREATE INDEX `threat_indicators_listed_at_id_idx` ON `threat_indicators`(`listed_at`, `id`)
    ALGORITHM=INPLACE LOCK=NONE;

-- 6b. malware_signatures: one row per (hash, source) (TI3; before the old unique is dropped), and
--     the same three indexes.
CREATE UNIQUE INDEX `malware_signatures_sha256_source_key` ON `malware_signatures`(`sha256`, `source`)
    ALGORITHM=INPLACE LOCK=NONE;

CREATE INDEX `malware_signatures_source_id_last_seen_at_idx` ON `malware_signatures`(`source_id`, `last_seen_at`)
    ALGORITHM=INPLACE LOCK=NONE;

CREATE INDEX `malware_signatures_source_id_external_id_idx` ON `malware_signatures`(`source_id`, `external_id`)
    ALGORITHM=INPLACE LOCK=NONE;

CREATE INDEX `malware_signatures_listed_at_id_idx` ON `malware_signatures`(`listed_at`, `id`)
    ALGORITHM=INPLACE LOCK=NONE;

-- 7. Dropped indexes: the hash-only unique (replaced by 6b) and the step API-3 sweep keyset
--    (created_at, id) of both tables (replaced by (listed_at, id)).
DROP INDEX `malware_signatures_sha256_key` ON `malware_signatures` ALGORITHM=INPLACE LOCK=NONE;

DROP INDEX `malware_signatures_created_at_id_idx` ON `malware_signatures` ALGORITHM=INPLACE LOCK=NONE;

DROP INDEX `threat_indicators_created_at_id_idx` ON `threat_indicators` ALGORITHM=INPLACE LOCK=NONE;

-- 8. Foreign keys of the new tables (§3.1). The user references have no index leading with them,
--    so MySQL creates the FKs' own indexes (`<table>_<column>_fkey`).
ALTER TABLE `threat_intel_sources` ADD CONSTRAINT `threat_intel_sources_licence_confirmed_by_user_id_fkey` FOREIGN KEY (`licence_confirmed_by_user_id`) REFERENCES `users`(`id`) ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE `threat_intel_sources` ADD CONSTRAINT `threat_intel_sources_created_by_user_id_fkey` FOREIGN KEY (`created_by_user_id`) REFERENCES `users`(`id`) ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE `threat_intel_sources` ADD CONSTRAINT `threat_intel_sources_updated_by_user_id_fkey` FOREIGN KEY (`updated_by_user_id`) REFERENCES `users`(`id`) ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE `threat_intel_sync_runs` ADD CONSTRAINT `threat_intel_sync_runs_source_id_fkey` FOREIGN KEY (`source_id`) REFERENCES `threat_intel_sources`(`id`) ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE `threat_intel_sync_runs` ADD CONSTRAINT `threat_intel_sync_runs_requested_by_user_id_fkey` FOREIGN KEY (`requested_by_user_id`) REFERENCES `users`(`id`) ON DELETE SET NULL ON UPDATE CASCADE;

-- 9. Foreign keys on the existing catalogs (§3.2, §3.3): the feed source RESTRICT (a source is
--    deleted only after the intel-worker purged its rows) and the suppressing user SET NULL.
--    COPY (see the header); (source_id, last_seen_at) backs the source key, MySQL creates
--    `<table>_suppressed_by_user_id_fkey` for the user key.
ALTER TABLE `threat_indicators`
    ADD CONSTRAINT `threat_indicators_source_id_fkey` FOREIGN KEY (`source_id`) REFERENCES `threat_intel_sources`(`id`) ON DELETE RESTRICT ON UPDATE CASCADE,
    ADD CONSTRAINT `threat_indicators_suppressed_by_user_id_fkey` FOREIGN KEY (`suppressed_by_user_id`) REFERENCES `users`(`id`) ON DELETE SET NULL ON UPDATE CASCADE,
    ALGORITHM=COPY;

ALTER TABLE `malware_signatures`
    ADD CONSTRAINT `malware_signatures_source_id_fkey` FOREIGN KEY (`source_id`) REFERENCES `threat_intel_sources`(`id`) ON DELETE RESTRICT ON UPDATE CASCADE,
    ADD CONSTRAINT `malware_signatures_suppressed_by_user_id_fkey` FOREIGN KEY (`suppressed_by_user_id`) REFERENCES `users`(`id`) ON DELETE SET NULL ON UPDATE CASCADE,
    ALGORITHM=COPY;

-- 10. Backfill (§3.2, §3.3): the listing time of every existing row is its creation time, so the
--     TI sweep's stored keyset positions (created_at, id) keep their meaning on (listed_at, id).
--     Idempotent; `updated_at` unchanged.
UPDATE `threat_indicators` SET `listed_at` = `created_at` WHERE `listed_at` <> `created_at`;

UPDATE `malware_signatures` SET `listed_at` = `created_at` WHERE `listed_at` <> `created_at`;

-- 11. Sandbox-published hashes: trust `high`, confidence 90 (ATP1-19; the gate keeps them
--     malicious). Analyst rows keep the default 100. Idempotent.
UPDATE `malware_signatures` SET `confidence` = 90 WHERE `source` = 'sandbox' AND `confidence` <> 90;

-- 12. The platform cache generation (TI9). Idempotent: an existing row keeps its generation.
INSERT INTO `threat_intel_generations` (`scope_key`, `organization_id`, `generation`, `updated_at`)
VALUES ('platform', NULL, 1, NOW(3))
ON DUPLICATE KEY UPDATE `generation` = `generation`;

-- 13. RBAC data migration (§3.4). Idempotent and additive only (upsert, INSERT IGNORE); no
--     role_permissions or user_roles row is deleted or changed, so no user loses a permission.
--     The values equal the seed catalog (packages/database/src/seed/catalog.ts), so `pnpm db:seed`
--     afterwards is a no-op for these rows. On a fresh database (no system roles yet) the grant
--     touches no row and the seed grants it.
-- ---------------------------------------------------------------------------------------------

-- 13a. Permissions: the tenant indicator permission (category `threat_intel`) and the widened
--      description of the platform permission (sources and feeds, indicators, hashes).
INSERT INTO `permissions` (`key`, `description`, `category`, `created_at`, `updated_at`) VALUES
    ('threat_intel:manage', 'Add, change and remove the organization''s own threat indicators (step ATP-1)', 'threat_intel', NOW(3), NOW(3)),
    ('platform:threat_intel_manage', 'Manage the platform''s threat intelligence: sources and feeds, indicators and known-threat file hashes', 'platform', NOW(3), NOW(3))
AS new
ON DUPLICATE KEY UPDATE
    `description` = new.`description`,
    `category` = new.`category`,
    `updated_at` = IF(`permissions`.`description` <=> new.`description` AND `permissions`.`category` <=> new.`category`, `permissions`.`updated_at`, new.`updated_at`);

-- 13b. threat_intel:manage: organization_admin (every tenant permission except the archive access
--      set), security_analyst (explicitly) and super_admin (every permission). Not in
--      TENANT_READ_PERMISSIONS; platform_admin holds threat_intel:read only.
INSERT IGNORE INTO `role_permissions` (`role_id`, `permission_id`, `created_at`)
SELECT r.`id`, p.`id`, NOW(3)
FROM `roles` r
JOIN `permissions` p ON p.`key` = 'threat_intel:manage'
WHERE r.`organization_id` IS NULL
  AND r.`key` IN ('super_admin', 'organization_admin', 'security_analyst');

-- Step ATP-5: tenant-level cross-email campaign correlation
-- (docs/plan/steps/45-atp-campaign-correlation.md §3, C2–C11; ADR-0117). Migration 52.
--
-- What changes (five new tables: 206 tables, 45 partitioned):
--   * message_fingerprints (PARTITIONED RANGE COLUMNS(received_at), monthly, 6 months, core; no
--     foreign keys): content-free `fp/1` fingerprints of an inbound scan round (template SimHash,
--     sending network, sender/From/Reply-To/DKIM registrable domains, impersonation target
--     reference), written by the email-worker BEC engine in the finalize transaction of the BEC
--     final row (idempotent on (scan_id, kind, value_hash, received_at)). `simhash` is a SIGNED
--     BIGINT holding the 64-bit SimHash as two's complement (BigInt.asIntN(64, x)): the Prisma
--     engine cannot bind unsigned 64-bit values above 2^63 - 1 (deviation from the design's
--     BIGINT UNSIGNED, recorded in the step's build notes).
--   * threat_campaigns: one tenant campaign (FK organizations ON DELETE RESTRICT like the other
--     tenant tables; identity unique per (organization_id, seed_kind, seed_hash); public UUIDv7).
--   * campaign_members (PARTITIONED like message_fingerprints): immutable membership snapshot of a
--     message (unique (campaign_id, message_id, received_at)); read by the risk signal
--     `campaign_member` and the api.
--   * campaign_indicators and threat_campaign_events: FK threat_campaigns ON DELETE CASCADE (they
--     go with the campaign's retention purge, C10).
--   * security_incidents.subject_type ENUM appends `campaign` (C7; append-only, ADR-0075).
--   * RBAC data (section 7): permission `threat_campaigns:read` (category `threat_incidents`) and
--     idempotent grants to every role holding `threat_incidents:read`.
--   The partitioned tables follow ADR-0014 (composite primary key ending with received_at, every
--   unique key includes it, no foreign keys) and are created with the single catch-all partition
--   pmax that `pnpm db:partitions apply` splits (registry: monthly(<table>, 'received_at', 6,
--   'core')).
--
-- No message content: no subject, body, address local part, attachment name or URL query in any
-- new table. Fingerprints hold hashes, a 64-bit SimHash, registrable domains, CIDRs and profile
-- references; URL display values exist only in campaign_indicators.display_value and repeat
-- message_urls.url, which the tenant already stores. Organization purge
-- (docs/runbooks/organization-deletion.md): message_fingerprints and campaign_members are pruned
-- with the message graph's partitions; threat_campaigns (with its indicators and events by
-- cascade) is deleted by organization.
--
-- Locking (online DDL; MySQL 8.4):
--   1. Appending an ENUM value at the end of the list (fewer than 256 members) is a metadata-only
--      change: ALGORITHM=INSTANT.
--   2. Five new empty tables and two foreign keys between new tables (no lock on any existing
--      table; the FK to organizations takes a shared metadata lock on organizations only).
--   3. Data only (one permission row and a handful of role_permissions rows).
--
-- Deploy order: this migration, then the email-worker (fingerprints), the policy-engine
-- (`campaigns` role), the api and the portal of ATP-5. Older releases never read or write the new
-- tables and read the unknown subject type as unknown.
--
-- Rollback (never automatic; after rolling those services back to ATP-4 and deleting or closing
-- the incidents with subject_type `campaign`):
--   DELETE e FROM security_incident_events e JOIN security_incidents i ON i.id = e.incident_id
--     WHERE i.subject_type = 'campaign';   -- and the same for security_incident_links
--   DELETE FROM security_incidents WHERE subject_type = 'campaign';
--   DROP TABLE threat_campaign_events, campaign_indicators, campaign_members, threat_campaigns,
--     message_fingerprints;
--   The appended ENUM value may stay (append-only; an older release never writes it).
--   RBAC: DELETE the role_permissions rows of threat_campaigns:read, then its permissions row
--   (custom roles lose it too); delete the migration's `_prisma_migrations` row.

-- 1. security_incidents: appended subject type (C7).
ALTER TABLE `security_incidents`
    MODIFY `subject_type` ENUM('ato_account', 'message', 'campaign') NOT NULL,
    ALGORITHM=INSTANT;

-- 2. message_fingerprints (C2).
-- Partitioned (monthly) by RANGE COLUMNS(received_at); see ADR-0014 and docs/plan/steps/01-database.md D3.
-- MySQL rules: no foreign keys to or from this table, and every PRIMARY/UNIQUE key includes received_at.
-- Created with the single catch-all partition pmax (retention 6 months, core, like email_scans).
CREATE TABLE `message_fingerprints` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `received_at` DATETIME(3) NOT NULL,
    `message_id` BIGINT UNSIGNED NOT NULL,
    `organization_id` BIGINT UNSIGNED NOT NULL,
    `scan_id` BIGINT UNSIGNED NOT NULL,
    `lifecycle_round` SMALLINT UNSIGNED NOT NULL,
    `kind` ENUM('template', 'sender_network', 'sender_domain', 'from_domain', 'reply_to_domain', 'dkim_domain', 'impersonation_target') NOT NULL,
    `value_hash` CHAR(64) NOT NULL,
    `simhash` BIGINT NULL,
    `display_value` VARCHAR(253) NULL,
    `fingerprint_version` VARCHAR(16) NOT NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    INDEX `message_fingerprints_message_id_received_at_idx`(`message_id`, `received_at`),
    UNIQUE INDEX `message_fingerprints_scan_id_kind_value_hash_received_at_key`(`scan_id`, `kind`, `value_hash`, `received_at`),
    PRIMARY KEY (`id`, `received_at`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci
PARTITION BY RANGE COLUMNS(`received_at`) (PARTITION `pmax` VALUES LESS THAN (MAXVALUE));

-- 3. threat_campaigns (C4, C5, C10).
CREATE TABLE `threat_campaigns` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `public_id` CHAR(36) NOT NULL,
    `organization_id` BIGINT UNSIGNED NOT NULL,
    `status` ENUM('active', 'dormant') NOT NULL DEFAULT 'active',
    `severity` ENUM('low', 'medium', 'high', 'critical') NOT NULL,
    `seed_kind` ENUM('template_band', 'template', 'url', 'url_domain', 'attachment_sha256') NOT NULL,
    `seed_hash` CHAR(64) NOT NULL,
    `member_count` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    `threat_member_count` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    `malicious_member_count` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    `recipient_total` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    `indicator_count` SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    `first_seen_at` DATETIME(3) NOT NULL,
    `last_seen_at` DATETIME(3) NOT NULL,
    `detected_at` DATETIME(3) NOT NULL,
    `severity_changed_at` DATETIME(3) NOT NULL,
    `dormant_at` DATETIME(3) NULL,
    `correlator_version` VARCHAR(32) NOT NULL,
    `row_version` INTEGER UNSIGNED NOT NULL DEFAULT 1,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    `updated_at` DATETIME(3) NOT NULL,

    UNIQUE INDEX `threat_campaigns_public_id_key`(`public_id`),
    INDEX `threat_campaigns_organization_id_last_seen_at_id_idx`(`organization_id`, `last_seen_at`, `id`),
    INDEX `threat_campaigns_organization_id_status_severity_last_seen_a_idx`(`organization_id`, `status`, `severity`, `last_seen_at`),
    INDEX `threat_campaigns_status_last_seen_at_idx`(`status`, `last_seen_at`),
    UNIQUE INDEX `threat_campaigns_organization_id_seed_kind_seed_hash_key`(`organization_id`, `seed_kind`, `seed_hash`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- 4. campaign_members (C4 step 5, C9).
-- Partitioned (monthly) by RANGE COLUMNS(received_at); see ADR-0014 and docs/plan/steps/01-database.md D3.
-- MySQL rules: no foreign keys to or from this table, and every PRIMARY/UNIQUE key includes received_at.
-- Created with the single catch-all partition pmax (retention 6 months, core, like email_scans).
CREATE TABLE `campaign_members` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `received_at` DATETIME(3) NOT NULL,
    `organization_id` BIGINT UNSIGNED NOT NULL,
    `campaign_id` BIGINT UNSIGNED NOT NULL,
    `message_id` BIGINT UNSIGNED NOT NULL,
    `lifecycle_round` SMALLINT UNSIGNED NOT NULL,
    `joined_at` DATETIME(3) NOT NULL,
    `matched_kind` ENUM('template_band', 'template', 'url', 'url_domain', 'attachment_sha256', 'seed') NOT NULL,
    `is_threat` BOOLEAN NOT NULL,
    `atp_severity` ENUM('low', 'medium', 'high', 'critical') NULL,
    `risk_score` SMALLINT UNSIGNED NULL,
    `scan_verdict` VARCHAR(16) NOT NULL,
    `recipient_count` SMALLINT UNSIGNED NOT NULL,
    `campaign_severity` ENUM('low', 'medium', 'high', 'critical') NOT NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    INDEX `campaign_members_organization_id_campaign_id_received_at_mes_idx`(`organization_id`, `campaign_id`, `received_at`, `message_id`),
    INDEX `campaign_members_message_id_received_at_idx`(`message_id`, `received_at`),
    UNIQUE INDEX `campaign_members_campaign_id_message_id_received_at_key`(`campaign_id`, `message_id`, `received_at`),
    PRIMARY KEY (`id`, `received_at`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci
PARTITION BY RANGE COLUMNS(`received_at`) (PARTITION `pmax` VALUES LESS THAN (MAXVALUE));

-- 5. campaign_indicators (C4 step 5; ≤ CAMPAIGN_MAX_INDICATORS per campaign).
CREATE TABLE `campaign_indicators` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `campaign_id` BIGINT UNSIGNED NOT NULL,
    `organization_id` BIGINT UNSIGNED NOT NULL,
    `kind` ENUM('template', 'url', 'url_domain', 'attachment_sha256', 'sender_network', 'sender_domain', 'from_domain', 'reply_to_domain', 'dkim_domain', 'impersonation_target') NOT NULL,
    `value_hash` CHAR(64) NOT NULL,
    `display_value` VARCHAR(512) NULL,
    `verdict` ENUM('clean', 'suspicious', 'malicious', 'unknown') NULL,
    `message_count` INTEGER UNSIGNED NOT NULL DEFAULT 0,
    `first_seen_at` DATETIME(3) NOT NULL,
    `last_seen_at` DATETIME(3) NOT NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    `updated_at` DATETIME(3) NOT NULL,

    INDEX `campaign_indicators_organization_id_kind_value_hash_idx`(`organization_id`, `kind`, `value_hash`),
    UNIQUE INDEX `campaign_indicators_campaign_id_kind_value_hash_key`(`campaign_id`, `kind`, `value_hash`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- 6. threat_campaign_events (C4, C7, C10; bounded data, no content).
CREATE TABLE `threat_campaign_events` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `campaign_id` BIGINT UNSIGNED NOT NULL,
    `organization_id` BIGINT UNSIGNED NOT NULL,
    `event_type` ENUM('detected', 'severity_raised', 'member_milestone', 'reactivated', 'dormant', 'incident_opened', 'incident_linked') NOT NULL,
    `occurred_at` DATETIME(3) NOT NULL,
    `data` JSON NOT NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    INDEX `threat_campaign_events_campaign_id_occurred_at_id_idx`(`campaign_id`, `occurred_at`, `id`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- Foreign keys (non-partitioned tables only).
ALTER TABLE `threat_campaigns` ADD CONSTRAINT `threat_campaigns_organization_id_fkey` FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE `campaign_indicators` ADD CONSTRAINT `campaign_indicators_campaign_id_fkey` FOREIGN KEY (`campaign_id`) REFERENCES `threat_campaigns`(`id`) ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE `threat_campaign_events` ADD CONSTRAINT `threat_campaign_events_campaign_id_fkey` FOREIGN KEY (`campaign_id`) REFERENCES `threat_campaigns`(`id`) ON DELETE CASCADE ON UPDATE CASCADE;

-- ---------------------------------------------------------------------------------------------
-- 7. RBAC data migration (§3, C11). Idempotent and additive only (upsert, INSERT IGNORE); no
--    role_permissions or user_roles row is deleted or changed, so no user loses a permission.
--    The values equal the seed catalog (packages/database/src/seed/catalog.ts), so `pnpm db:seed`
--    afterwards is a no-op for these rows. On a fresh database (no roles yet) the grant touches no
--    row and the seed grants it.
-- ---------------------------------------------------------------------------------------------

-- 7a. Permission (category `threat_incidents`, like the ATP-4 incident permissions).
INSERT INTO `permissions` (`key`, `description`, `category`, `created_at`, `updated_at`) VALUES
    ('threat_campaigns:read', 'View advanced threat protection campaigns (step ATP-5)', 'threat_incidents', NOW(3), NOW(3))
AS new
ON DUPLICATE KEY UPDATE
    `description` = new.`description`,
    `category` = new.`category`,
    `updated_at` = IF(`permissions`.`description` <=> new.`description` AND `permissions`.`category` <=> new.`category`, `permissions`.`updated_at`, new.`updated_at`);

-- 7b. threat_campaigns:read to every role (system or custom) that holds threat_incidents:read:
--     super_admin, platform_admin, organization_admin, security_analyst, compliance_auditor and
--     any custom role granted it. Never read_only_user (it does not hold threat_incidents:read).
INSERT IGNORE INTO `role_permissions` (`role_id`, `permission_id`, `created_at`)
SELECT rp.`role_id`, p.`id`, NOW(3)
FROM `role_permissions` rp
JOIN `permissions` src ON src.`id` = rp.`permission_id` AND src.`key` = 'threat_incidents:read'
JOIN `permissions` p ON p.`key` = 'threat_campaigns:read';

-- Step ATP-8: AI-assisted analysis (docs/plan/steps/47-atp-ai-assisted-analysis.md §3, A4, A11;
-- ADR-0119). Migration 54.
--
-- What changes (one new table: 209 tables, 45 partitioned):
--   * ai_feature_authorizations: the per-feature authorization of external AI processing (who,
--     when, basis, reference, provider, region, data categories, provider retention, attestation,
--     review date, revocation), versioned as history rows. One active row per organization and
--     feature: UNIQUE (organization_id, feature, active_marker) over the generated STORED column
--     `active_marker` (1 while `status = 'active'`, else NULL; precedent ato_smtp_restrictions).
--     FK organizations ON DELETE RESTRICT (purged by organization deletion before
--     ai_chat_settings), FK users ON DELETE SET NULL for granted_by / revoked_by.
--     `provider` also lists `fake`, the deterministic local/test stand-in (refused when
--     NODE_ENV=production, so never offered there).
--   * RBAC data (section 3): permissions `ai_analysis:use` and `ai_analysis:authorize` (category
--     `assistant`) and their grants.
--
-- No content: no subject, body, address, analysis input or output is stored (outputs are not
-- stored at all, A9; audit rows hold hashes and counts only).
--
-- Locking (online DDL; MySQL 8.4):
--   1. One new empty table and three foreign keys to existing tables (shared metadata locks on
--      organizations and users only; no copy of an existing table).
--   2. Data only (two permission rows and a handful of role_permissions rows).
--
-- Deploy order: this migration, then the api and the portal of ATP-8. Older releases never read
-- or write the new table.
--
-- Rollback (never automatic; after rolling the api and portal back to ATP-7):
--   DROP TABLE ai_feature_authorizations;
--   RBAC: DELETE the role_permissions rows of ai_analysis:use and ai_analysis:authorize, then
--   their permissions rows (custom roles lose them too); delete the migration's
--   `_prisma_migrations` row.

-- 1. ai_feature_authorizations (A4).
CREATE TABLE `ai_feature_authorizations` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `public_id` CHAR(36) NOT NULL,
    `organization_id` BIGINT UNSIGNED NOT NULL,
    `feature` ENUM('message_analysis', 'incident_analysis', 'campaign_analysis') NOT NULL,
    `status` ENUM('active', 'revoked') NOT NULL DEFAULT 'active',
    `active_marker` TINYINT UNSIGNED
        GENERATED ALWAYS AS (IF(`status` = 'active', 1, NULL)) STORED NULL,
    `basis` ENUM('contract', 'legitimate_interest', 'consent', 'legal_obligation', 'other') NOT NULL,
    `reference` VARCHAR(256) NOT NULL,
    `provider` ENUM('anthropic', 'openai', 'azure_openai', 'fake') NOT NULL,
    `region` VARCHAR(64) NOT NULL,
    `data_categories` JSON NOT NULL,
    `provider_retention` ENUM('zero_retention', 'limited_30_days', 'provider_default') NOT NULL,
    `attested` BOOLEAN NOT NULL,
    `granted_by_user_id` BIGINT UNSIGNED NULL,
    `granted_at` DATETIME(3) NOT NULL,
    `review_due_at` DATETIME(3) NOT NULL,
    `revoked_by_user_id` BIGINT UNSIGNED NULL,
    `revoked_at` DATETIME(3) NULL,
    `revoke_reason` VARCHAR(500) NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    `updated_at` DATETIME(3) NOT NULL,

    UNIQUE INDEX `ai_feature_authorizations_public_id_key`(`public_id`),
    INDEX `ai_feature_authorizations_organization_id_granted_at_idx`(`organization_id`, `granted_at`),
    INDEX `ai_feature_authorizations_granted_by_user_id_idx`(`granted_by_user_id`),
    INDEX `ai_feature_authorizations_revoked_by_user_id_idx`(`revoked_by_user_id`),
    UNIQUE INDEX `ai_feature_authorizations_organization_id_feature_active_mar_key`(`organization_id`, `feature`, `active_marker`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- 2. Foreign keys.
ALTER TABLE `ai_feature_authorizations` ADD CONSTRAINT `ai_feature_authorizations_organization_id_fkey` FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE `ai_feature_authorizations` ADD CONSTRAINT `ai_feature_authorizations_granted_by_user_id_fkey` FOREIGN KEY (`granted_by_user_id`) REFERENCES `users`(`id`) ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE `ai_feature_authorizations` ADD CONSTRAINT `ai_feature_authorizations_revoked_by_user_id_fkey` FOREIGN KEY (`revoked_by_user_id`) REFERENCES `users`(`id`) ON DELETE SET NULL ON UPDATE CASCADE;

-- ---------------------------------------------------------------------------------------------
-- 3. RBAC data migration (A11). Idempotent and additive only (upsert, INSERT IGNORE); no
--    role_permissions or user_roles row is deleted or changed, so no user loses a permission.
--    The values equal the seed catalog (packages/database/src/seed/catalog.ts), so `pnpm db:seed`
--    afterwards is a no-op for these rows. On a fresh database (no roles yet) the grants touch no
--    row and the seed grants them.
-- ---------------------------------------------------------------------------------------------

-- 3a. Permissions (category `assistant`, like assistant:use / assistant:configure).
INSERT INTO `permissions` (`key`, `description`, `category`, `created_at`, `updated_at`) VALUES
    ('ai_analysis:use', 'Request AI-assisted analysis of messages, incidents and campaigns you can read', 'assistant', NOW(3), NOW(3)),
    ('ai_analysis:authorize', 'Authorize or revoke external AI processing per analysis feature; MFA', 'assistant', NOW(3), NOW(3))
AS new
ON DUPLICATE KEY UPDATE
    `description` = new.`description`,
    `category` = new.`category`,
    `updated_at` = IF(`permissions`.`description` <=> new.`description` AND `permissions`.`category` <=> new.`category`, `permissions`.`updated_at`, new.`updated_at`);

-- 3b. Both permissions: super_admin (every permission) and organization_admin (every tenant
--     permission except the archive access set). Never platform_admin, never a read-only role.
INSERT IGNORE INTO `role_permissions` (`role_id`, `permission_id`, `created_at`)
SELECT r.`id`, p.`id`, NOW(3)
FROM `roles` r
JOIN `permissions` p ON p.`key` IN ('ai_analysis:use', 'ai_analysis:authorize')
WHERE r.`organization_id` IS NULL
  AND r.`key` IN ('super_admin', 'organization_admin');

-- 3c. ai_analysis:use only: security_analyst.
INSERT IGNORE INTO `role_permissions` (`role_id`, `permission_id`, `created_at`)
SELECT r.`id`, p.`id`, NOW(3)
FROM `roles` r
JOIN `permissions` p ON p.`key` = 'ai_analysis:use'
WHERE r.`organization_id` IS NULL
  AND r.`key` = 'security_analyst';

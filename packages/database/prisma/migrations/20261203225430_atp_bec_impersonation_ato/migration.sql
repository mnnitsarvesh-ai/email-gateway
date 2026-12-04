-- Step ATP-7: phishing, BEC and impersonation enhancements with ATO integration
-- (docs/plan/steps/46-atp-bec-impersonation-ato.md §3, G1-G7; ADR-0118). Migration 53.
--
-- What changes (two new tables: 208 tables, 45 partitioned, unchanged):
--   * tenant_protected_brands (G1): a tenant's protected brands (name, normalized name unique per
--     organization, aliases, official domains, enabled, CAS version). Read by the BEC engine
--     (display-name impersonation D2, lookalike targets L3/R3/K3) and the url engine (lookalike
--     targets). At most BEC_MAX_PROTECTED_BRANDS (50) per organization (api-enforced).
--   * bec_trusted_relationships (G2): (external sender address|domain, internal recipient
--     address) pairs with a mandatory expiry; rules T3/T4. Unique (organization_id, sender_kind,
--     sender_value, recipient_address): 8 + 1 + 2 x 320 x 4 = 2 569 bytes, inside the 3 072-byte
--     InnoDB key limit of utf8mb4 DYNAMIC rows, so no prefix index is needed. At most
--     BEC_MAX_TRUSTED_RELATIONSHIPS (1 000) per organization (api-enforced).
--   * bec_scan_results.account_risk JSON NULL (G7): the envelope sender's ATO account snapshot
--     `bec-account-risk/1` of outbound/internal mail (both risk readers read it).
--   * bec_contact_history.scope ENUM appends `name` (G4: display name -> From-domain
--     fingerprints; opt-in history only, keyed HMACs as the other scopes).
--   Both new tables: FK organizations ON DELETE RESTRICT and users ON DELETE SET NULL like the
--   other BEC tenant tables; deleted explicitly by organization deletion
--   (docs/runbooks/organization-deletion.md).
--
-- No message content: brand names/aliases/domains and relationship addresses are tenant
-- configuration; the snapshot holds a level, a score and two booleans; history rows hold hashes.
--
-- Locking (online DDL; MySQL 8.4):
--   1. Appending an ENUM value at the end of the list (fewer than 256 members) is a metadata-only
--      change: ALGORITHM=INSTANT.
--   2. ADD COLUMN ... NULL on the partitioned bec_scan_results (ADR-0014): ALGORITHM=INSTANT
--      (metadata only, no table rebuild, no partition rewrite).
--   3. Two new empty tables (the FKs to organizations and users take shared metadata locks only).
--
-- Deploy order: this migration, then the email-worker and the api of ATP-7, then the portal.
-- Older releases never read or write the new tables or the column, and never read `name` rows.
--
-- Rollback (never automatic; after rolling the email-worker, api and portal back to ATP-5):
--   DELETE FROM bec_contact_history WHERE scope = 'name';
--   DROP TABLE bec_trusted_relationships, tenant_protected_brands;
--   ALTER TABLE bec_scan_results DROP COLUMN account_risk, ALGORITHM=INSTANT;
--   The appended ENUM value may stay (append-only; an older release never writes it).
--   Delete the migration's `_prisma_migrations` row.

-- 1. bec_contact_history: appended scope `name` (G4).
ALTER TABLE `bec_contact_history`
    MODIFY `scope` ENUM('sender', 'pair', 'name') NOT NULL,
    ALGORITHM=INSTANT;

-- 2. bec_scan_results: the ATO account snapshot (G7).
ALTER TABLE `bec_scan_results`
    ADD COLUMN `account_risk` JSON NULL,
    ALGORITHM=INSTANT;

-- 3. tenant_protected_brands (G1).
CREATE TABLE `tenant_protected_brands` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `public_id` CHAR(36) NOT NULL,
    `organization_id` BIGINT UNSIGNED NOT NULL,
    `name` VARCHAR(128) NOT NULL,
    `normalized_name` VARCHAR(160) NOT NULL,
    `aliases` JSON NOT NULL,
    `domains` JSON NOT NULL,
    `enabled` BOOLEAN NOT NULL DEFAULT true,
    `version` INTEGER UNSIGNED NOT NULL DEFAULT 1,
    `created_by_user_id` BIGINT UNSIGNED NULL,
    `updated_by_user_id` BIGINT UNSIGNED NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    `updated_at` DATETIME(3) NOT NULL,

    UNIQUE INDEX `tenant_protected_brands_public_id_key`(`public_id`),
    INDEX `tenant_protected_brands_organization_id_enabled_id_idx`(`organization_id`, `enabled`, `id`),
    UNIQUE INDEX `tenant_protected_brands_organization_id_normalized_name_key`(`organization_id`, `normalized_name`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- 4. bec_trusted_relationships (G2).
CREATE TABLE `bec_trusted_relationships` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `public_id` CHAR(36) NOT NULL,
    `organization_id` BIGINT UNSIGNED NOT NULL,
    `sender_kind` ENUM('address', 'domain') NOT NULL,
    `sender_value` VARCHAR(320) NOT NULL,
    `recipient_address` VARCHAR(320) NOT NULL,
    `reason` VARCHAR(512) NOT NULL,
    `expires_at` DATETIME(3) NOT NULL,
    `version` INTEGER UNSIGNED NOT NULL DEFAULT 1,
    `created_by_user_id` BIGINT UNSIGNED NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    `updated_at` DATETIME(3) NOT NULL,

    UNIQUE INDEX `bec_trusted_relationships_public_id_key`(`public_id`),
    INDEX `bec_trusted_relationships_organization_id_expires_at_idx`(`organization_id`, `expires_at`),
    UNIQUE INDEX `bec_trusted_relationships_organization_id_sender_kind_sender_key`(`organization_id`, `sender_kind`, `sender_value`, `recipient_address`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- 5. Foreign keys (organizations RESTRICT, users SET NULL).
-- AddForeignKey
ALTER TABLE `tenant_protected_brands` ADD CONSTRAINT `tenant_protected_brands_organization_id_fkey` FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE `tenant_protected_brands` ADD CONSTRAINT `tenant_protected_brands_created_by_user_id_fkey` FOREIGN KEY (`created_by_user_id`) REFERENCES `users`(`id`) ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE `tenant_protected_brands` ADD CONSTRAINT `tenant_protected_brands_updated_by_user_id_fkey` FOREIGN KEY (`updated_by_user_id`) REFERENCES `users`(`id`) ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE `bec_trusted_relationships` ADD CONSTRAINT `bec_trusted_relationships_organization_id_fkey` FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE `bec_trusted_relationships` ADD CONSTRAINT `bec_trusted_relationships_created_by_user_id_fkey` FOREIGN KEY (`created_by_user_id`) REFERENCES `users`(`id`) ON DELETE SET NULL ON UPDATE CASCADE;

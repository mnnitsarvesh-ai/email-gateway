-- Step ATP-2: QR-code phishing protection (docs/plan/steps/42-atp-qr-code-phishing.md §3.1, QR10;
-- ADR-0113). Migration 49.
--
-- What changes (one new partitioned table: 201 tables, 43 partitioned):
--   * New table qr_code_findings (PARTITIONED RANGE COLUMNS(received_at), monthly, 6 months,
--     core; no foreign keys): one row per decoded QR symbol and one row (symbol_index 0, symbol
--     columns NULL) per image whose decode hit a limit or crashed, written by the email-worker
--     url engine in the finalize transaction of the url final row (idempotent on the unique key
--     (scan_id, image_index, symbol_index, received_at)). The table follows ADR-0014 (composite
--     primary key ending with the partition column, every unique key includes it, no foreign
--     keys) and is created with the single catch-all partition pmax that
--     `pnpm db:partitions apply` splits (registry: monthly('qr_code_findings', 'received_at', 6,
--     'core')).
--   * No existing table changes: the new URL source `qr` lives in message_urls.sources (JSON
--     `{source: count}`), the new codes in the JSON code columns, the round summary in
--     scan_engine_results.evidence (JSON). No data section, no RBAC change.
--
-- No message content: never image bytes, never non-URL payload text (kind, length and SHA-256
-- only; no hash for Wi-Fi payloads, which hold a credential). Organization purge: a message-graph
-- table pruned with its partitions (docs/runbooks/organization-deletion.md).
--
-- Locking: one new empty table (no lock on any existing table).
--
-- Rollback (never automatic; after rolling the email-worker, api and portal back to AI-7b):
--   DROP TABLE qr_code_findings;
--   delete the migration's `_prisma_migrations` row. The `evidence.qr` keys, the `qr` source and
--   the QR codes already stored in JSON columns stay; check that the rolled-back readers accept
--   them (or let those rows age out) before rolling the api back.

-- 1. qr_code_findings (§3.1, QR10).
-- Partitioned (monthly) by RANGE COLUMNS(received_at); see ADR-0014 and docs/plan/steps/01-database.md D3.
-- MySQL rules: no foreign keys to or from this table, and every PRIMARY/UNIQUE key includes received_at.
-- Created with the single catch-all partition pmax (retention 6 months, core, like url_scan_results).
CREATE TABLE `qr_code_findings` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `received_at` DATETIME(3) NOT NULL,
    `message_id` BIGINT UNSIGNED NOT NULL,
    `organization_id` BIGINT UNSIGNED NOT NULL,
    `scan_id` BIGINT UNSIGNED NOT NULL,
    `image_index` SMALLINT UNSIGNED NOT NULL,
    `symbol_index` TINYINT UNSIGNED NOT NULL,
    `image_origin` ENUM('inline_image', 'attachment_image', 'html_data_image') NOT NULL,
    `part_index` SMALLINT UNSIGNED NULL,
    `image_sha256` CHAR(64) NULL,
    `image_type` VARCHAR(8) NOT NULL,
    `size_bytes` INTEGER UNSIGNED NOT NULL,
    `width` INTEGER UNSIGNED NULL,
    `height` INTEGER UNSIGNED NULL,
    `frame_count` SMALLINT UNSIGNED NULL,
    `status` ENUM('decoded', 'limit', 'error') NOT NULL,
    `limit_code` VARCHAR(32) NULL,
    `error_code` VARCHAR(32) NULL,
    `symbology` VARCHAR(16) NULL,
    `payload_kind` ENUM('url', 'text', 'wifi', 'tel', 'sms', 'email', 'contact', 'geo', 'other') NULL,
    `payload_length` SMALLINT UNSIGNED NULL,
    `payload_truncated` BOOLEAN NOT NULL DEFAULT false,
    `payload_sha256` CHAR(64) NULL,
    `url_seq` SMALLINT UNSIGNED NULL,
    `decoder_version` VARCHAR(48) NOT NULL,
    `duration_ms` INTEGER UNSIGNED NOT NULL,
    `created_at` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),

    INDEX `qr_code_findings_message_id_received_at_idx`(`message_id`, `received_at`),
    INDEX `qr_code_findings_organization_id_received_at_idx`(`organization_id`, `received_at`),
    UNIQUE INDEX `qr_code_findings_scan_id_image_index_symbol_index_received_a_key`(`scan_id`, `image_index`, `symbol_index`, `received_at`),
    PRIMARY KEY (`id`, `received_at`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci
PARTITION BY RANGE COLUMNS(`received_at`) (PARTITION `pmax` VALUES LESS THAN (MAXVALUE));

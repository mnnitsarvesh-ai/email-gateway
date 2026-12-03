-- Step ATP-3: deep static analysis in the round, URL and attachment depth
-- (docs/plan/steps/43-atp-static-analysis-depth.md §3.1, SA3, SA10, SA11; ADR-0114). Migration 50.
--
-- What changes (no new table: 201 tables, 43 partitioned):
--   * attachment_scan_results.static_analysis JSON NULL (after `archive`): the in-round static
--     analysis of one attachment `{ v: 1, analyzerVersion, partial, findings[≤ 64] { code,
--     confidence, count, scope } }` (SA3), written by the email-worker's existing
--     insertAttachmentRows in the finalize transaction (idempotent unique key unchanged).
--   * url_scan_results.download JSON NULL (after `landing`): the scan of a file served by a
--     scanned link `{ v: 1, sha256, sizeBytes, truncated, contentType, detectedType, typeFamily,
--     clamavSignature, yaraRules[≤ 8], knownHash { gate, severity }, staticCodes[≤ 16], verdict }`
--     (SA10), written by the existing insertUrlRows (idempotent unique key unchanged).
--   No index, no backfill: rows written before ATP-3 keep NULL (the readers return null).
--
-- No content: codes, counts, index paths, hashes, type ids, signature and rule names only; never
-- attachment or download bytes, document text, document links beyond message_urls, file or entry
-- names. Organization purge: both tables are message-graph tables pruned with their partitions
-- (docs/runbooks/organization-deletion.md); nothing new to purge.
--
-- Locking: both tables are partitioned (ADR-0014); adding a nullable JSON column is an INSTANT
-- metadata change on MySQL 8.4 (no algorithm is forced; verified by the clean-schema check).
--
-- Rollback (never automatic; after rolling the email-worker and the api back to ATP-2):
--   ALTER TABLE attachment_scan_results DROP COLUMN static_analysis;
--   ALTER TABLE url_scan_results DROP COLUMN download;
--   delete the migration's `_prisma_migrations` row.

-- 1. attachment_scan_results.static_analysis (SA3).
ALTER TABLE `attachment_scan_results` ADD COLUMN `static_analysis` JSON NULL AFTER `archive`;

-- 2. url_scan_results.download (SA10).
ALTER TABLE `url_scan_results` ADD COLUMN `download` JSON NULL AFTER `landing`;

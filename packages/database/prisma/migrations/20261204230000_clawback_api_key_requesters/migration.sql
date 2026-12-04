-- Step 14.1 (full audit, finding AUTHZ-01): the API key behind a clawback request and submit
-- (docs/plan/steps/37-api-mode-clawback-reporting.md C6, C-I4). Migration 56.
--
-- What changes:
--   * api_clawbacks.requested_by_api_key_id / submitted_by_api_key_id: api_keys.id of the key
--     that created / submitted the clawback (NULL for a user session or a system clawback; no FK,
--     as requested_by_user_id and submitted_by_user_id). The api resolves each key to
--     api_keys.created_by_user_id when a purge approval is decided, so the user accountable for a
--     key can never be the second approver of that key's purge (as quarantine Q14
--     requested_by_api_key_id).
--
-- Existing rows keep NULL (their key is unknown): a pending approval requested through a key
-- before this migration is decided as before. No index (read by primary key only).
--
-- Locking (online DDL; MySQL 8.4): ADD COLUMN … NULL at the end is metadata only,
-- ALGORITHM=INSTANT (no copy, no rebuild).
--
-- Deploy order: this migration, then the api. An older api never reads or writes the columns.
--
-- Rollback (never automatic; after rolling the api back):
--   ALTER TABLE api_clawbacks DROP COLUMN requested_by_api_key_id,
--     DROP COLUMN submitted_by_api_key_id, ALGORITHM=INSTANT;
--   then delete the migration's `_prisma_migrations` row.

ALTER TABLE `api_clawbacks`
    ADD COLUMN `requested_by_api_key_id` BIGINT UNSIGNED NULL,
    ADD COLUMN `submitted_by_api_key_id` BIGINT UNSIGNED NULL,
    ALGORITHM=INSTANT;

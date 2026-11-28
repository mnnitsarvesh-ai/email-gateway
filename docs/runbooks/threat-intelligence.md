# Runbook: threat intelligence (sources, feeds, indicators, lookups)

Step ATP-1 ([design](../plan/steps/39-atp-threat-intelligence.md), [ADR-0108](../architecture/adr/0108-threat-intelligence-sources-feed-ingestion-intel-worker.md) sources and feed ingestion, [ADR-0109](../architecture/adr/0109-threat-intelligence-confidence-trust-gate-tenant-indicators.md) confidence and trust gate, tenant indicators, [ADR-0110](../architecture/adr/0110-indicator-lookup-cache-sightings-clawback.md) lookup path and cache; deployment [intel-worker.md](../deployment/intel-worker.md); lookups in the mail path [url-protection.md](../deployment/url-protection.md#threat-intelligence-lookups-step-atp-1-local_feed2-url-map2), [attachment-scanning.md](../deployment/attachment-scanning.md), [account-takeover.md](../deployment/account-takeover.md); API [docs/api/README.md](../api/README.md)).

The **intel-worker** syncs enabled threat-intelligence sources (plain lists, CSV, JSON APIs, STIX 2.1 / TAXII 2.1, MISP feeds) into `threat_indicators` and `malware_signatures` (`source = feed:<source_key>`, `source_id`), records every run in `threat_intel_sync_runs`, expires missing entries behind the mass-removal guard and flushes sightings. It consumes no queue and emits no event; it is the only component with egress to feeds and the only one that decrypts feed credentials. Every lookup (URL engine, click-service, attachment engine, ATO enrichment, api lookup, API-mode clawback sweep) reads MySQL through one repository with a generation-invalidated, HMAC-authenticated Redis cache and the confidence and trust **gate**: only an analyst row, a sandbox hash or a `high`-trust source at or above the malicious threshold (default 80 effective confidence) can produce `url.feed_malicious` / `malware.known_hash` and thus a hard block; everything else is at most `suspicious`.

- Alerts: [IntelWorkerDown](#intelworkerdown) · [TiFeedSyncFailing](#tifeedsyncfailing) · [TiFeedStale](#tifeedstale) · [TiFeedRemovalGuard](#tifeedremovalguard) · [TiLookupErrors](#tilookuperrors) · [TiSightingsFlushFailing](#tisightingsflushfailing)
- Procedures: [adding and enabling a source (licence check)](#adding-and-enabling-a-source-licence-check-d2) · [sync failures](#sync-failures) · [stale feeds](#stale-feeds) · [removal guard](#removal-guard) · [false positives and suppression](#false-positives-and-suppression) · [disabling a poisoned source](#disabling-a-poisoned-source) · [deleting a source](#deleting-a-source) · [credential rotation](#credential-rotation) · [Rspamd export](#rspamd-export) · [cache troubleshooting](#cache-troubleshooting) · [tenant indicators](#tenant-indicators) · [metrics](#metrics) · [local stack](#local-stack)

Ground rules: **no third-party feed is enabled by default** (product-owner decision D2); nothing is seeded or enabled by a migration. Never paste a feed credential, a licence text or an indicator value of a tenant into a ticket. Logs, metrics and audit rows carry ids, codes and counts only (`source` labels are source keys). Platform administration is portal-only (page 15 "Platform — Feeds/Indicators/Hashes/Search", or the api with `platform:threat_intel_manage` and MFA); the assistant cannot change sources.

## Source states

| Column                                                       | Meaning                                                                                                                                                                                                  |
| ------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enabled`                                                    | `false` for every new source; `true` only after a licence confirmation of the current licence fields. Disabling takes effect within about a second (generation bump): its rows stop matching.            |
| `status`                                                     | `active`, or `deleting` (the worker purges the rows in batches of 5 000, then the source and its runs)                                                                                                   |
| `trust`                                                      | `low` (default) / `medium` (at most suspicious) / `high` (may block mail); `authoritative` is the built-in analyst source only                                                                           |
| `licence_confirmed_at`, `licence_terms_sha256`               | the recorded confirmation and the SHA-256 of `licence_name \n licence_url \n terms_note \n url` it confirmed; any change of the four fields (licence text or feed URL) clears it and disables the source |
| `next_run_at`, `sync_requested_at`                           | the scheduler starts a run when `next_run_at <= now` or a sync was requested ("Sync now")                                                                                                                |
| `last_success_at`, `consecutive_failures`, `last_error_code` | health; `stale` (api, metric) = enabled and no success within 3 × the schedule                                                                                                                           |
| `active_indicator_count`                                     | active rows after the last run                                                                                                                                                                           |

Run statuses (`threat_intel_sync_runs.status`): `succeeded`; `partial` (a limit — entries, pages, bytes — or the removal guard; rows written stay, no removals); `failed` (fetch, parse or auth error before completion; nothing removed, the cursor does not advance; retried with backoff `min(schedule, 5 min × 2^(failures-1))`); `cancelled` (disabled or deleted during the run). Error codes: `http_status`, `timeout`, `dns_error`, `connection_error`, `tls_error`, `blocked`, `too_large`, `parse_error`, `auth_error`, `credential_unavailable`, `config_invalid`, `worker_lost`, `internal`. Warnings: `removal_guard`, `entry_limit`, `page_limit`, `byte_limit`, `cursor_reset`, `rejected_ratio_high`.

```sql
-- Health of every source (writer).
SELECT source_key, enabled, status, trust, last_success_at, consecutive_failures, last_error_code,
       active_indicator_count, next_run_at, sync_requested_at
  FROM threat_intel_sources ORDER BY source_key;
-- The last runs of one source.
SELECT r.id, r.trigger, r.status, r.started_at, r.duration_ms, r.http_status, r.entries_total,
       r.entries_accepted, r.entries_rejected, r.inserted, r.updated, r.removed, r.error_code,
       r.warnings, r.rejected_by_reason
  FROM threat_intel_sync_runs r JOIN threat_intel_sources s ON s.id = r.source_id
 WHERE s.source_key = ? ORDER BY r.id DESC LIMIT 20;
```

## Adding and enabling a source (licence check, D2)

1. **Legal check first.** Read the feed's licence and terms; confirm that the platform may use it for filtering mail of its customers (commercial use, redistribution to tenants as verdicts, attribution, rate limits). Record who checked and which terms apply in the source's terms note. The checklist is in [intel-worker.md](../deployment/intel-worker.md#licence-checklist-d2).
2. Portal → Threat intelligence → **Platform — Feeds** → **Add source**: key (immutable; rows carry `feed:<key>`), name, format and its settings (column mapping, JSON pointers, TAXII mode, MISP non-IDS option), feed URL (`https` only), trust (start with `low`), defaults (confidence, severity, category, expiry), schedule (15–10 080 min), removal mode (snapshot lists: expire missing entries; TAXII and MISP: keep until expiry or revocation), authentication and, optionally, the credential (write-only), licence name, URL and terms note. The source is created **disabled**.
3. **Confirm licence…** shows the current licence fields and their hash; the confirmation records your user, the time and the hash (`threat_intel_source.licence_confirmed`).
4. **Enable** (`409 ti_source_licence_unconfirmed` without a current confirmation, `422 ti_source_config_invalid` for an invalid format document, `422 ti_source_credential_missing` for an authenticating source without credential). Enabling schedules the first run at once.
5. Watch the first run in **Sync history**: status, HTTP status, counters, rejected reasons (`public_suffix`, `protected_value`, `unsupported_type`, … — a high `rejected_ratio_high` usually means a wrong column mapping or type), warnings.
6. Raise the trust to `high` only after the feed proved precise: the portal asks for an explicit acknowledgement that a `high` source may block mail for every organization (audited `trustChanged`). Prefer `medium` for broad lists.

Changing the licence name, licence URL, terms note or the **feed URL** later **revokes the confirmation and disables the source** in the same update (audited `licenceRevoked`); confirm again and re-enable. Raising an enabled source's trust to `high`, or enabling a `high`-trust source, re-lists its rows that can now be `malicious` (`listed_at = now`, audited `relisted` counts), so the API-mode clawback sweep checks them again (TI14).

## Sync failures

A failed run writes no removals and keeps the cursor; rows of earlier runs keep matching until they expire. By error code:

| Code                                                    | Check                                                                                                                                                                        |
| ------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `http_status` (`http_status` column)                    | the provider's status page; 429/503: lengthen the schedule; 404: the URL changed                                                                                             |
| `auth_error` (401/403)                                  | the credential expired or was revoked: [rotate it](#credential-rotation)                                                                                                     |
| `credential_unavailable`                                | the worker cannot decrypt (a key rotated without `_PREVIOUS`, or a credential encrypted by another environment): set the credential again                                    |
| `timeout`, `connection_error`, `dns_error`, `tls_error` | egress: the egress proxy (`TI_EGRESS_PROXY_URL`) is up, `TI_EGRESS_ALLOWED_HOSTS` lists the host, the NetworkPolicy allows the proxy; TLS: the provider's certificate chain  |
| `blocked`                                               | the SSRF guard refused an address (the feed host resolves to, or redirects to, a private / internal address): never allow-list it; ask the provider for a public endpoint    |
| `too_large`, warning `byte_limit`                       | the body exceeds `TI_MAX_FEED_BYTES` (64 MiB) / `TI_MAX_JSON_BYTES` (16 MiB) or a compressed body expands beyond the cap: use a delta format (TAXII, MISP) or a smaller list |
| `parse_error`, `config_invalid`                         | the format changed or the settings are wrong: compare a sample with the column mapping / pointers (a sample is never stored by the platform)                                 |
| `worker_lost`                                           | a run was still `running` after `TI_RUN_STALE_MINUTES` (worker restart); the next run repeats it idempotently                                                                |

"Sync now" (`POST …/sync`, 10 per hour per source) starts a manual run within one scheduler tick (`TI_SCHEDULER_TICK_SECONDS`, 15 s).

### TiFeedSyncFailing

`ti_source_consecutive_failures{source} >= 3` for 15 minutes. Open the source in the portal, read the last runs' error codes and follow the table above. If the provider is down for long, disable the source (its rows stop matching at once) or leave it (rows keep matching until they expire). The counter resets with the next `succeeded` or `partial` run.

## Stale feeds

### TiFeedStale

`ti_source_stale{source} == 1` for 30 minutes: an enabled source has had no successful run within 3 × its schedule (the api's `stale` flag, the portal's **Stale** badge). Causes: failures (see above), the intel-worker down ([IntelWorkerDown](#intelworkerdown)), or the scheduler lock held by a stuck replica (`ti_leader{job="scheduler"}` is 1 on exactly one replica; restart the replica that holds it). Stale rows keep matching until their expiry: if the feed's entries are short-lived, disable the source.

## Removal guard

### TiFeedRemovalGuard

A complete snapshot run of an `expire_missing` source would have expired more than `TI_MAX_REMOVAL_PERCENT` (default 50 %) of the source's active rows: the worker removed nothing and finished `partial` with warning `removal_guard`. Usually the provider served an empty or truncated list. Check the run's counters (`entries_total` vs the previous runs). If the shrink is genuine (the provider retired most entries), run a sync again after confirming with the provider; if it repeats and is genuine, disable the source, delete it and add it again (fresh rows). Never raise `TI_MAX_REMOVAL_PERCENT` for one feed.

## False positives and suppression

A feed row that blocks or flags legitimate mail:

1. **Platform — Search** (or `GET /platform/threat-intel/search?type=&value=`) shows every platform row listing the value with its source, trust, confidence, effective confidence, gate and whether it matches now (audited `threat_intel.searched`, value hash only).
2. **Suppress** the row (Platform — Indicators or Platform — Hashes → row action, with a reason; `POST /platform/threat-indicators/{id}/suppress`, `POST /platform/threat-hashes/{sha256}/sources/{source}/suppress`). It stops matching for every organization within about a second (generation bump). **Syncs never change the status**: the row stays suppressed while the feed keeps listing it (its `last_seen_at` still advances).
3. Analyst rows are removed (`DELETE`); feed rows cannot be removed (`409 ti_indicator_feed_managed`) — suppress them.
4. **Unsuppress** when the provider fixed the entry; the row counts as newly listed (`listed_at = now`), so the API-mode clawback sweep evaluates it again.
5. A tenant's own indicator is the tenant's decision ([tenant indicators](#tenant-indicators)); the platform cannot suppress it.

Mail already quarantined by the row is released through the quarantine as usual ([quarantine.md](quarantine.md)).

## Disabling a poisoned source

A source that suddenly lists popular domains or many legitimate hosts (a compromised or broken feed):

1. **Disable** it at once (portal or `POST /platform/threat-intel/sources/{id}/disable`). The platform generation is bumped in the same transaction: every consumer stops matching its rows within `TI_GENERATION_MEMO_MS` (1 s); cached entries are under the old generation and are never read again.
2. Lower its trust to `low` before any re-enable (a `low` source can never block).
3. Check what it affected: `SELECT indicator_type, COUNT(*) FROM threat_indicators WHERE source_id = ? AND listed_at > NOW() - INTERVAL 1 DAY GROUP BY indicator_type;` and the quarantine of the last hours.
4. The platform's own hosts (`TI_PROTECTED_DOMAINS`, their parents and subdomains), public suffixes and CIDR prefixes broader than /16 (IPv4) or /32 (IPv6) are always refused by normalization, so a feed can never list them.
5. Delete the source when it will not come back ([deleting a source](#deleting-a-source)).

## Deleting a source

Only a disabled source can be deleted (`409 ti_source_enabled`). `DELETE /platform/threat-intel/sources/{id}` sets `status = deleting` (`202`); the intel-worker's maintenance leader deletes its indicators and hashes in batches of 5 000 under the source lock, then the source (its sync runs cascade) and bumps the platform generation. Rows of a `deleting` source never match. Expired or removed feed rows are purged 30 days after their expiry (`TI_EXPIRED_RETENTION_DAYS`); sync runs after 90 days (`TI_SYNC_RUN_RETENTION_DAYS`).

## Credential rotation

Feed credentials are write-only: the api encrypts them (AES-256-GCM, key `THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY`, AAD of the source and credential version) and never returns them; only the intel-worker decrypts, per run.

- **Provider credential changed:** portal → source → **Replace credential…** (`PUT …/credential`; increments the credential version). The next run uses it. **Clear credential** (`DELETE …/credential`) removes it; an authenticating source then fails with `auth_error` / `credential_unavailable`.
- **Encryption key rotation:** follow [intel-worker.md](../deployment/intel-worker.md#credentials-and-key-rotation): new key as `THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY`, the old one as `_PREVIOUS` (decrypt only) on the api and the intel-worker; re-set each source's credential (re-encrypts with the new key); then remove `_PREVIOUS`. A run that cannot decrypt fails with `credential_unavailable` and never logs the value.

## Rspamd export

Off by default (`TI_RSPAMD_MAP_ENABLED=false`, map path answers 404). When on, every intel-worker replica serves `GET /maps/eg-bad-url-hosts.map` (plain hosts of **platform** `domain` rows gated malicious, from the analyst source or feeds with `rspamd_export`, newest first, at most `TI_RSPAMD_MAP_MAX_ENTRIES`; `ETag` / `304`; rebuilt every `TI_RSPAMD_MAP_REFRESH_SECONDS`). Point the existing `RSPAMD_BAD_URL_MAP_URL` at `http://intel-worker:3088/maps/eg-bad-url-hosts.map`; Rspamd's `EG_BAD_URL` matches exact hosts only (the URL engine still matches subdomains). Check: `curl -s -o /dev/null -w '%{http_code}' http://<worker>:3088/maps/eg-bad-url-hosts.map` (200, or 503 before the first build), `ti_rspamd_map_entries`, `ti_rspamd_map_capped` (1 = the cap cut entries: raise it or export fewer sources). Tenant rows, URLs, IPs and CIDRs are never exported.

## Cache troubleshooting

MySQL is authoritative; Redis is a cache that may be lost, poisoned (MAC-checked) or unavailable without changing a verdict. Keys: `eg:ti:v1:p:<platform generation>:<kind>:<sha256>`, `eg:ti:v1:o<organization>:<generation>:<kind>:<sha256>`, `eg:ti:v1:h:<generation>:<sha256>`.

- **A change does not apply:** every writer bumps `threat_intel_generations` in the transaction of its change (`SELECT * FROM threat_intel_generations WHERE scope_key IN ('platform', 'org:<id>');`). Consumers memoize the generation for `TI_GENERATION_MEMO_MS` (1 s). If a direct SQL change was made (never in production), bump it: `INSERT INTO threat_intel_generations (scope_key, organization_id, generation, updated_at) VALUES ('platform', NULL, 1, NOW(3)) ON DUPLICATE KEY UPDATE generation = generation + 1, updated_at = NOW(3);`.
- **Redis down or slow:** consumers go to MySQL directly (`ti_lookup_total{result="bypass"}` rises); verdicts stay correct, MySQL load rises.
- **Bad MAC** (a key written with another `TI_CACHE_HMAC_KEY`, or tampering): the value is ignored and read from MySQL. Every consumer of one environment needs the same `TI_CACHE_HMAC_KEY`.
- **Emergency:** `TI_CACHE_ENABLED=false` on the consumers forces MySQL for every lookup. Never flush Redis for this: old generations are simply never read again and expire with their TTL.

### TiLookupErrors

`ti_lookup_total{result="error"}` above 5 % of a consumer's lookups for 10 minutes: the lookups failed against MySQL (not Redis). The URL engine then records `url.reputation_unavailable` (never `clean`), the attachment engine fails the attempt (retried), the click-service rechecks fail closed to its policy. Check the consumer's MySQL connectivity and the reader/writer health ([local stack](local-stack.md) locally); `InconsistentReadError` in the logs means a row outside the request came back (echo check) and is retried.

## Tenant indicators

Organizations manage their own URL, domain, IP and CIDR indicators (portal → Threat intelligence → **Our indicators**, or `/threat-intelligence/indicators`; `threat_intel:manage` and an MFA session for writes; ≤ 10 000 per organization, bulk ≤ 500). They affect only that organization's verdicts (high/critical → `url.tenant_indicator_malicious`, a hard block `hb.url_tenant_blocked`; low/medium → `url.tenant_indicator_suspicious`), are not trust-gated, never reach the Rspamd map, platform views or another tenant's cache. Tenants see platform matches only as source kind, trust tier, confidence, gate and the number of sources — never source names, licence texts or global hit counts. Support questions about a tenant's own indicator go to the tenant's administrators; the platform does not edit tenant rows. Organization deletion purges them (`THREAT_INTEL_PURGE_ORDER`, [organization-deletion.md](organization-deletion.md)).

## IntelWorkerDown

No intel-worker replica is scraped. Without it no feed is synced (rows keep matching until they expire; sources become stale), no `deleting` source is purged, sightings are not flushed (Redis buckets expire after 3 days) and the optional Rspamd map is not served (Rspamd keeps its last copy). Mail flow is **not** affected. Check the pods / container (`/health/live`, `/health/ready` = MySQL as `gateway_intel` + Redis), the `INTEL_DATABASE_URL` account grants and the configuration validation in the logs (the worker refuses TEST-ONLY seams outside local/ci).

## TiSightingsFlushFailing

The sightings leader failed to flush `eg:ti:hits:*` buckets into `hit_count` / `last_hit_at`. Counts are display-only (never used by a verdict); buckets survive 3 days, so a flush within that time loses nothing (a crash between update and delete may count an hour twice). Check MySQL write access of `gateway_intel` on `threat_indicators` / `malware_signatures` and the worker logs (`sightings` job).

## Metrics

Worker (`/metrics` on 3088): `ti_sync_runs_total{source,status}`, `ti_sync_duration_seconds{source}`, `ti_sync_entries_total{source,outcome}`, `ti_sync_rejected_total{source,reason}`, `ti_sync_warnings_total{source,warning}`, `ti_source_last_success_timestamp_seconds{source}`, `ti_source_consecutive_failures{source}`, `ti_source_stale{source}`, `ti_source_active_indicators{source}` (gauges refreshed every 30 s from MySQL on every replica), `ti_fetch_total{outcome}`, `ti_sightings_flush_total{result}`, `ti_rspamd_map_entries`, `ti_rspamd_map_capped`, `ti_maintenance_rows_total{task}`, `ti_leader{job}`. Consumers (email-worker, click-service, ato-worker): `ti_lookup_total{consumer,result}` (hit / miss / bypass / error), `ti_lookup_duration_seconds{consumer}`, `ti_gate_total{consumer,gate,scope}`.

## Local stack

The TEST-ONLY fixture feed server `ti-feed-test` (Compose profile `smtp-test`; HTTPS on the `urltest` network as `feeds.ti-feed.test` / 203.0.113.30 with a test-pki leaf; admin API on `127.0.0.1:${TI_FEED_TEST_ADMIN_HOST_PORT}`: `POST /scenario`, `GET /requests` with header names only, `POST /reset`) serves generated `.test` entries in every format and the failure modes `500`, `401`, `slow`, `oversized`, `gzip_bomb`, `malformed`, `redirect_internal`, `redirect_cross_origin`, `truncated`. The stack suite `tests/integration/threat-intel.test.ts` drives it through the real api, intel-worker, Postfix, URL engine, click-service and attachment engine (design §10.6); the intel-worker's own suites run the fixture in process. Local `.env` enables the TEST-ONLY seams `TI_ALLOW_HTTP_SOURCES`, `TI_FETCH_TEST_ALLOW_CIDRS`, `TI_FETCH_TEST_DIAL_MAP`; the worker refuses them outside `APP_ENV=local|ci`.

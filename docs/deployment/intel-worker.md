# intel-worker: threat-intelligence feeds (step ATP-1)

The `intel-worker` deployable syncs the **platform threat-intelligence sources** a platform administrator registered and enabled (plain lists, CSV, JSON / NDJSON, STIX 2.1 bundles and TAXII 2.1 collections, MISP feeds) into `threat_indicators` / `malware_signatures`, records every run in `threat_intel_sync_runs`, expires missing entries behind a mass-removal guard, applies retention, flushes sightings (hit counts) and optionally serves an Rspamd host map. Design: [step ATP-1](../plan/steps/39-atp-threat-intelligence.md) (TI3, TI10–TI12, TI16–TI18), [ADR-0108](../architecture/adr/0108-threat-intelligence-sources-feed-ingestion-intel-worker.md) (sources, feed ingestion, licences off by default), [ADR-0109](../architecture/adr/0109-threat-intelligence-confidence-trust-gate-tenant-indicators.md) (confidence and trust gate), [ADR-0110](../architecture/adr/0110-indicator-lookup-cache-sightings-clawback.md) (lookup cache, sightings, Rspamd export). Runbook: [threat-intelligence](../runbooks/threat-intelligence.md).

**Nothing is enabled by default (D2, TI-I5).** No migration, seed, ConfigMap or Compose file configures or enables a third-party feed. A platform administrator adds each source (always created disabled), records the licence confirmation and enables it; the worker never syncs a disabled or deleting source.

## What runs where

| Component   | Replicas                                  | What it does                                                                                                                                                                                                                                                                                                                                                              |
| ----------- | ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Scheduler   | leader `GET_LOCK('eg:intel:scheduler')`   | Every `TI_SCHEDULER_TICK_SECONDS` selects due sources (enabled, `status = active`, "sync now" first, then `next_run_at <= now` or never scheduled) and starts at most `TI_SYNC_CONCURRENCY` runs, each under `GET_LOCK('eg:intel:source:<id>')`. Trigger: `manual` (pending `sync_requested_at`, cleared when the run starts), `retry` (after failures), else `schedule`. |
| Sync runner | (inside the scheduler)                    | TI3: run row, stale-run recovery, credential decryption, adapter batches, 1 000-row diff-upsert transactions, removal pass with the guard, generation bump, source counters (below).                                                                                                                                                                                      |
| Maintenance | leader `GET_LOCK('eg:intel:maintenance')` | Hourly: `running` runs older than `TI_RUN_STALE_MINUTES` → `failed` / `worker_lost`; feed rows expired more than `TI_EXPIRED_RETENTION_DAYS` ago deleted; runs older than `TI_SYNC_RUN_RETENTION_DAYS` deleted; `deleting` sources purged (indicators and hashes in batches of 5 000, then the source; runs cascade).                                                     |
| Sightings   | leader `GET_LOCK('eg:intel:sightings')`   | Every `TI_SIGHTINGS_FLUSH_SECONDS`: Redis hour buckets `eg:ti:hits:<table>:<yyyymmddhh>` → `hit_count` / `last_hit_at` (TI12). Off with `TI_SIGHTINGS_ENABLED=false`.                                                                                                                                                                                                     |
| Gauges      | every replica                             | Every 30 s the per-source gauges from MySQL (so any replica shows every enabled source).                                                                                                                                                                                                                                                                                  |
| Rspamd map  | every replica (optional)                  | `GET /maps/eg-bad-url-hosts.map` when `TI_RSPAMD_MAP_ENABLED=true` (below).                                                                                                                                                                                                                                                                                               |

HTTP `INTEL_WORKER_HTTP_PORT` (3088): `/health/live`, `/health/ready` (MySQL through `gateway_intel`, Redis), `/metrics`, `/maps/eg-bad-url-hosts.map`. The worker consumes no queue and emits no event (topology stays v19), uses no S3 and has no broker user. Feeds never run in the mail path or in the internet-facing api (TI-I4).

### One sync run (TI3)

1. A `threat_intel_sync_runs` row (`running`); runs of the source still `running` after `TI_RUN_STALE_MINUTES` become `failed` / `worker_lost`. A run is aborted one minute before that threshold.
2. The credential (if any) is decrypted and applied as request headers; the adapter's batches are normalized (`@email-gateway/threat-intel`: protected domains, public suffixes, bounded CIDRs, rejection reasons) and diff-upserted per table in one transaction per batch of ≤ 1 000 rows: echo-checked selects by `(indicator_type, value_sha256)`, inserts (`listed_at = now`), updates (`listed_at = now` when a removed / expired row comes back or its gate rises), one `last_seen_at` update for unchanged rows. Hashes go to `malware_signatures` with `source = feed:<key>`. Revoked entries (STIX `revoked`, MISP `deleted`) expire now. The source is re-read between batches: disabled or deleting → `cancelled`.
3. After the last batch of a **complete** snapshot of an `expire_missing` source (plain list, CSV, JSON, STIX bundle) the rows not listed by this run expire, in batches of 1 000, unless more than `TI_MAX_REMOVAL_PERCENT` % of the source's active rows would go: then nothing is removed and the run ends `partial` with the warning `removal_guard`. TAXII and MISP (`keep_until_expiry`) remove only through revocation and expiry.
4. The platform cache generation is bumped in the same transaction as the final unit of work (and every 50 000 written rows); the source gets `last_run_id`, `last_success_at` / `last_failure_at`, `consecutive_failures`, `last_error_code`, `active_indicator_count`, `next_run_at` (schedule; after a failure `min(schedule, 5 min × 2^(failures−1))`) and — on success only — `sync_cursor`.

Outcomes: `succeeded`; `partial` (entry, page or byte limit, or the removal guard: rows stay, no removals; a partial delta feed keeps its TAXII / MISP position, never ETag / Last-Modified); `failed` (rows already written stay, no removals, no cursor advance); `cancelled`. Error codes are `TI_SYNC_ERROR_CODES` of `@email-gateway/security-contracts`. Logs carry codes and counts only — never a credential, header value, URL query or feed content.

## Configuration keys and accounts

Every key is parsed with bounds by `apps/intel-worker/src/config.ts`; values are never echoed in errors.

| Key                                                                                                           | Default                      | Notes                                                                                                                                                   |
| ------------------------------------------------------------------------------------------------------------- | ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `INTEL_DATABASE_URL`                                                                                          | —                            | The `gateway_intel` account on the MySQL **writer** (below). Kubernetes: `email-gateway-secrets` item `intel-database-url` (`INTEL_DATABASE_URL_FILE`). |
| `REDIS_URL`                                                                                                   | —                            | Sightings buckets.                                                                                                                                      |
| `INTEL_WORKER_HTTP_PORT`                                                                                      | 3088                         |                                                                                                                                                         |
| `THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY` / `_PREVIOUS`                                                        | — / empty                    | 64 hex; decrypt only (the api encrypts). Kubernetes: Secret `email-gateway-threat-intel-credential-key` (`key`, optional `previous-key`).               |
| `TI_MALICIOUS_MIN_CONFIDENCE` / `TI_SUSPICIOUS_MIN_CONFIDENCE`                                                | 80 / 40                      | Gate thresholds (the map exports gate `malicious` only); the same values as every consumer.                                                             |
| `TI_SCHEDULER_TICK_SECONDS`, `TI_SYNC_CONCURRENCY`, `TI_RUN_STALE_MINUTES`                                    | 15, 2, 60                    | 5–300, 1–8, 5–1 440.                                                                                                                                    |
| `TI_MAX_FEED_BYTES`, `TI_MAX_JSON_BYTES`                                                                      | 64 MiB, 16 MiB               | Raw bytes of one response (also the decoded cap of gzip / deflate); one JSON document (page, TAXII envelope, MISP event). JSON ≤ feed bytes.            |
| `TI_MAX_INDICATORS_PER_SOURCE`, `TI_MAX_PAGES`, `TI_MISP_MAX_EVENTS`                                          | 500 000, 200, 500            | Entries, pages and MISP events per run (limits end a run `partial`).                                                                                    |
| `TI_FETCH_CONNECT_TIMEOUT_MS`, `TI_FETCH_TIMEOUT_MS`                                                          | 10 000, 120 000              | Connect (TCP + TLS, proxy CONNECT) and total per request, body included.                                                                                |
| `TI_MAX_REMOVAL_PERCENT`                                                                                      | 50                           | Mass-removal guard (1–100).                                                                                                                             |
| `TI_EXPIRED_RETENTION_DAYS`, `TI_SYNC_RUN_RETENTION_DAYS`                                                     | 30, 90                       | Retention (§3.6 of the design); analyst, sandbox and tenant rows are never purged by the worker.                                                        |
| `TI_SIGHTINGS_ENABLED`, `TI_SIGHTINGS_FLUSH_SECONDS`                                                          | true, 300                    |                                                                                                                                                         |
| `TI_EGRESS_PROXY_URL`, `TI_EGRESS_PROXY_TOKEN`, `TI_EGRESS_ALLOWED_HOSTS`                                     | empty                        | Egress (below). The proxy URL needs the token (`${URL_EGRESS_PROXY_TOKEN}` may be reused).                                                              |
| `TI_PROTECTED_DOMAINS`                                                                                        | —                            | Domains (and their subdomains and parents) no feed may list; the hosts of `URL_CLICK_BASE_URL` and `PORTAL_PUBLIC_URL` are added when they are names.   |
| `TI_RSPAMD_MAP_ENABLED`, `TI_RSPAMD_MAP_REFRESH_SECONDS`, `TI_RSPAMD_MAP_MAX_ENTRIES`                         | false, 300, 200 000          |                                                                                                                                                         |
| `URL_DNS_SERVERS`, `URL_DNS_TIMEOUT_MS`, `URL_DNS_TRIES`, `URL_FETCH_DENY_CIDRS`, `URL_FETCH_DENY_HOSTS`      | (shared with the url engine) | The restricted resolver and the SSRF guard's deny lists (the platform's own ranges and names).                                                          |
| TEST-ONLY `TI_ALLOW_HTTP_SOURCES`, `TI_FETCH_TEST_ALLOW_CIDRS`, `TI_FETCH_TEST_DIAL_MAP`, `URL_FETCH_CA_FILE` | false, empty                 | Refused outside `APP_ENV` `local` / `ci` (by the config and again by the guarded client). Never set in Kubernetes.                                      |

**Database account `gateway_intel`** (`MYSQL_INTEL_USER` / `MYSQL_INTEL_PASSWORD`, created by `infrastructure/mysql/init/01-users.sh` and the `mysql-grants` one-shot after the migrations): `SELECT, INSERT, UPDATE, DELETE` on `threat_indicators`, `malware_signatures`, `threat_intel_sync_runs`, `threat_intel_generations`; `SELECT, UPDATE, DELETE` on `threat_intel_sources`. Nothing else: no message tables, no `INSERT` on sources (the api creates them). Production: create the same account on RDS/Aurora with exactly these grants (the migrator applies the schema first) and store its URL as `intel-database-url`.

Consumers read other keys of the same step (not the worker's): `TI_CACHE_HMAC_KEY` (Secret `email-gateway-ti-cache-key`, key `hmac-key`: `email-worker-url`, `email-worker-attachment`, `click-service`, `ato-detect`, `ato-respond`), the cache / memo / sightings keys and the thresholds (ConfigMap), `TI_TENANT_MAX_INDICATORS` / `TI_TENANT_BULK_MAX` / `TI_PROTECTED_DOMAINS` (api). See [url-protection](url-protection.md), [attachment-scanning](attachment-scanning.md), [account-takeover](account-takeover.md) and [mailbox-worker](mailbox-worker.md) for the consumer side.

## Licence checklist (D2)

Before a platform administrator enables a source:

1. Read the provider's licence and terms of use for **this deployment** (commercial use, redistribution, attribution, rate limits, retention). Record them in the source's `licenceName`, `licenceUrl` and `termsNote`.
2. Confirm the licence in the portal (`POST …/licence-confirmation`): the api stores the user, the time and the SHA-256 of the three fields and the feed URL. Only then does `POST …/enable` succeed.
3. **Editing any licence field or the feed URL revokes the confirmation and disables the source** in the same update (TI5): the licence check covers the endpoint. Re-confirm after every change.
4. Keep the trust at `low` (at most `suspicious`, never a block) until the source has proven itself; `high` lets a source block mail on its own (audited, MFA, portal warning). `authoritative` is reserved for the built-in analyst source.
5. If the licence forbids redistribution, leave `rspamdExport` off (the export makes values visible to the mail plane only, but it is still a copy).
6. Never point a source at a tenant-supplied URL (tenant feeds are not offered; ATP1-6).

## Credentials and key rotation

Source credentials (`header`, `basic`, `bearer`) are encrypted by the api with `THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY` (AES-256-GCM, `v1.<kid>.<iv>.<tag>.<ct>`, AAD bound to the source's public id and `credential_version`) and decrypted only by the intel-worker for each run. They are never returned by the api, never logged, never written to run records; a decryption failure fails the run with `credential_unavailable` (no request is sent). The guarded client drops every caller header on a cross-origin redirect, so a credential never follows a redirect to another host.

Rotation of the key (no downtime):

1. Generate a new 64-hex key. Set it as `key` and the old one as `previous-key` of `email-gateway-threat-intel-credential-key` (Compose: `THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY` and `_PREVIOUS`); restart the api and the intel-worker. The worker decrypts with either key; the api encrypts new credentials with the new key.
2. Re-enter every source credential in the portal (`PUT …/credential`; the version increments). Check that no source still carries the old key id (`credential_key_id`).
3. Remove `previous-key` and restart. A source whose credential was not re-entered now fails with `credential_unavailable` (alert `TiFeedSyncFailing`).

Rotating a provider-side credential: `PUT …/credential` with the new value; the next run uses it.

## Egress

Every request goes through the guarded GET client of `@email-gateway/url-security`: `https` only, the SSRF guard on **every** resolved address (private, loopback, link-local, CGNAT, metadata and documentation ranges refused; `URL_FETCH_DENY_CIDRS` / `URL_FETCH_DENY_HOSTS` added), the socket dials the validated literal, TLS ≥ 1.2 with host verification, ≤ 3 redirects each re-checked, header ≤ 16 KiB, `User-Agent: EmailGateway-ThreatIntel/1`, byte and decoded-byte caps.

- **Proxy mode (Kubernetes base):** `TI_EGRESS_PROXY_URL=http://url-egress-proxy:3128` with the url-egress-proxy token (Secret `email-gateway-url-egress-token`). The proxy resolves, guards and dials again; the intel-worker NetworkPolicy allows only DNS, MySQL, Redis, OTLP and the proxy, and the pod carries `email-gateway.io/egress-client: 'true'`.
- **Direct mode:** `components/intel-direct-egress` sets an empty proxy URL for the Deployment and adds HTTPS to an ipBlock list (placeholder `192.0.2.0/24`, fails closed). Patch in the published ranges of every enabled feed provider, or replace it with an FQDN policy on a DNS-aware CNI.
- **Allowed hosts:** `TI_EGRESS_ALLOWED_HOSTS` (comma-separated; a host or its subdomains) pins every hop, redirects included, to the feed hosts the admin approved. Recommended in production once sources are known.

## Schedules and limits

`schedule_minutes` per source (15–10 080, default 360). A failed run retries after `min(schedule, 5 min × 2^(failures−1))`; "sync now" (`POST …/sync`, 10/h per source) sets `sync_requested_at`, picked up within one scheduler tick. Concurrency is `TI_SYNC_CONCURRENCY` per scheduler leader (one leader at a time); per-source locks prevent two runs of a source even across a lost leadership. Size the limits to the feed: a run that hits `TI_MAX_INDICATORS_PER_SOURCE`, `TI_MAX_PAGES` or `TI_MAX_FEED_BYTES` ends `partial` (no removals), a JSON document above `TI_MAX_JSON_BYTES` fails `too_large`.

## Removal guard

Snapshot sources expire entries the feed no longer lists, but only after a complete fetch and parse and only when at most `TI_MAX_REMOVAL_PERCENT` % of the source's active rows would go. A truncated or emptied feed therefore never wipes a source: the run ends `partial` with `removal_guard` (alert `TiFeedRemovalGuard`). A source that legitimately shrank: raise the percentage temporarily, or disable and re-enable the source. Note that removing 1 of 1 rows (100 %) is also guarded at the default.

## Retention

| Data                             | Kept                                          | By                       |
| -------------------------------- | --------------------------------------------- | ------------------------ |
| `threat_intel_sync_runs`         | `TI_SYNC_RUN_RETENTION_DAYS` (90)             | intel-worker maintenance |
| Feed rows expired or removed     | `TI_EXPIRED_RETENTION_DAYS` (30) after expiry | intel-worker maintenance |
| Analyst, sandbox and tenant rows | kept (ignored by lookups once expired)        | —                        |
| Rows of a `deleting` source      | deleted in batches of 5 000, then the source  | intel-worker maintenance |
| Sightings buckets in Redis       | 3 days TTL                                    | consumers / intel-worker |

## Sightings

Consumers count every matched indicator / hash id with `HINCRBY eg:ti:hits:<table>:<yyyymmddhh> <id> 1` (TTL 3 days, best effort). The sightings leader renames a bucket to a processing key, reads it and applies batched `UPDATE … SET hit_count = hit_count + n, last_hit_at = GREATEST(…)`, then deletes it. Never a per-message MySQL write. A crash between the update and the delete can count a bucket twice (counts are approximate by design). Platform rows' counts are shown to platform users only.

## Rspamd export (optional, off)

With `TI_RSPAMD_MAP_ENABLED=true` every replica serves `GET /maps/eg-bad-url-hosts.map`: one host per line, the **platform** `domain` indicators that are active, unexpired and gated `malicious` (severity high/critical, trust authoritative/high, effective confidence ≥ `TI_MALICIOUS_MIN_CONFIDENCE`) whose source is the analyst source or an enabled feed with `rspamd_export = true`; at most `TI_RSPAMD_MAP_MAX_ENTRIES` (newest `listed_at` first; `ti_rspamd_map_capped` = 1 when capped), rebuilt every `TI_RSPAMD_MAP_REFRESH_SECONDS`, with `ETag` / `Last-Modified` / `304`. Disabled → `404`; enabled but not built yet → `503`. Tenant rows, URLs, IPs and CIDRs are never exported.

Point the **existing** Rspamd key at it — no Rspamd code changes: `RSPAMD_BAD_URL_MAP_URL=http://intel-worker:3088/maps/eg-bad-url-hosts.map` (Kubernetes: `http://intel-worker.email-gateway:3088/maps/eg-bad-url-hosts.map`; the NetworkPolicy admits the mail-plane subnet on 3088). The map is an exact host match (`EG_BAD_URL` → `phishing.known_bad_url`), asserting the same risk signal as `url.feed_malicious`, so a hit is never counted twice. Locally `RSPAMD_BAD_URL_MAP_URL` stays empty unless you set both keys.

## Kubernetes

`infrastructure/kubernetes/base/intel-worker.yaml`: Deployment (2 replicas, rolling `maxUnavailable: 0`, zone spread, non-root, read-only root, all capabilities dropped, seccomp `RuntimeDefault`, no service-account token), ServiceAccount (no cloud role), Service `intel-worker:3088`, PodDisruptionBudget (`minAvailable: 1`), NetworkPolicy (ingress 3088 from Prometheus and the mail-plane subnet `10.0.96.0/22`; egress DNS, MySQL, Redis, OTLP and the egress proxy only). Shared ConfigMap section "Step ATP-1" (`config.yaml`): thresholds, cache keys, tenant bounds, `TI_PROTECTED_DOMAINS` (replace per environment), the worker's limits and `TI_EGRESS_PROXY_URL`. Secrets to provision (External Secrets):

| Secret                                      | Keys                           | Mounted by                                                                        |
| ------------------------------------------- | ------------------------------ | --------------------------------------------------------------------------------- |
| `email-gateway-secrets`                     | `intel-database-url` (new)     | intel-worker                                                                      |
| `email-gateway-threat-intel-credential-key` | `key`, optional `previous-key` | intel-worker (decrypt), api and api-assistant (encrypt)                           |
| `email-gateway-ti-cache-key`                | `hmac-key` (≥ 32 characters)   | email-worker-url, email-worker-attachment, click-service, ato-detect, ato-respond |
| `email-gateway-url-egress-token` (existing) | `token`                        | intel-worker (proxy mode)                                                         |

Render: `kubectl kustomize infrastructure/kubernetes/overlays/saas` (and `dedicated`); with direct egress add `components: [../../components/intel-direct-egress]` to the overlay. Rollout order: migration 48 (step ATP-1) → `gateway_intel` grants → Secrets → consumers (they tolerate an empty catalogue) → intel-worker → portal. Applying the manifests and real feeds are not verifiable locally.

## Metrics and alerts

Scrape job `intel-worker` (`infrastructure/monitoring/prometheus.yml`, target `intel-worker:3088`).

| Series                                                                                                                                    | Meaning                                                                                   |
| ----------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `ti_sync_runs_total{source,status}`, `ti_sync_duration_seconds{source}`                                                                   | Runs by final status, durations                                                           |
| `ti_sync_entries_total{source,outcome}`                                                                                                   | `inserted`, `updated`, `unchanged`, `reactivated`, `removed`, `rejected`                  |
| `ti_sync_rejected_total{source,reason}`, `ti_sync_warnings_total{source,warning}`                                                         | `TI_REJECT_REASONS`, `TI_SYNC_WARNING_CODES` (`removal_guard`, limits, `cursor_reset`, …) |
| `ti_fetch_total{outcome}`                                                                                                                 | Guarded GET results (`succeeded`, `not_modified`, `blocked`, `timeout`, …)                |
| `ti_source_last_success_timestamp_seconds`, `ti_source_consecutive_failures`, `ti_source_stale`, `ti_source_active_indicators` (`source`) | Per enabled source, from MySQL on every replica                                           |
| `ti_sightings_flush_total{result}`, `ti_sightings_flushed_rows_total`                                                                     | Sightings leader                                                                          |
| `ti_rspamd_map_entries`, `ti_rspamd_map_capped`                                                                                           | Rspamd map                                                                                |
| `ti_leader{job}`, `ti_maintenance_rows_total{task}`                                                                                       | Leadership (`scheduler`, `maintenance`, `sightings`), maintenance work                    |

Consumers expose `ti_lookup_total{consumer,result}`, `ti_lookup_duration_seconds{consumer}` and `ti_gate_total{consumer,gate,scope}`. Alerts (`infrastructure/monitoring/rules/intel-worker.rules.yml`, promtool tests in `infrastructure/monitoring/tests/intel-worker.rules.test.yml`): `IntelWorkerDown` (5 m), `TiFeedSyncFailing` (≥ 3 consecutive failures for 15 m), `TiFeedStale` (30 m), `TiFeedRemovalGuard` (a guard in the last hour), `TiLookupErrors` (consumer error ratio > 5 % for 10 m), `TiSightingsFlushFailing`.

## Local stack and the fixture feed server

```bash
docker compose --profile smtp-test up -d --wait test-pki dns-sink ti-feed-test   # fixture (and its test-CA leaf)
docker compose build intel-worker                                                # one image at a time
docker compose --profile apps up -d --no-deps --wait intel-worker
curl -s http://127.0.0.1:${INTEL_WORKER_HOST_PORT:-3088}/health/ready
```

`ti-feed-test` (Compose profile `smtp-test`, `infrastructure/ti-feed-test/server.mjs`, no dependencies, read-only, 128 MiB) listens on `203.0.113.30` (network `urltest`; dns-sink zone `ti-feed.test`: `feeds`, `mirror` and every indicator name resolve there) with HTTPS 443 (test-pki leaf `ti-feed-test`, SANs `feeds.ti-feed.test`, `mirror.ti-feed.test`, `203.0.113.30`) and HTTP 80; host ports `TI_FEED_TEST_HTTP_HOST_PORT` (18095), `TI_FEED_TEST_HTTPS_HOST_PORT` (18096) and the admin API on `TI_FEED_TEST_ADMIN_HOST_PORT` (18094):

| Admin route      | Effect                                                                                                                                                                        |
| ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST /scenario` | `{ entries?, failure?, failurePaths?, auth?, pageSize?, gzip?, mispEventSize?, slowMs?, oversizeBytes?, bombBytes? }`; `entries: null` restores the generated default dataset |
| `GET /scenario`  | The current scenario without the auth value                                                                                                                                   |
| `GET /requests`  | Received feed requests: method, scheme, host, path, query and header **names** only (never values)                                                                            |
| `POST /reset`    | Default dataset, no failure, no auth, requests forgotten                                                                                                                      |

Feed routes: `/lists/plain.txt`, `/csv/feed.csv` (header `value,type,severity,confidence,category,expires,id,tags`), `/json/items?page=n` (`{ items, next }`), `/json/items.ndjson`, `/stix/bundle.json`, `/taxii2/api/collections/<id>/objects/` (`added_after`, `limit`, `next`, `X-TAXII-Date-Added-Last`), `/misp/manifest.json` + `/misp/<uuid>.json`. Failure modes: `500`, `401`, `slow`, `oversized`, `gzip_bomb`, `malformed`, `redirect_internal` (to `http://127.0.0.1/`), `redirect_cross_origin` (to `mirror.ti-feed.test`), `truncated`. Auth: `{ "auth": { "header": "X-Api-Key", "value": "fixture-token-one" } }` (synthetic values only). The container intel-worker reaches the fixture directly over `urltest` and resolves through dns-sink; host-run suites use `TI_FETCH_TEST_DIAL_MAP` (local `.env`: `203.0.113.30:80=127.0.0.1:18095,203.0.113.30:443=127.0.0.1:18096`).

A manual sync against the fixture: create a disabled source through the api (or, for a smoke test only, insert one with the application account), point it at `https://feeds.ti-feed.test/lists/plain.txt` with `config {"indicatorType":"auto"}`, confirm the licence, enable it and request a sync; the run appears in `threat_intel_sync_runs` within one scheduler tick and `ti_sync_runs_total` moves.

Suites: `pnpm --filter @email-gateway/intel-worker test` (unit) and `test:integration` (real MySQL writer through `gateway_intel`, Redis database 1, an in-process copy of the fixture with a throwaway CA; sources `it-ti-w3-*`, all rows removed afterwards).

# @email-gateway/intel-worker

Threat-intelligence feed syncs, maintenance, sightings flush and the optional Rspamd host map (step ATP-1, [design](../../docs/plan/steps/39-atp-threat-intelligence.md) TI3, TI10–TI12, TI16–TI18; [ADR-0108](../../docs/architecture/adr/0108-threat-intelligence-sources-feed-ingestion-intel-worker.md)). MySQL writer through its own account `gateway_intel` (`INTEL_DATABASE_URL`: the threat-intelligence tables only), Redis (sightings buckets); **no RabbitMQ**, no S3, no event. HTTP port `INTEL_WORKER_HTTP_PORT` (3088) serves `/health/live`, `/health/ready` (mysql, redis), `/metrics` and `/maps/eg-bad-url-hosts.map` (404 unless `TI_RSPAMD_MAP_ENABLED=true`). Deployment: [docs/deployment/intel-worker.md](../../docs/deployment/intel-worker.md); operations: [docs/runbooks/threat-intelligence.md](../../docs/runbooks/threat-intelligence.md). Adapters, normalization, the diff planner, the credential cipher and the sightings flush come from [`@email-gateway/threat-intel`](../../packages/threat-intel/README.md); the guarded GET client from `@email-gateway/url-security`.

No third-party feed is configured or enabled by default (D2): the worker syncs only sources a platform administrator enabled after a licence confirmation.

## Components (`src/components.ts`)

| Component   | Module                                       | Runs                                                            | State                                                                                                |
| ----------- | -------------------------------------------- | --------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| Scheduler   | `sync/scheduler.ts`                          | leader `eg:intel:scheduler`, every `TI_SCHEDULER_TICK_SECONDS`  | due sources, ≤ `TI_SYNC_CONCURRENCY` runs, per-source lock `eg:intel:source:<id>`                    |
| Sync runner | `sync/sync-runner.ts`                        | per run                                                         | `threat_intel_sync_runs`, `threat_indicators`, `malware_signatures`, source counters, the generation |
| Maintenance | `maintenance/maintenance.ts`                 | leader `eg:intel:maintenance`, hourly                           | stale runs, expired feed rows, run retention, `deleting` sources                                     |
| Sightings   | `sightings/sightings-flush.ts`               | leader `eg:intel:sightings`, every `TI_SIGHTINGS_FLUSH_SECONDS` | Redis `eg:ti:hits:*` → `hit_count` / `last_hit_at`                                                   |
| Gauges      | `sync/source-gauges.ts`                      | every replica, every 30 s                                       | `ti_source_*` gauges from MySQL                                                                      |
| Rspamd map  | `rspamd/map-service.ts`, `map.controller.ts` | every replica, every `TI_RSPAMD_MAP_REFRESH_SECONDS` (optional) | in-memory map with ETag / Last-Modified                                                              |

The rules of the scheduler and the runner (backoff, triggers, run status, the removal guard, the stored cursor, staleness) are pure functions in `sync/policy.ts`; the sync SQL is in `sync/sql-repository.ts`, the maintenance and map queries next to their jobs (raw parameterized statements, echo-checked selects, writes keyed by the unique keys). Logs carry codes and counts only: never a credential, a header value or feed content.

## Tests

```sh
pnpm --filter @email-gateway/intel-worker test               # unit: in-memory repository and feed client
pnpm --filter @email-gateway/intel-worker test:integration   # real MySQL writer (gateway_intel), Redis db 1,
                                                             # in-process ti-feed-test with a throwaway CA
```

The integration suites create sources `it-ti-w3-*` with the application account (the intel account may not insert sources) and remove every row afterwards; they never reach the Internet.

# @email-gateway/threat-intel

Threat-intelligence platform library of step ATP-1
([design](../../docs/plan/steps/39-atp-threat-intelligence.md), ADR-0108 … ADR-0110). Pure
TypeScript, no Nest: Prisma (raw parameterized SQL through any client or transaction with
`$queryRaw` / `$executeRaw`) and Redis (an ioredis-like client) are injected. Used by the
intel-worker (feed syncs), the email-worker / click-service / ato-worker (cached lookups), the api
(credential encryption, direct repository reads) and the mailbox-worker (gate).

| Module               | Design    | Main exports                                                                                                                                                                                                                                                                   |
| -------------------- | --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `types.ts`           | TI1       | `FeedProvider` (`format`, `version`, `validateConfig`, `sync(ctx) → AsyncIterable<FeedBatch>`), `FeedSyncContext`, `FeedBatch`, `RawFeedEntry`, `FeedLimits` / `DEFAULT_FEED_LIMITS`, `tiSyncCursorSchema`, `FeedSyncError` (codes = `TI_SYNC_ERROR_CODES`), `FeedConfigError` |
| `config.ts`          | §6.1      | strict `ti-source-config/1` schemas per format, `parseSourceConfig`, `defaultRemovalMode`                                                                                                                                                                                      |
| `adapters/`          | TI10      | `PlainListAdapter`, `CsvAdapter` (own bounded RFC 4180 `CsvParser`), `JsonAdapter` (RFC 6901 `resolvePointer`, NDJSON, same-origin `next` pagination), `StixTaxiiAdapter` (TAXII 2.1 / bundle, `parseStixPattern` subset), `MispFeedAdapter`; `createFeedProviders`            |
| `normalize.ts`       | TI1, TI2  | `normalizeFeedEntry` (through url-security normalization; protected domains incl. parents; public suffixes; bounded CIDRs; `TI_REJECT_REASONS`), `RunNormalizer` (`duplicate`), `detectIndicatorType`, `normalizeTags`                                                         |
| `diff.ts`            | TI3, TI14 | `planIntelDiff`: insert / update / unchanged / reactivate, `listed_at` re-listing (reactivation or a rising gate), revocations, lazy sliding-TTL refresh                                                                                                                       |
| `cipher.ts`          | TI11      | `ThreatIntelCredentialCipher` (AES-256-GCM, `v1.<kid>.<iv>.<tag>.<ct>`, AAD `threat-intel-credential:v1:<sourcePublicId>:<credentialVersion>`, keys `THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY` / `_PREVIOUS`), `credentialHeaders`, `isValidAuthHeaderName`                      |
| `repository.ts`      | TI9       | `IntelRepository.indicatorRows` / `.hashRows` (echo-checked, `org_scope IN (0, org)`, active, unexpired, chunks of 500; source trust from `SELECT id, trust, enabled, status` memoized per platform generation), `aggregateHashRows`, `InconsistentReadError`                  |
| `generations.ts`     | TI9       | `IntelGenerations` (memo `TI_GENERATION_MEMO_MS`; organizations without a row have no tenant rows), `bumpGeneration(tx, scopeKey)`, `orgScopeKey`                                                                                                                              |
| `cache.ts`           | TI9       | `CachedIntelQuery` (`eg:ti:v1:p:<gen>:<kind>:<sha>`, `eg:ti:v1:o<org>:<gen>:<kind>:<sha>`, `eg:ti:v1:h:<gen>:<sha>`; HMAC-SHA256 over `key\njson`; ≤ 20 rows; TTL capped by row expiry; Redis failure → MySQL), `feedQuery()` for `local_feed/2`                               |
| `sightings.ts`       | TI12      | `SightingsRecorder` (`HINCRBY eg:ti:hits:<table>:<yyyymmddhh>`, 3-day TTL, best effort), `flushSightings` (intel-worker leader)                                                                                                                                                |
| `consumer-config.ts` | TI18      | `TI_GATE_CONFIG_FIELDS`, `TI_CACHE_CONFIG_FIELDS`, `validateThreatIntelGateConfig`, `intelThresholdsFromConfig`                                                                                                                                                                |

## Wiring (consumers)

```ts
const repository = new IntelRepository(prisma);
const generations = new IntelGenerations(prisma, { memoMs: config.TI_GENERATION_MEMO_MS });
const query = new CachedIntelQuery({
  repository,
  generations,
  redis,
  hmacKey: config.TI_CACHE_HMAC_KEY,
  enabled: config.TI_CACHE_ENABLED,
  positiveTtlSeconds: config.TI_CACHE_POSITIVE_TTL_SECONDS,
  negativeTtlSeconds: config.TI_CACHE_NEGATIVE_TTL_SECONDS,
  sightings: new SightingsRecorder({ redis, enabled: config.TI_SIGHTINGS_ENABLED }),
  onLookup: (result, n) => metrics.lookups.inc({ consumer: 'email-worker', result }, n),
});
createReputationProviders(reputationConfig, {
  resolver,
  feedQuery: query.feedQuery(),
  intelThresholds: intelThresholdsFromConfig(config),
});
// every lookup names its organization (TI-I3):
await reputation.lookup(items, signal, { organizationId });
```

## Invariants this package enforces

- MySQL is authoritative (TI-I1): a Redis error, timeout, bad MAC or bad shape falls back to MySQL;
  a MySQL failure throws (the provider answers `error`, never `clear`).
- Tenant rows are only read for the looked-up organization and cached under keys carrying it
  (TI-I3); an organization without a generation row is never queried for tenant rows.
- Rows of disabled, deleting or unknown sources never match; feed trust is capped at `high`.
- Adapters are bounded by `FeedLimits` (bytes, JSON bytes, entries, pages, line length, MISP
  events), never follow a cross-origin `next` page, and see no credentials (the worker applies
  them as headers; the guarded client drops them across origins).
- No third-party parser and no new npm dependency (§7); tests use generated fixtures only and an
  in-process server on 127.0.0.1 (TI-I8).

## Tests

```sh
pnpm --filter @email-gateway/threat-intel test   # unit: generated fixtures, fake SQL / Redis, local HTTP only
```

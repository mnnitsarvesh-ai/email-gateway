# @email-gateway/url-security

URL protection primitives of step 4.3 ([design](../../docs/plan/steps/11-url-protection.md),
ADR-0029 … ADR-0032), extended by step ATP-1
([design](../../docs/plan/steps/39-atp-threat-intelligence.md), ADR-0108 … ADR-0110: `local_feed/2`,
`url-map/2`, CIDR indicators, the guarded GET client). Pure TypeScript, no Nest, no Prisma: database
access is injected (`IntelFeedQuery`, normally `@email-gateway/threat-intel`'s cached repository),
Redis is an ioredis-like client (`RedisLike`). Used by the email-worker url engine, the
click-service, the ato-worker, the url-browser-worker / egress proxy, the intel-worker (guarded GET)
and the api (indicator normalization).

| Module        | Design    | Main exports                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| ------------- | --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `extract/`    | U4        | `extractFromHtml`, `extractFromText`, `extractMessageUrls`, `rewritableOccurrences`, `decodeText`, `EXTRACTOR_VERSION` (`url-extract/2`: source `qr`, step ATP-2), `URL_SOURCES`, `collectDataImages` (HTML `data:` images, ATP-2)                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `normalize/`  | U5/TI2    | `normalizeUrl` (identity / redirect form, A-label + Unicode host, registrable domain, SHA-256), `normalizeDomainInput`, `normalizeIndicator`, `canonicalIp`, `hostMatchesDomain`; `normalizeCidr` (IPv4 /16–/31, IPv6 /32–/120 step 8, host bits zeroed, /32 and /128 → `ip`), `cidrCandidates` (the 16 / 12 covering prefixes of an IP)                                                                                                                                                                                                                                                                                                                                   |
| `lookalike/`  | U7        | `loadBrands` (`data/brands.json`), `ProtectedSet`, `detectLookalikes` (L1–L6), `skeleton` (UTS #39, `data/confusables.json`), `isHighlyRestrictive`, `lookalikeVersion`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `net/`        | U8/U15    | `SsrfGuard`, `RestrictedResolver`, `GuardedFetcher` (`FETCHER_VERSION` `url-fetch/1`, direct and proxy client mode; every request under `untraced()`: OpenTelemetry tracing suppressed, so no propagation header reaches an untrusted site and no span records its path), `createEgressProxy`, `parseDialMap`, `ConcurrencyLimiter`; `GuardedPoster` (webhooks, W9); `GuardedGetClient` (ATP-1 TI10, feed syncs: streaming body with raw and decoded caps, ≤ 3 re-checked redirects dropping caller headers across origins, optional egress proxy and host allow-list, `User-Agent: EmailGateway-ThreatIntel/1`, outcomes = the transport subset of `TI_SYNC_ERROR_CODES`) |
| `reputation/` | U6/TI6    | `ReputationProvider` (`lookup(items, signal, { organizationId })`), `LocalFeedProvider` (`local_feed/2`: platform + the organization's tenant rows, ip items also by covering CIDRs, `evaluateIntelGate` per scope, stronger answer wins, tie → tenant; answers carry `scope`, `gate`, effective `confidence`, `trust`), `DnsblProvider`, `RdapProvider`, `ReputationService` (breaker + timeout + cache), `UrlCache` (`eg:url:{rep,chain,dyn}:v1:…`, HMAC-SHA256), `HostAddressResolver` (public A/AAAA answers of domain hosts for IP reputation), `reputationItemsFor` / `chainHosts` / `chainItems` / `addressItems`                                                   |
| `landing/`    | U9        | `extractLandingFeatures` (counts, booleans, hosts and brand ids only)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `qr/`         | ATP-2 QR6 | `classifyQrPayload` (payload kind and URL candidates of a decoded QR code), `QR_MAX_URL_CANDIDATES`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `verdict/`    | U10/TI6   | `mapUrlVerdict` (`url-map/2`: gated local-feed answers → M1′ / S6′ / R-TI `url.intel_low_confidence`; tenant answers → M6 `url.tenant_indicator_malicious` / S10 `url.tenant_indicator_suspicious`; answers without a gate keep `url-map/1`), `URL_MAPPER_CODES` (equal to security-contracts `URL_REASON_CODES`), `aggregateUrlEngine`, `decideClick`, `selectScanTimeFetch`, `loadShorteners` (`data/shorteners.txt`)                                                                                                                                                                                                                                                    |
| `token/`      | U12       | `signToken` / `verifyToken` (46 bytes, 62 base64url characters), `parseTokenKey`, `continueNonce` / `verifyContinueNonce`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `rewrite/`    | U11       | `rewriteEml` (streaming, untouched nodes byte-identical), `checkRewriteEligibility`, `REWRITE_SKIP_REASONS`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |

## Invariants this package enforces

- Nothing resolves a URL target with `dns.lookup`/getaddrinfo: the `RestrictedResolver` uses
  `dns.promises.Resolver` with explicit servers, and the connector dials the validated IP literal
  (its `lookup` accepts IP literals only) and re-checks `remoteAddress`.
- Every hop (redirects, meta refresh, RDAP redirects, proxy requests) is validated before it is
  requested; mixed DNS answers are blocked (any-blocked rule).
- A provider error, an open breaker, a timeout or an incomplete fetch is never `clean`
  (`mapUrlVerdict` reaches `clean` only by C1).
- TEST-ONLY seams (`URL_FETCH_TEST_ALLOW_CIDRS`: documentation ranges only; `URL_FETCH_TEST_DIAL_MAP`;
  the guarded clients' `allowHttp`, `dialMap`, `ca`, e.g. `TI_ALLOW_HTTP_SOURCES` /
  `TI_FETCH_TEST_DIAL_MAP`) are refused unless `testSeamsAllowed` (APP_ENV `local`/`ci`, or NODE_ENV
  not `production`).
- Only an analyst row, a sandbox row or a `high`-trust source at or above the malicious threshold
  yields `url.feed_malicious` (TI-I2); a reputation lookup always names its organization
  (`ReputationLookupContext`, TI-I3) and `local_feed` answers are never written to the shared URL
  cache (its query owns the generation-invalidated cache of `@email-gateway/threat-intel`).

## Data files

- `data/brands.json` — protected brands (`{ id, label, officialDomains }`; official domains must be
  registrable domains, validated on load). Replace with `URL_PROTECTED_BRANDS_FILE`.
- `data/confusables.json` — generated by `pnpm --filter @email-gateway/url-security
confusables:generate` from `https://www.unicode.org/Public/security/16.0.0/confusables.txt`
  (SHA-256 pinned in the script; `--check` verifies; `--source <file>` uses a local copy). Unicode
  License v3: `data/LICENSE-UNICODE.txt`.
- `data/shorteners.txt` — shortener hosts. Replace with `URL_SHORTENER_HOSTS_FILE`.

## Tests

```sh
pnpm --filter @email-gateway/url-security test              # unit: in-process HTTP/HTTPS/proxy servers, no infrastructure
docker compose --profile smtp-test up -d test-pki dns-sink url-test
pnpm --filter @email-gateway/url-security test:integration  # dns-sink + url-test via the dial map (.env)
```

The unit suite generates its TLS certificates at run time with the `openssl` CLI.

# Runbook: ATP monitoring (engine alerts, false-positive ratios, datastores)

Step ATP-9 ([design](../plan/steps/48-atp-monitoring-acceptance.md) M1–M3; rules [`atp.rules.yml`](../../infrastructure/monitoring/rules/atp.rules.yml) and [`datastores.rules.yml`](../../infrastructure/monitoring/rules/datastores.rules.yml), promtool tests in [`infrastructure/monitoring/tests/`](../../infrastructure/monitoring/tests/); baselines [docs/performance/atp-baselines.md](../performance/atp-baselines.md)). The threat-intelligence alerts stay in [threat-intelligence.md](threat-intelligence.md); the per-engine runbooks ([url-scanning.md](url-scanning.md), [attachment-scanning.md](attachment-scanning.md), [bec-detection.md](bec-detection.md)) describe the engines themselves.

Alerts are visible on the Prometheus `/alerts` page until Alertmanager routing (step 10.3). Every threshold is a **starting value**: tune it from the local baselines and, later, from production data. No alert carries a tenant label; to find the tenant behind a symptom use the api logs (`organizationId` field), the tenant reports (`GET /reports/atp`, `GET /reports/false-positives`) or the database, never a new metric label.

- Engines: [AtpQrDecoderKills](#atpqrdecoderkills) · [AtpQrDecodeLatencyHigh](#atpqrdecodelatencyhigh) · [AtpQrDecoderUnavailable](#atpqrdecoderunavailable) · [AtpStaticAnalysisPartialHigh](#atpstaticanalysispartialhigh) · [AtpUrlDepthPoolKills](#atpurldepthpoolkills) · [AtpSenderIntelErrors](#atpsenderintelerrors) · [AtpSenderDomainAgeUnavailable](#atpsenderdomainageunavailable)
- Campaigns and incidents: [AtpCampaignCorrelationErrors](#atpcampaigncorrelationerrors) · [AtpCampaignCorrelationSlow](#atpcampaigncorrelationslow) · [AtpCampaignRedisWriteErrors](#atpcampaignrediswriteerrors) · [AtpCampaignRetentionFailing](#atpcampaignretentionfailing) · [AtpIncidentRetentionFailing](#atpincidentretentionfailing) · [AtpIncidentEscalationSpike](#atpincidentescalationspike) · [AtpIncidentApiErrors](#atpincidentapierrors)
- AI-assisted analysis: [AtpAiAnalysisFallbackHigh](#atpaianalysisfallbackhigh) · [AtpAiAnalysisBudgetExhausted](#atpaianalysisbudgetexhausted)
- False positives: [recording rules](#false-positive-recording-rules) · [AtpBecFalsePositiveRateHigh](#atpbecfalsepositiveratehigh) · [AtpPolicyReleaseRateHigh](#atppolicyreleaseratehigh) · [AtpUrlWarnContinueRateHigh](#atpurlwarncontinueratehigh)
- [Datastores](#datastores): [RedisDown](#redisdown) · [RedisMemoryHigh](#redismemoryhigh) · [RedisRejectedConnections](#redisrejectedconnections) · [RedisEvictionsHigh](#redisevictionshigh) · [MysqlDown](#mysqldown) · [MysqlReplicationLagHigh](#mysqlreplicationlaghigh) · [MysqlReplicationStopped](#mysqlreplicationstopped) · [MysqlConnectionsHigh](#mysqlconnectionshigh) · [MysqlSlowQueriesHigh](#mysqlslowquerieshigh)

Ground rules: never paste message content, addresses, URLs or file names of a tenant into a ticket; metrics and logs carry codes and counts only. A safe action never weakens detection for every tenant to silence one alert: prefer scaling, restarting a component or a tenant-scoped tuning (BEC suppression, policy, URL allow list) over switching an engine off.

## Engines

### AtpQrDecoderKills

**Meaning.** More than 5 QR decoder children (email-worker `url/qr` pool) were killed on their CPU, memory or wall limit, or crashed, within 15 minutes (`qr_decoder_kills_total{reason}`). The image in flight is recorded as `error` and the message keeps its other URL findings.

**First checks.** `sum by (reason) (increase(qr_decoder_kills_total[1h]))`: `wall`/`cpu` point at large or crafted images or an overloaded host; `memory` at the child's heap limit; `crash` at a decoder bug. Compare with `scan_qr_images_total{status}` and `scan_qr_limit_total{limit}` and the email-worker logs (`component: qr-decoder`).

**Safe actions.** Scale email-worker replicas if the host is CPU-bound. Raise the QR decoder limits only within the documented bounds (design note 42). Keep decoding on; `QR_DECODE_ENABLED=false` removes QR phishing detection for everyone.

### AtpQrDecodeLatencyHigh

**Meaning.** The p95 round trip of one image through the decoder pool is above 2 s for 15 minutes with at least 0.05 images/s.

**First checks.** `qr_decoder_pool_children{state="waiting"}` (queueing for a child), host CPU, image sizes (`scan_qr_limit_total{limit="pixels"}` and friends).

**Safe actions.** Add email-worker replicas or increase the pool size within the memory budget; a sustained queue means the pool is undersized for the traffic.

### AtpQrDecoderUnavailable

**Meaning.** An email-worker's decoder pool reports no idle or busy child for 10 minutes while images keep arriving; QR codes are not decoded there.

**First checks.** Email-worker logs for pool start or respawn errors (`spawn_failed`, handshake failures), the container's memory limit, `qr_decoder_kills_total{reason="crash"}`.

**Safe actions.** Restart the affected email-worker instance; if the children fail at start, roll back to the previous image. Messages scanned meanwhile are not rescanned automatically: request a rescan of suspicious ones from the Email Explorer if needed.

### AtpStaticAnalysisPartialHigh

**Meaning.** More than 20 % of attachments (at least 20 in 30 minutes) hit a static-analysis budget (`scan_attachment_static_partial_total{reason}`: `bytes`, `entries`, `time`) and carry `attachment.static_partial`.

**First checks.** Which reason dominates; `scan_attachment_stage_duration_seconds{stage="inspect"}`; whether one tenant or sender sends unusually large archives (attachment rows by organization in the database, counts only).

**Safe actions.** Raise `ATTACHMENT_STATIC_MAX_BYTES`, `ATTACHMENT_STATIC_MAX_ENTRIES` or `ATTACHMENT_STATIC_BUDGET_MS` within their bounds if the host has headroom; otherwise scale email-workers. Partial analysis never makes a file clean; it only lacks the deeper findings.

### AtpUrlDepthPoolKills

**Meaning.** More than 5 children of a url engine depth pool (`pool` label: `document_extractor` or `download_inspector`) were killed within 15 minutes; document URL extraction or download inspection is incomplete for the affected messages.

**First checks.** `sum by (pool, reason) (increase(scan_url_depth_pool_kills_total[1h]))`, `scan_url_documents_total{result}`, `scan_url_downloads_total{result}`.

**Safe actions.** As for the QR pool: scale, then tune the pool limits within bounds; keep the stages on.

### AtpSenderIntelErrors

**Meaning.** More than 20 % of the BEC engine's sender threat-intelligence checks (at least 10 in 15 minutes) were `unavailable` (`scan_bec_sender_intel_total{status}`).

**First checks.** `TiLookupErrors` and the threat-intelligence runbook ([cache troubleshooting](threat-intelligence.md#cache-troubleshooting)), Redis and MySQL health ([Datastores](#datastores)).

**Safe actions.** Restore the lookup path (Redis, MySQL replica). The BEC engine treats an unavailable check as "no sender intelligence"; nothing to tune in the engine.

### AtpSenderDomainAgeUnavailable

**Meaning.** More than half of the sender-domain age (RDAP) checks (at least 20 in 30 minutes) were `unavailable` (`bec_sender_domain_age_total{result}`); new-domain impersonation is not weighted.

**First checks.** Egress to the RDAP servers (proxy, DNS), `BEC_SENDER_DOMAIN_AGE_TIMEOUT_MS`, email-worker logs.

**Safe actions.** Fix egress; as a last resort set `BEC_SENDER_DOMAIN_AGE_ENABLED=false` (the check is then `skipped`, which removes the alert and the signal). Severity `info`: the rest of BEC detection is unaffected.

## Campaigns and incidents

### AtpCampaignCorrelationErrors

**Meaning.** More than 5 % of the scanned-message events (at least 20 in 15 minutes) ended in `error` in the policy-engine `campaigns` role (`campaign_events_total{result}`). Events are retried and then dead-lettered; campaigns and the `campaign_member` signal lag.

**First checks.** Policy-engine logs (`component: campaigns`), `campaign_redis_after_commit_errors_total`, MySQL writer health, the dead-letter queue of `email.campaigns`.

**Safe actions.** Fix the dependency; replay dead letters with the platform dead-letter tool once healthy. `CAMPAIGN_CORRELATION_ENABLED=false` stops correlation for everyone (events are then acknowledged as `disabled`); use it only to protect the writer.

### AtpCampaignCorrelationSlow

**Meaning.** p95 of one correlation is above 2 s for 15 minutes (`campaign_correlation_duration_seconds`).

**First checks.** Lock waits on the organization lock (`CAMPAIGN_LOCK_WAIT_MS`), very large windows (`CAMPAIGN_MAX_WINDOW_MEMBERS`), writer latency, the `email.campaigns` queue depth.

**Safe actions.** Scale the policy-engine `campaigns` role; lower `CAMPAIGN_PREFETCH` if the writer is saturated.

### AtpCampaignRedisWriteErrors

**Meaning.** More than 10 campaign map writes failed after commit within 15 minutes. Later joins fall back to the MySQL indicator lookup (slower); no campaign is lost. Severity `info`.

**First checks.** [RedisDown](#redisdown), [RedisMemoryHigh](#redismemoryhigh), policy-engine Redis errors.

**Safe actions.** Restore Redis; nothing to repair afterwards (the map is rebuilt by new joins).

### AtpCampaignRetentionFailing

**Meaning.** A run of the campaign lifecycle job (dormancy, retention delete) failed within 2 hours (`campaign_retention_total{result="error"}`).

**First checks.** Policy-engine logs of the leader (`campaign retention`), writer health, legal-hold reads.

**Safe actions.** The job retries every `CAMPAIGN_RETENTION_INTERVAL_MS`; fix the cause. Campaigns only stay longer than intended.

### AtpIncidentRetentionFailing

**Meaning.** A run of the `email_threat` incident retention job failed within 2 hours (`policy_atp_incident_retention_total{result="error"}`).

**First checks / safe actions.** As for campaign retention; closed incidents are kept longer, nothing is lost.

### AtpIncidentEscalationSpike

**Meaning.** More than 50 `email_threat` incidents were opened by tenant ESCALATE policies within an hour (all tenants; `policy_escalations_total{result="opened"}`). Severity `info`.

**First checks.** Incidents by organization and detection time (database, counts only); whether one tenant's new rule escalates everything; a real attack wave shows matching campaigns.

**Safe actions.** Contact the tenant about an over-broad rule (they own their policy); never change a tenant policy without them.

### AtpIncidentApiErrors

**Meaning.** The `/api/v1/incidents` routes answered 5xx for 15 minutes (`api_http_requests_total{route=~"/api/v1/incidents.*",status_class="5xx"}`). `incident_operations_total` counts successful operations only, so the HTTP series is the error signal; ATO and ATP incidents share the routes.

**First checks.** Api logs of those requests (`requestId`), writer and replica health, `inconsistent_read` answers.

**Safe actions.** Restart or scale the api; fix the datastore. Detection keeps opening incidents in the background (policy-engine), so nothing is lost.

## AI-assisted analysis

### AtpAiAnalysisFallbackHigh

**Meaning.** More than half of the analyses that asked the model (at least 10 in 30 minutes) fell back to the template because the provider was unavailable, failed or the validator rejected the output (`ai_analysis_requests_total{outcome}`).

**First checks.** `assistant_provider_breaker_open`, the assistant runbook ([assistant.md](assistant.md)), `ai_analysis_output_drops_total{reason}` (a prompt or model change that the validator rejects).

**Safe actions.** Analysts still get the evidence-cited template. Switch the platform provider candidate, or set `AI_ANALYSIS_ENABLED=false` while the provider is down.

### AtpAiAnalysisBudgetExhausted

**Meaning.** At least one analysis was answered with the template because a token budget was exhausted. Severity `info`.

**Safe actions.** Review the assistant budgets; raising them is a cost decision for the operator.

## False-positive recording rules

`atp.rules.yml` records four platform-wide 7-day ratios every 5 minutes (definition `fp-report/1`, design M3). They are **trends without a tenant label**; the authoritative per-tenant numbers are `GET /api/v1/reports/false-positives`, and only analyst reviews (`false_positive_reviews`) say "confirmed". A signal is an action that says a detection was probably wrong, not proof.

| Rule                              | Numerator                                                    | Denominator                                                                 | Approximation                                                                                                                                                                                                                                               |
| --------------------------------- | ------------------------------------------------------------ | --------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `atp:bec_false_positive_ratio:7d` | `bec_feedback_total{kind="false_positive"}` (api)            | `scan_bec_results_total{verdict=~"suspicious\|malicious"}`                  | Feedback can refer to results older than 7 days (event-time window). The counter counts every marking (two analysts marking one result count twice); the per-tenant report counts a result once (its first marking), so the platform ratio can read higher. |
| `atp:policy_release_ratio:7d`     | `quarantine_releases_total{result="dispatched"}`             | `quarantine_entries_created_total{origin="policy"}`                         | The release counter has no `origin` label, so releases of manual and adopted entries count too; the tenant report counts the first release of policy entries only. No worker change.                                                                        |
| `atp:url_warn_continue_ratio:7d`  | `click_requests_total{decision="continued"}`                 | `click_requests_total{decision=~"warned\|continued"}`                       | A click is counted per request, the tenant report per stored click event.                                                                                                                                                                                   |
| `atp:fp_confirmed_ratio:7d`       | `fp_reviews_total{verdict="confirmed_false_positive"}` (api) | `fp_reviews_total{verdict=~"confirmed_false_positive\|not_false_positive"}` | Counts review decisions stored or changed in the window (an identical re-submission is not counted; a changed verdict counts again).                                                                                                                        |

The counters restart with their process; `increase()` handles resets but a ratio over few events is noisy, hence the minimum volumes of the alerts below.

### AtpBecFalsePositiveRateHigh

**Meaning.** BEC false-positive feedback in 7 days exceeds 20 % of the BEC results flagged suspicious or malicious (at least 20 flagged), for an hour.

**First checks.** Per tenant: `GET /reports/false-positives` (`sources[bec_feedback]`, `topConfirmedReasonCodes`), the review list `GET /false-positives?source=bec_feedback`; which rule codes are disputed.

**Safe actions.** Tenant-scoped tuning: BEC suppressions through feedback, executive/vendor profile corrections, trusted senders. A platform-wide threshold change of the BEC map is a calibration task (risk-scoring calibration report), not an incident action.

### AtpPolicyReleaseRateHigh

**Meaning.** Releases dispatched in 7 days exceed 30 % of the policy quarantine entries created (at least 50), for an hour. Severity `info`; see the approximation above.

**First checks.** Per tenant: `sources[quarantine_release]` and `byDetector` of the report (which engine's holds are released), the tenant's policies.

**Safe actions.** Work with the tenant on the over-blocking rule or engine threshold (policy editor, risk profile); never relax a platform hard block to reduce releases.

### AtpUrlWarnContinueRateHigh

**Meaning.** More than half of the URL warning pages (at least 50 in 7 days) were continued. Severity `info`.

**First checks.** Per tenant: `sources[url_warn_continue]`, the confirmed reason codes (`url.*`), the click events of the warned URLs.

**Safe actions.** Tenant URL allow list for confirmed false positives; user awareness if the warnings were right (reviews `not_false_positive`).

## Datastores

Redis and MySQL server metrics come from three exporters of the Compose `observability` profile (step ATP-9 M2): `redis-exporter` (`oliver006/redis_exporter:v1.97.0-alpine`, job `redis`, password from `REDIS_PASSWORD` in its environment), `mysqld-exporter` and `mysqld-exporter-replica` (`prom/mysqld-exporter:v0.21.0`, jobs `mysql` and `mysql-replica`, account `gateway_exporter` with `PROCESS, REPLICATION CLIENT ON *.*` and `SELECT ON performance_schema.*` only; password `MYSQL_EXPORTER_PASSWORD` passed as `MYSQLD_EXPORTER_PASSWORD`). The key is optional for Compose (`${MYSQL_EXPORTER_PASSWORD:-}`, like the account in `01-users.sh`), so an older `.env` without it still runs every other service; with it unset the MySQL exporters start but cannot log in (`mysql_up 0`, `MysqlDown` fires): append the ATP-9 keys from `.env.example` and re-run the grants (`docker compose run --rm --no-deps mysql-grants`). No host ports. Dashboards are step 10.3; Kubernetes with managed Redis/MySQL uses the provider's metrics (10.1/10.3).

Locally (8 GB Docker VM) never start the observability profile together with the apps profile; to check the exporters alone:

```bash
docker compose run --rm --no-deps mysql-grants          # creates gateway_exporter (once per volume)
docker compose --profile observability up -d --no-deps redis-exporter mysqld-exporter mysqld-exporter-replica
docker compose exec -T redis-exporter wget -qO- http://127.0.0.1:9121/metrics | grep '^redis_up'
docker compose exec -T mysqld-exporter wget -qO- http://127.0.0.1:9104/metrics | grep '^mysql_up'
docker compose exec -T mysqld-exporter-replica wget -qO- http://127.0.0.1:9104/metrics | grep -E '^mysql_up|seconds_behind_source'
docker compose --profile observability rm -sf redis-exporter mysqld-exporter mysqld-exporter-replica
```

### RedisDown

**Meaning.** `redis_up == 0` for 2 minutes: the exporter cannot reach Redis. Rate limits, report and indicator caches, campaign windows and sessions depend on it.

**First checks.** `docker compose ps redis` / the managed instance, the exporter's logs (an authentication error means `REDIS_PASSWORD` differs), the services' Redis errors.

**Safe actions.** Restart Redis (data persists with AOF); the services reconnect. Do not flush Redis to "fix" anything.

### RedisMemoryHigh

**Meaning.** Used memory above 90 % of `maxmemory` for 10 minutes (only when `maxmemory` is set; the local stack has none, so it never fires there).

**First checks.** `redis-cli --bigkeys` on a replica or off-peak, key counts by prefix (`SCAN` with `COUNT`), evictions.

**Safe actions.** Raise `maxmemory` or the instance size; with `noeviction` writes fail at 100 %, so act before.

### RedisRejectedConnections

**Meaning.** Redis refused connections in 10 minutes (`maxclients` reached).

**First checks.** `INFO clients`, connection counts per service (pool sizes × replicas).

**Safe actions.** Raise `maxclients` or reduce pool sizes; look for a connection leak after a deploy.

### RedisEvictionsHigh

**Meaning.** More than 100 keys evicted in 10 minutes; caches lose entries and windowed counters may reset early.

**Safe actions.** Add memory; review the eviction policy (`noeviction` is the platform default).

### MysqlDown

**Meaning.** `mysql_up == 0` for 2 minutes on job `mysql` (primary) or `mysql-replica`.

**First checks.** Server health, the exporter's logs (`Access denied` = the `gateway_exporter` account is missing on that server: re-run the grants; it replicates to the replica), network.

**Safe actions.** Primary down is a platform outage: follow the MySQL failover procedure ([database README](../database/README.md)). A replica down: reads fall back as documented for the reader.

### MysqlReplicationLagHigh

**Meaning.** `mysql_slave_status_seconds_behind_source` above 30 s for 5 minutes on the replica. Replica reads (reports, lists, false-positive candidates) are stale; writes are unaffected.

**First checks.** Long transactions on the primary (`performance_schema.events_transactions_current`), bulk deletes (retention jobs, purges), replica I/O.

**Safe actions.** Let a bulk job finish or pause it; never skip replication events.

### MysqlReplicationStopped

**Meaning.** The replica's I/O or SQL thread has not been running for 2 minutes (`mysql_slave_status_replica_io_running` / `_replica_sql_running`).

**First checks.** `SHOW REPLICA STATUS\G` (`Last_IO_Error`, `Last_SQL_Error`).

**Safe actions.** Fix the cause and `START REPLICA`; a diverged replica is re-seeded with CLONE (`mysql-replica-setup`), never patched by hand.

### MysqlConnectionsHigh

**Meaning.** `Threads_connected` above 80 % of `max_connections` for 10 minutes.

**First checks.** `SHOW PROCESSLIST` by user (each service has its own account), pool sizes × replicas.

**Safe actions.** Reduce pools or raise `max_connections` with the memory budget in mind.

### MysqlSlowQueriesHigh

**Meaning.** More than one slow query per second for 10 minutes (`mysql_global_status_slow_queries`).

**First checks.** The slow log / `performance_schema.events_statements_summary_by_digest` (digests only, never parameter values), recent deploys, report queries without their window.

**Safe actions.** Roll back the offending change or add the missing index through a reviewed migration; report queries are already bounded by `REPORTS_QUERY_TIMEOUT_MS`.

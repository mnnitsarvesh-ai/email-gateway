# ATP laptop baselines (step ATP-9)

Results of the ATP-path baseline (`tests/integration/atp-baseline.test.ts`, [design M10](../plan/steps/48-atp-monitoring-acceptance.md)). It is a **single run on a developer laptop** with every service in one Docker VM: a reference point for regressions and for the starting thresholds of the ATP alerts ([runbook](../runbooks/atp-monitoring.md)), **not a capacity figure**.

> 1M messages/day (≈ 11.6 msg/s average, the plan's 300 msg/s peak) is an **unverified extrapolation** from one laptop; production-class runs are plan rows 9.1–9.2.

## How to run

The test is skipped unless `ATP_BASELINE=1`, so it never runs in the normal chain. It needs the apps profile with current images, the `smtp-test` profile (url-test, smtp-tools, mail-sink) and Postfix reaching an smtp-adapter (see the stack-suite gate). Run it alone, never together with the observability profile on the laptop VM:

```bash
cd tests
ATP_BASELINE=1 ATP_BASELINE_OUT=/tmp/atp-baseline.json npx vitest run integration/atp-baseline.test.ts
```

It prints one `ATP_BASELINE_RESULT {…}` JSON line (and writes it to `ATP_BASELINE_OUT`), then removes the fixture organization and every row it produced.

## Method

- **Corpus** (200 synthetic messages, reserved `.test` names, generated at test time): 118 clean text messages (varied subjects and bodies), 20 phishing lures with a link to url-test's credential-form page (userinfo form, a scan-time fetch candidate), 12 QR lures (inline PNG generated with `qrcode`), 12 attachments with a static-analysis marker (the corpus' HTML smuggling page), 13 BEC CEO-fraud messages (executive profile, free-mail impostor, gift cards) and 5 campaign bursts of 5 template-similar payroll lures. Deterministically interleaved.
- **Load**: sent through the inbound MX (`postfix:25`, from smtp-tools with swaks) by 8 concurrent senders.
- **Latency** from DB timestamps only (one clock): accept = `email_messages.received_at`, round complete = `email_scans.completed_at` (round 0), policy evaluated = `policy_execution_logs.evaluated_at` (evaluation 0). Percentiles are nearest-rank.
- **Throughput**: evaluated messages ÷ (last `evaluated_at` − first `received_at`).
- **Engines**: `scan_engine_results.duration_ms` of the final rows per engine.
- **Histograms**: p95 bucket upper bound of the observations between a snapshot before sending and one after the last evaluation (`/metrics` of email-worker and policy-engine).
- **`GET /reports/atp`**: 10 calls by a security analyst over 10 distinct whole-hour windows (24–33 h), so every call is a cache miss (report executor, replica).
- **Resources**: one `docker stats --no-stream` snapshot right after the last message was sent (during processing).

## Environment

| Item      | Value                                                                                                                                                                                                              |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Date      | 2026-12-04 (run `9e8e0b59`, sending started 05:42:16 UTC), branch `build/platform` on `2ffcf740` plus the ATP-9 WP1 working tree                                                                                   |
| Machine   | Apple M5 Pro, 15 CPU cores, 24 GiB RAM, macOS 26.3                                                                                                                                                                 |
| Docker VM | Docker Desktop 29.9.2, 8 vCPUs, 15.5 GiB, shared by all 48 running containers (infrastructure, apps and smtp-test profiles; no observability profile)                                                              |
| Images    | `api` 2026-12-04 09:55 IST, `email-worker` 2026-12-04 06:48 IST, `policy-engine` 2026-12-04 06:46 IST (ATP-7/8 code); `click-service`, `ato-worker`, `mailbox-worker` 2026-12-03; `smtp-adapter` image 2026-11-26  |
| Ingestion | Postfix pointed at `host.docker.internal` (`SMTP_ADAPTER_HOST`), so the smtp-adapter ran **on the host** (`node dist/main.js`, health port 3110) for this run; the other services were the apps-profile containers |
| Settings  | `.env` defaults of the local stack: QR decoding, static analysis, campaign correlation (`CAMPAIGN_MIN_MESSAGES=3`), sender-domain age on; AI analysis off; one replica of every worker                             |

## Results

> **Correction (2026-12-04, after the run): the 26–29 s accept latency below is a clock artifact, not processing time.** In this run the smtp-adapter ran on the host, and it stamps `email_messages.received_at` with its own process clock (`new Date()` in `apps/smtp-adapter/src/ingestion/ingestion.service.ts`), while every later timestamp (`email_scans.*`, `scan_engine_results.created_at`, `policy_execution_logs.evaluated_at`) comes from containers on the Docker VM clock. The two clocks differed by about 26 s that morning (the laptop had slept overnight). The numbers are also self-contradictory: 200 messages sent over 22.3 s finished 43.1 s after the first accept, which is impossible if every message took at least 26 s. A re-run of the `atp-simulation` corpus (13 messages) through the **containerized** smtp-adapter, all timestamps on one clock, measured **accept → policy evaluated 0.9–4.0 s** (accept → scan created 0.4–2.3 s, engines 0.2–1.1 s, round complete → policy 0.3–1.0 s). Use those values. Before the next baseline, run the adapter in a container or check that the host and Docker VM clocks agree (`date` versus `docker exec <container> date`). The engine durations, histograms, throughput and report timings below were measured on a single clock and stand.

| Measure                                             | Value                                                                                                                                                                   |
| --------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Sending 200 messages (8 senders)                    | 22.3 s                                                                                                                                                                  |
| First accept → last policy evaluation               | 43.1 s                                                                                                                                                                  |
| Sustained throughput                                | **278.6 messages/min** (≈ 4.6 msg/s)                                                                                                                                    |
| Accept → round complete (p50 / p95 / p99 / max)     | 26.3 s / 27.9 s / 28.1 s / 28.3 s                                                                                                                                       |
| Accept → policy evaluated (p50 / p95 / p99 / max)   | 26.7 s / 28.3 s / 28.6 s / 28.7 s                                                                                                                                       |
| … by kind, p50 / p95                                | clean 26.7 / 28.2 s · phish 26.8 / 28.3 s · QR 27.3 / 28.7 s · attachment 26.2 / 28.1 s · BEC 26.7 / 28.6 s · campaign 27.0 / 28.4 s                                    |
| Engine `duration_ms` p50 / p95 / p99                | url 108 / 857 / 3 032 · bec 132 / 1 064 / 3 299 · rspamd 123 / 569 / 1 739 · attachment 37 / 479 / 1 226 · dlp 0 / 0 / 1 · sandbox (12 submissions, disabled backend) 0 |
| `scan_qr_decode_duration_seconds` p95               | ≤ 0.25 s (12 images)                                                                                                                                                    |
| `campaign_correlation_duration_seconds` p95         | ≤ 2.5 s (200 events; 3 campaigns formed)                                                                                                                                |
| `scan_attachment_stage_duration_seconds{total}` p95 | ≤ 1 s (24 files)                                                                                                                                                        |
| Scan rounds                                         | 200 completed, 0 failed or timed out                                                                                                                                    |
| `GET /reports/atp` (10 uncached calls)              | p50 7 ms, max 34 ms (first call)                                                                                                                                        |

`docker stats` during processing (selected): email-worker 110 % CPU / 385 MiB, MySQL primary 68 % / 2.16 GiB, policy-engine 43 % / 236 MiB, MySQL replica 21 % / 1.0 GiB, RabbitMQ 14 % / 259 MiB, Redis 13 % / 32 MiB, clamav 6 % / 84 MiB, rspamd 5 % / 105 MiB, api 0.5 % / 383 MiB.

### Reading the numbers

- (Superseded by the correction above: the constant offset was a host/VM clock difference.) The per-message latency is almost constant (≈ 26–29 s for every kind, the first message included), while the whole corpus was processed within 43 s of the first accept. The engines themselves take well under a second at p50 (above), so most of the latency sits before or between the scan stages, not in the ATP engines. The run did not split that time further (accept → MIME ingestion → round start); with the adapter on the host (above) the ingestion path is not the production topology. Splitting it (`email_messages.created_at`, `email_scans.created_at`) is the first thing to add before using these numbers to size anything.
- The ATP additions are not the bottleneck on this corpus: QR decoding p95 ≤ 0.25 s, static analysis ≤ 1 s per file, campaign correlation ≤ 2.5 s per event (in its own role, after the round), the ATP report in milliseconds on a small tenant.
- The email-worker (one replica) was the busiest container; scaling it is the first lever.

## FP endpoints (filled by WP2)

Measured on 2026-12-04 by `apps/api/integration/false-positives.test.ts` (case "latency"): the api in-process (Nest test app on the host, same laptop and Docker VM as above) against the Compose MySQL writer and GTID replica and Redis; one fixture organization with the seeded rows of all three sources (one message: 1 BEC result with 2 false-positive and 1 false-negative feedback, 3 quarantine entries with 4 release logs, 2 clicks; 2 reviews). 10 sequential calls each, wall time per HTTP call (supertest), p50 / p95 of the 10 samples:

| Call                                                                                              | p50    | p95     |
| ------------------------------------------------------------------------------------------------- | ------ | ------- |
| `GET /false-positives?review=all` (4 candidates, replica)                                         | 7.1 ms | 10.4 ms |
| `GET /reports/false-positives`, cache miss (cache key deleted per call, seven replica statements) | 6.2 ms | 7.4 ms  |
| `GET /reports/false-positives`, cache hit (Redis)                                                 | 3.8 ms | 4.5 ms  |

`PUT /false-positives/{source}/{sourceId}/review` was exercised by the same suite (first write, identical no-op, verdict change) but not timed. These are tiny-tenant numbers: they show the statements are index-driven (EXPLAIN in `false-positives.repository.test.ts`), not how they behave on a tenant with millions of clicks; production-class numbers are plan rows 9.1–9.2.

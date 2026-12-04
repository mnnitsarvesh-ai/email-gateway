# ATP acceptance report

Brief §21 (final acceptance criteria) and §22 (completion deliverables) of the [Advanced Threat Protection brief](../plan/briefs/advanced-threat-protection.md), written at the end of step ATP-9 on 2026-12-04 on branch `build/platform`.

**Overall status: ATP is not complete in the sense of brief §21.** Every criterion except sandbox integration is built and verified **locally**; **sandbox integration is pending product-owner decision D1** (step ATP-6 not built), and production-scale behaviour (1M messages/day) is **pending plan rows 9.1–9.2**. Nothing in this report is claimed beyond the verification records it links to.

Companion documents: [gap-closure matrix](gap-closure-matrix.md) · [migrations](migrations.md) · [sandbox architecture status](sandbox-architecture-status.md) · [deployment instructions](../deployment/atp.md) · [performance baselines](../performance/atp-baselines.md) · [monitoring runbook](../runbooks/atp-monitoring.md).

## 1. Brief §21 acceptance criteria

| Criterion                                         | Status                                 | Evidence                                                                                                                                                                                                                                                                                |
| ------------------------------------------------- | -------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ATP is integrated into the existing email gateway | Met locally                            | Every ATP feature runs in the existing scan round, policy engine, api and portal; no parallel pipeline (design notes 39, 42–48); stack suite `tests/integration/atp-simulation.test.ts` S1–S11 through the inbound MX                                                                   |
| Existing security engines are reused              | Met                                    | QR and TI extend the URL engine (ADR-0113, ADR-0108/0109); static analysis moved from the sandbox into a shared package (ADR-0114); the ATP score is a view of `risk-score/1` (ADR-0115); incidents reuse the 8.4 model (ADR-0116); AI reuses the assistant's provider layer (ADR-0119) |
| Advanced phishing and BEC detection work          | Met locally (follow-ups ATP-7F)        | ATP-3, ATP-7 (note 46 §10); simulation S1, S2, S8; open: recipient risk, attachment text cues, communication patterns (ATP-7F)                                                                                                                                                          |
| URL protection works                              | Met locally (follow-up ATP-3F)         | ATP-1 TI lookups, ATP-3 `url-map/3` (TLD, path/query, document URLs, downloads); `url-smtp`, `url-ssrf`, simulation S1, S9; click-time safe browsing is ATP-3F                                                                                                                          |
| Attachment security works                         | Met locally                            | ATP-3 static analysis in the round (`attachment-map/2`), `attachment-smtp`, simulation S4 (runtime EICAR, static marker)                                                                                                                                                                |
| **Sandbox integration works**                     | **Not met — pending D1**               | Only the step 4.6 `disabled`/`static` backends exist; no execution. See [sandbox-architecture-status.md](sandbox-architecture-status.md)                                                                                                                                                |
| QR-code phishing detection works                  | Met locally                            | ATP-2 (note 42), `qr-smtp`, simulation S3; laptop decode cost in note 42 §8                                                                                                                                                                                                             |
| Domain impersonation detection works              | Met locally                            | Existing lookalike engines plus ATP-7 tenant brands, relationships, sender-domain age (note 46)                                                                                                                                                                                         |
| Threat intelligence integration works             | Met locally (no third-party feed live) | ATP-1 (note 39): feed framework, intel-worker, tenant indicators, trust gate; `threat-intel` suites, simulation S5. Real feeds need licences and keys (not verifiable locally)                                                                                                          |
| Campaign correlation works                        | Met locally (tenant level)             | ATP-5 (note 45), simulation S6; global correlation is ATP-5F (D4)                                                                                                                                                                                                                       |
| Unified risk scoring works                        | Met locally                            | ATP-4 (note 44): 0–100 ATP view, `risk-signals/2` confidence, `risk-smtp`                                                                                                                                                                                                               |
| Policy-based response works                       | Met locally (follow-up ATP-4F)         | ATP-4 `ESCALATE` and `email_threat` incidents, simulation S7; retro-evaluation and hold-for-sandbox are ATP-4F                                                                                                                                                                          |
| ATP findings are visible in the admin portal      | Met locally (no sandbox pages)         | Dashboard ATP section, Email Details (QR, static, URL, BEC evidence, AI analysis), incidents, campaigns, threat intelligence, BEC brands, false positives (Playwright specs per step)                                                                                                   |
| MySQL migrations and APIs are complete            | Met for the built steps                | Migrations 48–55 ([migrations.md](migrations.md)); OpenAPI `docs/api/openapi.json` (540 operations); contracts §40–§49. ATP-6 adds none yet                                                                                                                                             |
| Automated and integration tests pass              | Met for the targeted suites            | §6 below; the full `test:integration` chain and full Playwright suite run at the orchestrator gate, not by the step implementers                                                                                                                                                        |
| Existing email gateway functionality is stable    | Met locally                            | Per-step gates re-ran the affected integration chains and Playwright subsets (execution-plan rows ATP-1 … ATP-8); route inventory and OpenAPI snapshot unchanged except the added operations                                                                                            |

## 2. Agent-wise implementation report (brief §2, agents 1–9)

| Agent                 | ATP-1 … ATP-9 work                                                                                                                                                                                                                                                                                                       |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 1 Principal Architect | Gap analysis and plan (2026-11-16); design notes 39, 42–48; ADR-0108, 0109, 0113–0120; contracts §40–§49; decision records D2, D4–D7, D9–D16 applied; D1 and the sandbox review package remain open                                                                                                                      |
| 2 Backend Developer   | APIs: threat-intel sources/indicators (ATP-1), scans read API QR/static sections (ATP-2/3), explorer URL search, `GET /reports/atp`, incidents `email_threat` (ATP-4), campaigns (ATP-5), BEC brands/relationships (ATP-7), AI analysis and authorizations (ATP-8), false-positive candidates, review and report (ATP-9) |
| 3 Database Engineer   | Migrations 48–55, partitioned `qr_code_findings`, `campaign_members`, `message_fingerprints`; organization-first indexes; tenant purge repositories; clean-schema drift checks per step                                                                                                                                  |
| 4 SMTP Engineer       | ATP stays post-queue: no Postfix or routing change; outbound/internal BEC mode via the existing directions (ATP-7); SMTP stack suites (`qr-smtp`, `url-smtp`, `attachment-smtp`, `bec-smtp`, `risk-smtp`, `atp-simulation`) through the inbound MX                                                                       |
| 5 Processing Engineer | intel-worker schedules (ATP-1), resource-limited decoder/extractor/inspector pools (ATP-2/3), escalation in the policy runtime (ATP-4), the lossy `email.campaigns` queue and per-organization Redis windows (ATP-5, topology v20), TI cache generations                                                                 |
| 6 Security Engineer   | URL engine `url-map/2`/`/3`, QR decoding, static analysis in the round, `bec-map/2`/`/3`, campaign fingerprints and severity, AI output validation and injection defences; sandbox execution **not built** (D1)                                                                                                          |
| 7 Frontend Developer  | Threat-intelligence page, Email Details ATP sections, dashboard ATP section, incident panels, campaign pages, BEC brands/relationships editors, AI analysis panel and settings, false-positive page (ATP-9); no sandbox pages (D1)                                                                                       |
| 8 DevOps Engineer     | intel-worker deployment and TI fixture feed server; env keys and Compose/k8s manifests per step; ATP-9: Redis and MySQL exporters (observability profile), 19 ATP + 9 datastore alerts with promtool tests and runbooks. Sandbox infrastructure not deployed (D1); dashboards are step 10.3                              |
| 9 QA Engineer         | Per-step unit, integration, tenant-isolation and Playwright suites; prompt-injection corpus (ATP-8); ATP attack simulation S1–S11 and the laptop baseline (ATP-9); false-positive route and isolation suites (ATP-9)                                                                                                     |

## 3. Security engine integration summary

| Engine (existing)                 | ATP integration                                                                                                                                          |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| URL engine, url-security, click   | TI lookups with confidence/trust gate (`url-map/2`), QR URLs as source `qr`, `url-map/3` depth, download hashing/scanning, click-time TI and codes       |
| Attachment engine                 | Static analyzers in the inspector child (`attachment-map/2`, confidence), `hash.first_seen`, TI hash catalog confidence                                  |
| BEC engine                        | Sender TI (`bec-map/2`), tenant brands, relationships, domain age, reply-chain and outbound/internal mode with the ATO input (`bec-map/3`), fingerprints |
| Risk scoring                      | `risk-signals/2` with confidence, `qr_url_threat`, `campaign_member`, ATP 0–100 view and severity bands                                                  |
| Policy DSL / engine / quarantine  | `atp.*`, `qr.*`, `ti.*`, `attachment.static_codes`, `brand.targets` fields; `ESCALATE`; campaign correlator role                                         |
| Security incidents (8.4)          | Category `email_threat` (subjects `message`, `campaign`), retention                                                                                      |
| Sandbox (4.6)                     | Unchanged; analyzers shared with the round; execution pending D1                                                                                         |
| Assistant provider layer (AI-1…6) | ATP-8 analysis (no third LLM client); registry classifies every ATP operation                                                                            |

## 4. Files and areas per step

| Step  | Commit                                   | Main areas                                                                                                                                                        |
| ----- | ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ATP-1 | `607867ea`                               | `packages/threat-intel`, `apps/intel-worker`, `packages/url-security`, email-worker, click-service, api `threat-intelligence`, portal threat-intel                |
| ATP-2 | `88d6652b`                               | email-worker url engine (QR pool), `packages/url-security`, `packages/security-contracts`, api scans, portal Email Details                                        |
| ATP-3 | `5ad741e4`                               | `packages/static-analysis`, email-worker attachment/url engines, sandbox-controller, click-service, api messages/scans, portal                                    |
| ATP-4 | `ab47c384`                               | `packages/risk-scoring`, `packages/policy-dsl`, policy-engine, `packages/security-incidents`, mailbox-worker, api reports/incidents, portal                       |
| ATP-5 | `18f1f2e8`                               | policy-engine campaigns, `packages/bec` fingerprints, security-incidents, event-contracts (topology v20), api campaigns, portal                                   |
| ATP-7 | `55e9fabb`                               | `packages/bec`, risk-scoring, policy-dsl, url-security, email-worker, api BEC brands/relationships, portal                                                        |
| ATP-8 | `2ffcf740`                               | `packages/assistant` analysis, api `ai-analysis`, portal AI panel and settings                                                                                    |
| ATP-9 | not committed (working tree, 2026-12-04) | `infrastructure/monitoring` rules/exporters, api `false-positives` and reports, tests/integration simulation and baseline, portal `/false-positives`, `docs/atp/` |

ATP-6 has no commit (not built). Exact file lists: `git show --stat <commit>`.

## 5. API documentation

OpenAPI: [docs/api/openapi.json](../api/openapi.json) (540 operations after ATP-9, including the tags `campaigns`, `incidents`, `ai-analysis`, `false-positives` and `reports`). Contracts: [docs/architecture/contracts.md](../architecture/contracts.md) §40–§49. Per-step design notes: [39](../plan/steps/39-atp-threat-intelligence.md), [42](../plan/steps/42-atp-qr-code-phishing.md), [43](../plan/steps/43-atp-static-analysis-depth.md), [44](../plan/steps/44-atp-score-response-incidents.md), [45](../plan/steps/45-atp-campaign-correlation.md), [46](../plan/steps/46-atp-bec-impersonation-ato.md), [47](../plan/steps/47-atp-ai-assisted-analysis.md), [48](../plan/steps/48-atp-monitoring-acceptance.md). RBAC: [docs/security/rbac.md](../security/rbac.md).

## 6. Test results (from each step's verification record)

| Step  | Recorded result (execution plan / design note)                                                                                                                                                                                                           |
| ----- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ATP-1 | Gate 2026-11-28: repo checks, full Playwright 182/182, api TI/URL/attachment/clawback 59/59, mailbox-worker 115/115, url-security 42/42, intel-worker 30/30, click-service 14/14, email-worker TI paths 41/41                                            |
| ATP-2 | Gate 2026-12-03: repo checks, api integration 27, email-worker integration 183, url-security integration, Playwright 34; stack `qr-smtp`                                                                                                                 |
| ATP-3 | Gate 2026-12-03: repo checks, api integration 89, email-worker integration 187, url-security/sandbox-controller/click-service integration, Playwright 44                                                                                                 |
| ATP-4 | Gate 2026-12-03: repo checks, api integration 109, email-worker 199, policy-engine 52, notification-worker 30, webhook-worker 26, mailbox-worker 116, ato-worker 85, security-incidents 18, Playwright 68                                                |
| ATP-5 | Gate 2026-12-04: repo checks, api integration 70, email-worker 200, policy-engine 63, security-incidents 22, Playwright 55                                                                                                                               |
| ATP-7 | Closer (note 46 §10): turbo test 83/83, test:e2e 35/35, build 51/51; api `bec` 14, `tenant-isolation-bec-brands` 3, `scans` 10, `assistant-writes-detection` 18, `assistant-tools` 10; email-worker integration 207                                      |
| ATP-8 | Gate 2026-12-04: turbo test 83/83, test:e2e 35/35, build 51/51, Playwright 65, api integration 80                                                                                                                                                        |
| ATP-9 | WP1 and WP2 records in [design note 48 §8](../plan/steps/48-atp-monitoring-acceptance.md#8-verification): promtool rules and tests, exporters, simulation S1–S11 11/11, baseline run, FP repository/route/isolation suites, Playwright `false-positives` |

Not run by the step implementers (orchestrator gate): the full `test:integration` chain, the full Playwright suite, the secret scan, the topology v20 3-node cluster test.

## 7. Performance results

Laptop only: [docs/performance/atp-baselines.md](../performance/atp-baselines.md) (mixed corpus through the inbound MX, per-stage latencies, histogram deltas, report latencies, FP endpoint latencies). Earlier: QR decode cost (note 42 §8), static-analysis cost (note 43 build notes), assistant load, SMTP concurrency, risk calibration (`docs/performance/`). **1M messages/day is an unverified extrapolation; production-class runs are plan rows 9.1–9.2.**

## 8. Known limitations

- **Sandbox execution: pending D1** (ATP-6); B13.4 sandbox summaries wait for it (ATP-8F).
- No third-party TI feed enabled or tested against the Internet (licences, keys); YARA/ClamAV rule feeds and tenant YARA not built (D10, D13).
- Follow-ups recorded in the execution plan: ATP-3F (click-time safe browsing), ATP-4F (retro-evaluation, hold for sandbox, late-detection events), ATP-5F (global correlation, correlation load), ATP-7F (recipient risk, attachment text cues, corpus), ATP-8F (AI extensions), ATP-9F (FP review sweep, automatic tuning, per-tenant FP alerts, more FP signals, QR decode cache, anomaly weighting).
- No OCR (D11). False-positive rates are signals, not proof; no real-traffic FP measurement.
- Monitoring: exporters and alert rules exist; Grafana dashboards, Loki and Alertmanager routing are step 10.3; Kubernetes/managed-service exporters are 10.1/10.3.
- Production scale, Kubernetes apply and CI runs are not verified locally.

## 9. Deployment

See [docs/deployment/atp.md](../deployment/atp.md).

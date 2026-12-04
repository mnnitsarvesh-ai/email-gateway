# ATP database migrations

Brief §22 deliverable "Database migrations" for the Advanced Threat Protection program (steps ATP-1 … ATP-9). Every change is a forward migration under `packages/database/prisma/migrations/` (Prisma + MySQL 8.4, applied with `pnpm db:migrate`; never `migrate reset`). Each migration's SQL carries a header and a rollback comment. Schema reference: [docs/database/schema-reference.md](../database/schema-reference.md); conventions and accounts: [docs/database/README.md](../database/README.md).

## Migrations of the ATP program (apply in this order)

| #   | Folder                                        | Step  | Tables created                                                                                                  | Tables altered                                                                             | Notes                                                                                                                             |
| --- | --------------------------------------------- | ----- | --------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------- |
| 48  | `20261128063127_threat_intelligence_platform` | ATP-1 | `threat_intel_sources`, `threat_intel_sync_runs`, `threat_intel_generations`                                    | `threat_indicators` (source, tags, tenant scope, confidence use), `malware_signatures`     | `threat_intel:manage` permission; `gateway_intel` account (intel-worker) in `infrastructure/mysql/init/01-users.sh`               |
| 49  | `20261202205234_qr_code_findings`             | ATP-2 | `qr_code_findings` (partitioned by `received_at`)                                                               | —                                                                                          | Child rows written in the scan finalize transaction                                                                               |
| 50  | `20261203004442_atp_static_analysis_depth`    | ATP-3 | —                                                                                                               | `attachment_scan_results` (static analysis), `url_scan_results` (document URLs, downloads) | Additive columns on partitioned tables                                                                                            |
| 51  | `20261203052749_atp_score_response_incidents` | ATP-4 | —                                                                                                               | `email_messages` (`atp_severity`), `security_incidents` (category `email_threat`)          | `threat_incidents:read/manage` permissions                                                                                        |
| 52  | `20261203130359_atp_campaign_correlation`     | ATP-5 | `threat_campaigns`, `threat_campaign_events`, `campaign_indicators`, `campaign_members`, `message_fingerprints` | `security_incidents` (subject `campaign`)                                                  | `campaign_members` and `message_fingerprints` partitioned; `threat_campaigns:read` permission                                     |
| 53  | `20261203225430_atp_bec_impersonation_ato`    | ATP-7 | `tenant_protected_brands`, `bec_trusted_relationships`                                                          | `bec_contact_history`, `bec_scan_results`                                                  | Tenant-owned; organization purge in the BEC purge order                                                                           |
| 54  | `20261204093012_atp_ai_analysis`              | ATP-8 | `ai_feature_authorizations`                                                                                     | —                                                                                          | `ai_analysis:use/authorize` permissions; one active row per organization and feature (generated marker + unique key)              |
| 55  | `20261204101500_atp_false_positive_reviews`   | ATP-9 | `false_positive_reviews`                                                                                        | —                                                                                          | `false_positives:read/review` permissions; renamed from the generated `20261204045948_…` so it sorts after 54 (design note 48 §8) |

ATP-6 (supported sandbox) has **no migration**: it is not built (product-owner decision D1 open).

## Earlier migrations ATP builds on (not changed by ATP unless listed above)

| #   | Folder                               | What ATP reuses                                                                             |
| --- | ------------------------------------ | ------------------------------------------------------------------------------------------- |
| 14  | `20261105090000_scan_pipeline`       | Scan rounds, `scan_engine_results` (QR, static analysis, campaigns plug into the round)     |
| 15  | `20261105103406_attachment_scanning` | `attachment_scan_results`, known-hash catalog, `malware_signatures`                         |
| 16  | `20261105214341_url_protection`      | `message_urls`, `url_scan_results`, `url_click_events` (the URL false-positive signal)      |
| 17  | `20261106171051_bec_detection`       | `bec_scan_results`, `bec_feedback` (the BEC false-positive signal), profiles                |
| 19  | `20261107224934_sandbox_engine`      | `sandbox_submissions` and the sandbox contract (ATP-6 adds a backend, no table yet)         |
| 21  | `20261110203003_risk_scoring`        | `message_risk_scores` (the ATP score is a view of it)                                       |
| 22  | `20261111021501_policy_engine`       | Policies and `policy_execution_logs` (`ESCALATE` added in ATP-4)                            |
| 23  | `20261111204536_quarantine`          | `quarantine_messages`, `quarantine_release_logs` (the policy-release false-positive signal) |
| 31  | `20261118060000_security_incidents`  | The incident model shared by ATO and ATP (`email_threat`)                                   |

## Verification

Each step's design note records `pnpm db:migrate`, `pnpm db:status` and a clean-schema drift check on a throwaway schema (`email_gateway_verify`, dropped afterwards). After migration 55: 55 migrations, 210 tables + `_prisma_migrations`, 45 partitioned, no drift ([design note 48 §8](../plan/steps/48-atp-monitoring-acceptance.md#8-verification)).

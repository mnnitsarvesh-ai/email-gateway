# ATP gap-closure matrix

Brief §22 deliverable "Gap analysis" (closure view). Source of truth: the [gap analysis](../plan/briefs/advanced-threat-protection-gap-analysis.md) §2, whose Classification cell shows `OLD → NEW (ATP-n)` for every row changed by ATP-1 … ATP-9, and §1.1 (baseline and "after ATP-9" counts). Status 2026-12-04: ATP-1 … ATP-5, ATP-7, ATP-8 committed; ATP-9 built locally (see [design note 48](../plan/steps/48-atp-monitoring-acceptance.md)); **ATP-6 (sandbox) not built, pending D1**.

"IMPLEMENTED" here means built and verified locally with the tests named in the step's verification record — never verified at 1M messages/day, on Kubernetes or against real third-party feeds (production scale is **pending 9.1–9.2**).

Legend: I = IMPLEMENTED, P = PARTIALLY_IMPLEMENTED, M = MISSING, R = REQUIRES_ENHANCEMENT.

## Counts per brief section

| Brief section                      | Rows    | Baseline 2026-11-16 (I / P / M / R) | After ATP-9 (I / P / M / R) |
| ---------------------------------- | ------- | ----------------------------------- | --------------------------- |
| §3 Advanced phishing detection     | 27      | 19 / 6 / 2 / 0                      | 25 / 2 / 0 / 0              |
| §4 Advanced BEC protection         | 19      | 13 / 4 / 2 / 0                      | 16 / 2 / 1 / 0              |
| §5 URL protection, time-of-click   | 28      | 20 / 5 / 1 / 2                      | 26 / 2 / 0 / 0              |
| §6 Attachment protection           | 19      | 12 / 6 / 1 / 0                      | 19 / 0 / 0 / 0              |
| §7 Malware sandbox                 | 24      | 9 / 6 / 9 / 0                       | 9 / 6 / 9 / 0               |
| §8 Zero-day and unknown threats    | 19      | 7 / 8 / 4 / 0                       | 14 / 3 / 2 / 0              |
| §9 QR-code phishing                | 9       | 0 / 0 / 9 / 0                       | 9 / 0 / 0 / 0               |
| §10 Brand and domain impersonation | 14      | 10 / 4 / 0 / 0                      | 14 / 0 / 0 / 0              |
| §11 Threat intelligence platform   | 24      | 4 / 14 / 4 / 2                      | 22 / 2 / 0 / 0              |
| §12 Campaign detection             | 14      | 0 / 0 / 14 / 0                      | 12 / 0 / 2 / 0              |
| §13 AI-assisted analysis           | 13      | 6 / 2 / 4 / 1                       | 11 / 1 / 1 / 0              |
| §14 Unified ATP risk scoring       | 21      | 13 / 3 / 3 / 2                      | 20 / 1 / 0 / 0              |
| §15 Policy and response            | 17      | 16 / 1 / 0 / 0                      | 17 / 0 / 0 / 0              |
| §16 Database                       | 25      | 16 / 0 / 7 / 2                      | 23 / 0 / 1 / 1              |
| §17 RabbitMQ and Redis             | 21      | 17 / 2 / 2 / 0                      | 19 / 1 / 1 / 0              |
| §18 Portal                         | 41      | 15 / 13 / 13 / 0                    | 33 / 8 / 0 / 0              |
| §19 Monitoring and performance     | 13      | 8 / 3 / 2 / 0                       | 12 / 1 / 0 / 0              |
| §20 QA and security testing        | 21      | 13 / 5 / 3 / 0                      | 18 / 3 / 0 / 0              |
| **Total**                          | **369** | **198 / 82 / 80 / 9**               | **319 / 32 / 17 / 1**       |

## Rows changed by ATP-1 … ATP-9 (126)

| Row    | Capability (brief)                                                                                    | Old → new                           | Evidence (step, design note)                              |
| ------ | ----------------------------------------------------------------------------------------------------- | ----------------------------------- | --------------------------------------------------------- |
| B3.9   | Multi-stage phishing campaigns                                                                        | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B3.10  | HTML-based phishing                                                                                   | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B3.11  | Image-based phishing                                                                                  | MISSING → PARTIALLY_IMPLEMENTED     | [ATP-7](../plan/steps/46-atp-bec-impersonation-ato.md)    |
| B3.12  | QR-code phishing                                                                                      | MISSING → IMPLEMENTED               | [ATP-2](../plan/steps/42-atp-qr-code-phishing.md)         |
| B3.13  | Suspicious email reply-chain manipulation                                                             | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-7](../plan/steps/46-atp-bec-impersonation-ato.md)    |
| B3.22  | Analyze: domain age and reputation where reliable data is available                                   | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-7](../plan/steps/46-atp-bec-impersonation-ato.md)    |
| B3.24  | Analyze: HTML structure                                                                               | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B4.11  | Conversation hijacking                                                                                | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-7](../plan/steps/46-atp-bec-impersonation-ato.md)    |
| B4.12  | Compromised business email accounts                                                                   | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-7](../plan/steps/46-atp-bec-impersonation-ato.md)    |
| B4.19  | Integrate with ATO signals when account compromise is suspected                                       | MISSING → IMPLEMENTED               | [ATP-7](../plan/steps/46-atp-bec-impersonation-ato.md)    |
| B5.3   | Domain reputation checking                                                                            | REQUIRES_ENHANCEMENT → IMPLEMENTED  | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B5.4   | IP reputation checking                                                                                | REQUIRES_ENHANCEMENT → IMPLEMENTED  | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B5.9   | Suspicious TLD detection                                                                              | MISSING → IMPLEMENTED               | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B5.10  | URL path and query analysis                                                                           | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B5.13  | Malicious download detection                                                                          | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B5.15  | Threat intelligence correlation                                                                       | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B6.3   | Malicious PDFs                                                                                        | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B6.4   | Suspicious Office documents                                                                           | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B6.10  | Embedded scripts                                                                                      | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B6.11  | Suspicious document behavior                                                                          | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B6.12  | Malicious embedded URLs                                                                               | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B6.16  | Static file analysis                                                                                  | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B6.18  | Optional external threat intelligence                                                                 | MISSING → IMPLEMENTED               | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B8.1   | Static analysis                                                                                       | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B8.3   | File entropy                                                                                          | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B8.4   | Suspicious code patterns                                                                              | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B8.5   | Macro behavior                                                                                        | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B8.6   | Script analysis                                                                                       | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B8.8   | Threat intelligence correlation                                                                       | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B8.10  | Anomaly detection                                                                                     | MISSING → PARTIALLY_IMPLEMENTED     | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B8.19  | Store confidence score                                                                                | MISSING → IMPLEMENTED               | [ATP-4](../plan/steps/44-atp-score-response-incidents.md) |
| B9.1   | Detect QR codes in email bodies                                                                       | MISSING → IMPLEMENTED               | [ATP-2](../plan/steps/42-atp-qr-code-phishing.md)         |
| B9.2   | Extract QR codes from image attachments                                                               | MISSING → IMPLEMENTED               | [ATP-2](../plan/steps/42-atp-qr-code-phishing.md)         |
| B9.3   | Decode embedded URLs                                                                                  | MISSING → IMPLEMENTED               | [ATP-2](../plan/steps/42-atp-qr-code-phishing.md)         |
| B9.4   | Normalize decoded URLs                                                                                | MISSING → IMPLEMENTED               | [ATP-2](../plan/steps/42-atp-qr-code-phishing.md)         |
| B9.5   | Send URLs through the existing URL security engine                                                    | MISSING → IMPLEMENTED               | [ATP-2](../plan/steps/42-atp-qr-code-phishing.md)         |
| B9.6   | Detect credential harvesting destinations                                                             | MISSING → IMPLEMENTED               | [ATP-2](../plan/steps/42-atp-qr-code-phishing.md)         |
| B9.7   | Detect malicious redirect chains                                                                      | MISSING → IMPLEMENTED               | [ATP-2](../plan/steps/42-atp-qr-code-phishing.md)         |
| B9.8   | Associate QR findings with the email security verdict                                                 | MISSING → IMPLEMENTED               | [ATP-2](../plan/steps/42-atp-qr-code-phishing.md)         |
| B9.9   | Provide detailed findings in the admin portal                                                         | MISSING → IMPLEMENTED               | [ATP-2](../plan/steps/42-atp-qr-code-phishing.md)         |
| B10.8  | Suspicious sender-domain changes                                                                      | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-7](../plan/steps/46-atp-bec-impersonation-ato.md)    |
| B10.9  | Brand-specific detection policies                                                                     | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-7](../plan/steps/46-atp-bec-impersonation-ato.md)    |
| B10.10 | Tenants configure protected brands                                                                    | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-7](../plan/steps/46-atp-bec-impersonation-ato.md)    |
| B10.14 | Tenants configure trusted communication relationships                                                 | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-7](../plan/steps/46-atp-bec-impersonation-ato.md)    |
| B11.1  | Malicious IP intelligence                                                                             | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.2  | Malicious domain intelligence                                                                         | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.3  | URL reputation                                                                                        | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.4  | File hash reputation                                                                                  | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.5  | Malware indicators                                                                                    | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.6  | Phishing indicators                                                                                   | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.7  | Known attacker infrastructure                                                                         | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.8  | Threat campaign indicators                                                                            | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B11.9  | Provider adapters rather than one hardcoded provider                                                  | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.11 | Open-source intelligence feeds                                                                        | MISSING → PARTIALLY_IMPLEMENTED     | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.12 | Internal threat intelligence                                                                          | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.14 | Tenant-specific indicators                                                                            | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.15 | Feed ingestion                                                                                        | MISSING → IMPLEMENTED               | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.18 | Reputation scoring                                                                                    | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.19 | Source attribution                                                                                    | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.20 | Confidence levels                                                                                     | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.21 | Redis caching                                                                                         | REQUIRES_ENHANCEMENT → IMPLEMENTED  | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.23 | Scheduled feed updates                                                                                | MISSING → IMPLEMENTED               | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B11.24 | Do not treat unverified threat intelligence as definitive proof                                       | REQUIRES_ENHANCEMENT → IMPLEMENTED  | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B12.1  | Repeated phishing campaigns                                                                           | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B12.2  | Similar malicious URLs                                                                                | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B12.3  | Repeated attachment hashes                                                                            | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B12.4  | Similar email templates                                                                               | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B12.5  | Common sender infrastructure                                                                          | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B12.6  | Coordinated impersonation attacks                                                                     | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B12.8  | Related threat indicators                                                                             | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B12.9  | Tenant-level campaign correlation                                                                     | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B12.11 | Campaign severity                                                                                     | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B12.12 | Related message identification                                                                        | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B12.13 | Campaign timeline                                                                                     | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B12.14 | Campaign investigation                                                                                | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B13.1  | Explain suspicious email behavior                                                                     | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-8](../plan/steps/47-atp-ai-assisted-analysis.md)     |
| B13.5  | Correlate threat findings                                                                             | MISSING → PARTIALLY_IMPLEMENTED     | [ATP-8](../plan/steps/47-atp-ai-assisted-analysis.md)     |
| B13.6  | Generate analyst investigation summaries                                                              | MISSING → IMPLEMENTED               | [ATP-8](../plan/steps/47-atp-ai-assisted-analysis.md)     |
| B13.7  | Recommend remediation actions                                                                         | MISSING → IMPLEMENTED               | [ATP-8](../plan/steps/47-atp-ai-assisted-analysis.md)     |
| B13.9  | Defend against prompt injection in emails and documents                                               | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-8](../plan/steps/47-atp-ai-assisted-analysis.md)     |
| B13.10 | No sensitive content to external AI providers without explicit tenant authorization and data controls | REQUIRES_ENHANCEMENT → IMPLEMENTED  | [ATP-8](../plan/steps/47-atp-ai-assisted-analysis.md)     |
| B14.1  | Extend the existing risk scoring engine; unified ATP risk score from 0 to 100                         | REQUIRES_ENHANCEMENT → IMPLEMENTED  | [ATP-4](../plan/steps/44-atp-score-response-incidents.md) |
| B14.7  | Consider QR-code findings                                                                             | MISSING → IMPLEMENTED               | [ATP-2](../plan/steps/42-atp-qr-code-phishing.md)         |
| B14.9  | Consider threat intelligence matches                                                                  | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-4](../plan/steps/44-atp-score-response-incidents.md) |
| B14.10 | Consider campaign correlation                                                                         | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B14.11 | Consider sender reputation                                                                            | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-7](../plan/steps/46-atp-bec-impersonation-ato.md)    |
| B14.12 | Suggested initial severity LOW 0–29, MEDIUM 30–49, HIGH 50–74, CRITICAL 75–100                        | REQUIRES_ENHANCEMENT → IMPLEMENTED  | [ATP-4](../plan/steps/44-atp-score-response-incidents.md) |
| B14.17 | Store confidence                                                                                      | MISSING → IMPLEMENTED               | [ATP-4](../plan/steps/44-atp-score-response-incidents.md) |
| B15.9  | Escalate to security operations                                                                       | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-4](../plan/steps/44-atp-score-response-incidents.md) |
| B16.3  | `atp_threat_indicators`                                                                               | REQUIRES_ENHANCEMENT → IMPLEMENTED  | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B16.4  | `atp_threat_intelligence_sources`                                                                     | MISSING → IMPLEMENTED               | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B16.5  | `atp_threat_feed_sync_logs`                                                                           | MISSING → IMPLEMENTED               | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B16.11 | `atp_qr_scan_results`                                                                                 | MISSING → IMPLEMENTED               | [ATP-2](../plan/steps/42-atp-qr-code-phishing.md)         |
| B16.13 | `atp_threat_campaigns`                                                                                | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B16.14 | `atp_campaign_messages`                                                                               | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B16.16 | `atp_incidents`                                                                                       | MISSING → IMPLEMENTED               | [ATP-4](../plan/steps/44-atp-score-response-incidents.md) |
| B17.11 | `atp.incident.created`                                                                                | MISSING → IMPLEMENTED               | [ATP-4](../plan/steps/44-atp-score-response-incidents.md) |
| B17.20 | Redis for reputation caching, rate limiting and short-lived correlation data                          | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B18.4  | Dashboard: BEC attempts                                                                               | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-4](../plan/steps/44-atp-score-response-incidents.md) |
| B18.5  | Dashboard: malicious URLs                                                                             | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-4](../plan/steps/44-atp-score-response-incidents.md) |
| B18.7  | Dashboard: sandbox detections                                                                         | MISSING → PARTIALLY_IMPLEMENTED     | [ATP-4](../plan/steps/44-atp-score-response-incidents.md) |
| B18.8  | Dashboard: QR phishing detections                                                                     | MISSING → IMPLEMENTED               | [ATP-4](../plan/steps/44-atp-score-response-incidents.md) |
| B18.9  | Dashboard: threat campaigns                                                                           | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B18.10 | Dashboard: critical incidents                                                                         | MISSING → IMPLEMENTED               | [ATP-4](../plan/steps/44-atp-score-response-incidents.md) |
| B18.14 | Threat Explorer: search by URL                                                                        | MISSING → IMPLEMENTED               | [ATP-3](../plan/steps/43-atp-static-analysis-depth.md)    |
| B18.25 | Threat intelligence: threat feed management                                                           | MISSING → IMPLEMENTED               | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B18.26 | Threat intelligence: indicator search                                                                 | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B18.27 | Threat intelligence: indicator reputation                                                             | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B18.28 | Threat intelligence: feed synchronization status                                                      | MISSING → IMPLEMENTED               | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B18.29 | Threat intelligence: manual IOC submission                                                            | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B18.30 | Campaign: overview                                                                                    | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B18.31 | Campaign: related emails                                                                              | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B18.32 | Campaign: related domains                                                                             | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B18.33 | Campaign: related URLs                                                                                | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B18.34 | Campaign: related file hashes                                                                         | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B18.35 | Campaign: timeline                                                                                    | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B18.36 | Policy configuration: threat detection rules                                                          | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B19.6  | Threat intelligence feed health                                                                       | MISSING → IMPLEMENTED               | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B19.9  | Redis cache performance                                                                               | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-9](../plan/steps/48-atp-monitoring-acceptance.md)    |
| B19.10 | MySQL query performance                                                                               | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-9](../plan/steps/48-atp-monitoring-acceptance.md)    |
| B19.11 | False-positive rate                                                                                   | MISSING → IMPLEMENTED               | [ATP-9](../plan/steps/48-atp-monitoring-acceptance.md)    |
| B20.6  | QR-code phishing                                                                                      | MISSING → IMPLEMENTED               | [ATP-2](../plan/steps/42-atp-qr-code-phishing.md)         |
| B20.13 | Threat intelligence matches                                                                           | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-1](../plan/steps/39-atp-threat-intelligence.md)      |
| B20.14 | Campaign correlation                                                                                  | MISSING → IMPLEMENTED               | [ATP-5](../plan/steps/45-atp-campaign-correlation.md)     |
| B20.15 | False-positive scenarios                                                                              | PARTIALLY_IMPLEMENTED → IMPLEMENTED | [ATP-9](../plan/steps/48-atp-monitoring-acceptance.md)    |
| B20.16 | Prompt injection attempts in email content                                                            | MISSING → IMPLEMENTED               | [ATP-8](../plan/steps/47-atp-ai-assisted-analysis.md)     |

Six rows (B14.1, B14.7, B14.9, B14.12, B14.17, B15.9) had been switched to IMPLEMENTED in place by earlier steps without the arrow; ATP-9 restored their baseline value in the arrow form.

## Rows still open and their follow-up

| Rows                                                                                                                                       | Status after ATP-9                      | Follow-up                                                                                       |
| ------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------- | ----------------------------------------------------------------------------------------------- |
| B7.1–B7.14, B7.24, B8.2, B8.7, B8.16, B8.17, B14.6, B16.9, B16.10, B18.19–B18.24, B20.11, B20.12                                           | unchanged since 2026-11-16              | **ATP-6, pending D1** ([sandbox status](sandbox-architecture-status.md))                        |
| B13.4 Summarize sandbox reports                                                                                                            | M                                       | ATP-8F (after ATP-6 / D1)                                                                       |
| B5.27 Safe browsing controls                                                                                                               | P                                       | ATP-3F (click-time "warn and inspect")                                                          |
| B5.1 URL extraction from bodies and attachments                                                                                            | P                                       | ATP-3 not-in-scope list (archive members, images in PDF/Office, calendar files)                 |
| B8.10 Anomaly detection                                                                                                                    | P (first-seen hash only)                | first-seen/rare-type weighting: ATP-9F candidate                                                |
| B17.9 `atp.threat.detected`, B19.13 policy-based handling of pending scans                                                                 | P                                       | ATP-4F (retro-evaluation, hold for sandbox, late-detection events)                              |
| B12.10 Global campaign correlation, B17.10 `atp.campaign.detected`                                                                         | M                                       | ATP-5F                                                                                          |
| B3.7, B4.5 invoice cues in attachments; B4.14 communication patterns; B4.16, B12.7 recipient risk                                          | P / M                                   | ATP-7F                                                                                          |
| B3.11 Image-based phishing                                                                                                                 | P (QR + brand + URL heuristics, no OCR) | D11: OCR not approved                                                                           |
| B11.10 Commercial feeds, B11.11 OSS feeds                                                                                                  | P                                       | operator licences and keys; no third-party feed enabled or tested (ATP-1 §9)                    |
| B13.5 Correlate threat findings                                                                                                            | P (one target's findings)               | ATP-8F                                                                                          |
| B18.7 Dashboard: sandbox detections                                                                                                        | P (submission tile, no execution)       | ATP-6 / D1                                                                                      |
| B18.37 Policy configuration: risk thresholds                                                                                               | P                                       | not changed by ATP                                                                              |
| B20.19 High-volume processing                                                                                                              | P                                       | laptop baseline only ([atp-baselines.md](../performance/atp-baselines.md)); **pending 9.1–9.2** |
| FP review age sweep, automatic tuning from reviews, per-tenant FP alerts, more FP signal sources, Grafana dashboards / Loki / Alertmanager | —                                       | ATP-9F; dashboards 10.3                                                                         |

# @email-gateway/assistant

Pure package of the AI chat management assistant (step AI-1, design
[`docs/plan/steps/28-ai-chat-management.md`](../../docs/plan/steps/28-ai-chat-management.md), ADR-0091/0092). It holds no
business logic and touches no database: the api's `assistant` module (the only dependent, enforced by a test) runs turns
and executes tools through its own HTTP pipeline.

| Area      | Files                                                                                                             | What                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| --------- | ----------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Providers | `src/providers/*`                                                                                                 | `LlmProvider` (D6): Anthropic (`@anthropic-ai/sdk` 1.1.0, streaming, strict meta tools, server-side refusal fallback, preserved thinking), OpenAI and Azure OpenAI (plain HTTPS, bounded SSE, zod), the deterministic `FakeProvider` (refused in production), factory, retry, breaker, prices                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Prompt    | `prompts/assistant-system-8.md`, `src/prompt/system.ts`                                                           | `assistant-system/8` (step AI-7a: the `# Scope` section limits the assistant to the signed-in user's own organization for every role, rule 14 lists the platform-global reads; step AI-6: rule 13 gains background reports, rule 16 placeholders; step AI-2: writes are proposals confirmed in a card; step AI-3: rule 12, no self-service of authority and no credentials in chat; step AI-R: rule 13, reports through `report_generate` / `report_send_email`; step AI-4: rule 14, ATO four eyes, re-authentication for weakening detection, platform-only operations; step AI-5: rule 15, compliance and integrations; `assistant-system-1.md` to `-7.md` are kept for stored turns): prompt text, catalogue index, then the volatile context block |
| Confirm   | `src/confirmations/*`                                                                                             | Step AI-2 (design 29 D3–D6): canonical JSON, action/state digests and the single-use token, the confirmation spec of every enabled write, the server-authored impact summaries (`assistant-confirmation/1`) and the action-updates block; step AI-3 (design 30 D3–D7): proposal guards, risk escalation, selected-item preconditions; step AI-4 (design 32 D3–D6, D10): four-eyes guards, new CAS fields, queued-work lines; step AI-5 (design 33 D3–D5): read-relative escalation, numeric read guards, server-filled impact tokens                                                                                                                                                                                                                   |
| Context   | `src/context/window.ts`                                                                                           | Token estimate (chars / 3.5), segment window, deterministic recap (D7)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| Results   | `src/results/*`                                                                                                   | Sanitizer, minimizer (`assistant-tool-result/1`, refs, `untrusted_text`), cards (`assistant-card/1`), stream events (`assistant-stream/1`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| Registry  | `src/registry/manifest.ts`, `operations.generated.ts`, `native.ts`, `registry.ts`, `scripts/generate-registry.ts` | Classification rules and overrides, the generated tool records, the native tools of step AI-R, `ALL_TOOLS`, `enabledTools`, `renderCatalogueIndex`, `describeTool`, `compileValidator` (Ajv 8 strict)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| Reports   | `src/reports/*`                                                                                                   | Step AI-R (design [31](../../docs/plan/steps/31-ai-chat-reports.md) D2–D5, ADR-0095): the source plan and response parsers, `buildReportModel`, static SVG charts, the inert HTML renderer (`assistant-report/1`) and the recipient rule                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |

## Registry

`docs/api/openapi.json` + the manifest + the portal's operation usage produce
`src/registry/operations.generated.ts`, [`docs/assistant/UI_TO_CHAT_CAPABILITY_MATRIX.md`](../../docs/assistant/UI_TO_CHAT_CAPABILITY_MATRIX.md) and
[`docs/assistant/CHAT_CAPABILITY_REPORT.md`](../../docs/assistant/CHAT_CAPABILITY_REPORT.md) (step AI-6):

```sh
pnpm --filter @email-gateway/assistant registry:generate   # after an API or manifest change
pnpm --filter @email-gateway/assistant registry:check      # part of `test`; fails when stale or unclassified
```

A step that adds or changes API operations classifies them in `src/registry/manifest.ts` (a module needs a planned
phase in `MODULE_WRITE_PHASE`; mail-derived or attacker-influenced typed string fields go in `untrustedFields`; free-form objects, maps and untyped values are added by the generator) and regenerates.

## Program phase and confirmations (steps AI-2, AI-3)

At AI-R (which added only the native tools below) reads of every phase up to AI-3 and the 78 OpenAPI writes of AI-2 (policies, quarantine,
mail operations) and AI-3 (identity and tenant administration, design
[`30-ai-chat-identity-tenant-admin.md`](../../docs/plan/steps/30-ai-chat-identity-tenant-admin.md)) are enabled. A write is
enabled only with a `testedBy` integration suite, a confirmation spec (`src/confirmations/specs.ts`) and an impact
template (`src/confirmations/impact.ts`); the registry check enforces it. AI-3 adds three spec features, all pure
functions the api's executor, proposer and confirm route call:

- **Proposal guards** (`guards.ts`, `guardRefusal(spec, { args, principalUserPublicId, read }, phase)`): `not_self_user`
  (no change of the caller's own account, roles, status, MFA or sessions; case-insensitive UUID compare),
  `deny_values` (the assistant cannot change its own `ai_assistant` feature) and `deny_permission_change` (no role may
  gain or lose `assistant:configure`). `before_read` guards run before any request; `after_read` ones on the
  precondition target. Refusals carry fixed `GUARD_MESSAGES` (never argument values); the executor records them as
  decision `denied_guard`.
- **Conditional risk escalation** (`escalation.ts`, `effectiveRisk(tool, spec, finalArgs)`): the registry risk raised
  by the spec's `escalate` rules (a webhook URL, SMTP networks or TLS, a user's email, an initial administrator, a plan
  change, turning MFA off, the notification email) with their fixed warnings, which `impactOf` appends
  (`ImpactInput.escalationWarnings`). The stored confirmation risk is the effective one.
- **Selected-item preconditions** (`SinglePrecondition.select`, `selectTarget` / `targetOf`): the target is one item
  of a list read (a session, a feature, a limit, a scan engine); `stateDigest`, `rowVersionOf` and `buildSnapshot`
  apply to `targetOf(...)`. A missing required item is treated like a `404` read; a missing optional item is `{}`.

The registry check also refuses an enabled write whose input schema has a credential-pattern key (`isCredentialKey`;
named exceptions in `CREDENTIAL_KEY_EXCEPTIONS`: role keys and, step AI-4, the `require_password_reset` action
setting and BEC/incident reason codes) and an access override other than `'write'`.

## Compliance and integrations (step AI-5)

Design [`33-ai-chat-compliance-integrations.md`](../../docs/plan/steps/33-ai-chat-compliance-integrations.md) (I22,
I23, D1–D11). `ASSISTANT_PROGRAM_PHASE` is `AI-5`: the last 27 planned tools are enabled (25 writes of archive
retention and settings, capture retry, journaling, journal intake sources, eDiscovery cases, holds, searches, reviews
and exports, provider connections; the reads `provider_mail_flow_preview` and `archive_admin_capture_issue`), so
`MISSING` is 0. Their suites are `COMPLIANCE_WRITES_TESTED_BY` and `INTEGRATIONS_WRITES_TESTED_BY`
(`AI5_WRITES_TESTED_BY`). Risk overrides: retention policy creation `high`, provider health check `low`.

- **Read-relative escalation (D3)**: `EscalationCondition` gains `below`, `becomes` and `differs`
  (`{ path, field, absentAs? }`), compared with the precondition snapshot:
  `effectiveRisk(tool, spec, finalArgs, snapshot?)`. They fail closed: no snapshot (the parameter is optional so the
  earlier call shape compiles), a missing or `null` read value, a non-number for `below` or a snapshot list/object cut
  by the caps counts as a match. `differs` compares canonical JSON (sorted keys, arrays in order). The compared field
  must be a state field of the single precondition (registry check). Warnings: `AI5_ESCALATION_WARNINGS`.
- **Guards (D4)**: `require_read_value.equals` may be a number; messages `retention_default_policy`,
  `capture_not_retryable`, `case_active_holds`.
- **Server-filled impact tokens (D5)**: `ConfirmationSpec.impactToken` (`ImpactTokenInjection`; only
  `IMPACT_PREVIEW_TOOLS` = `provider_mail_flow_preview`) for `provider_mail_flow_apply` and
  `provider_connections_disconnect`. Helpers for the api: `withImpactTokenPlaceholder` (before the first schema check),
  `impactPreviewArgs` (the preview call), `withImpactPreview` (the response merged under `preview`, so state and
  display fields address `preview.<path>`) and `withInjectedImpactToken` (always replaces the model's
  `impactToken` / `confirm`; a preview without a usable token is a typed failure). `body.impactToken` passes the
  credential-key input rule only because it is server-filled; no state or display field may hold a credential-pattern
  key (`CREDENTIAL_FIELD_EXCEPTIONS` names the identifiers that match the pattern).
- **`omitInputs` (D7)**: `OperationOverride.omitInputs` removes optional inputs from the generated input schema
  (`intake_sources_get`: `reveal`; `provider_grants_verify`: `body.subjectEmail`; step API-1 `domains_create`:
  `body.protectionMode`); the generator refuses required,
  path or missing inputs; the matrix row notes `(omitted: …)`.
- **Outcomes (D11)**: `QUEUED_202_TOOLS` adds the search, export and provider health check; `QUEUED_202_LINES` holds
  the export and search lines. `ImpactInput.archiveExportTtlHours` lets the api name the export's download period.
- **Fake provider**: plans `create ediscovery case "<name>"`, `set retention policy "<name>" to <n> days` and
  "release the legal hold" (its `legal_holds_release` step is `uncatalogued`: the executor refuses it as critical).

## Security operations (step AI-4)

Design [`32-ai-chat-security-operations.md`](../../docs/plan/steps/32-ai-chat-security-operations.md) (I18–I21,
D1–D12). `ASSISTANT_PROGRAM_PHASE` is `AI-4`: 70 more tools are enabled (64 writes of DLP, BEC, risk scoring, incidents,
ATO triage, responses, settings and IdP integrations, the 8 platform operations; the reads `dlp_patterns_test`,
`risk_dry_run_dry_run` and the four single reads `bec_trusted_senders_get`, `bec_feedback_get_suppression`,
`dlp_exceptions_get`, `threat_indicators_get`). Their suites are `ATO_WRITES_TESTED_BY`,
`DETECTION_WRITES_TESTED_BY` and `PLATFORM_OPS_WRITES_TESTED_BY` (`AI4_WRITES_TESTED_BY`).

- **Four eyes (I18)**: the after-read guard kinds `not_self_field` (a user id of the target is not the caller, optionally
  gated by `when`) and `require_read_value` (a target field has the required value, fail closed) refuse an
  `ato_responses_approve` / `_reject` proposal by the requester, by the creator of the requesting API key or without MFA
  (`canDecide` false) with the message `ato_four_eyes`. The api's `ato_self_approval` stays the authority.
- **Weakening detection is high (I20)**: risk overrides for trust and exception creates, ATO settings and IdP settings;
  the escalations of D4 (`AI4_ESCALATION_WARNINGS`).
- **CAS fields**: `CasInjection.field` also takes `version`, `rowVersion` and `expectedProfileVersion`.
- **Redacted read inputs (D9)**: `OperationTool.redactParams` (`dlp_patterns_test`: `body.sample`, `body.pattern`);
  `redactToolArguments(tool, args)` gives the copy with `[redacted]` the api stores; only reads may have them.
- **Outcomes (D10)**: `QUEUED_202_TOOLS` (queued work answers "it was queued (HTTP 202)"); `ato_responses_request`
  answers "the response was requested (HTTP 201) …".
- **Fake provider**: plans "approve the pending response", "open an incident for the account <address>" and
  `add dlp dictionary "<name>" with terms …`.

## Reports and native tools (step AI-R)

Design [`31-ai-chat-reports.md`](../../docs/plan/steps/31-ai-chat-reports.md) (I15–I17, D1–D5, D10), ADR-0095.
`PROGRAM_PHASES` = AI-1, AI-2, AI-3, AI-R, AI-4, AI-5, AI-6; AI-R adds no OpenAPI tool.

- **Native tools** (`src/registry/native.ts`, `NATIVE_TOOLS`): `report_generate` (`AssistantNative_reportGenerate`,
  read, `read_audited`) and `report_send_email` (`AssistantNative_reportSendEmail`, write, `medium`,
  `confirm+impact`), both `report:read`. They are hand-written registry records with `native: true` and a
  `native:<name>` path (never an OpenAPI operation, never the loopback). `ALL_TOOLS = [...OPERATION_TOOLS,
...NATIVE_TOOLS]` backs `findTool`, `enabledTools`, the catalogue index and `describeTool`; the generator lists
  them in the matrix section "Native assistant tools" and hashes them into `REGISTRY_VERSION`. The registry check
  enforces unique names, `^AssistantNative_[A-Za-z]+$` ids absent from OpenAPI, `native:` paths, strict input
  schemas, `testedBy`, no credential-pattern key and a `native` confirmation spec with an impact template for every
  enabled native write.
- **Renderer** (`src/reports/*`, pure and deterministic): `REPORT_SOURCES` / `REPORT_SOURCE_DEFS` (per section the
  source tools, their arguments and zod parsers of the fields used), `resolveReportWindow` (range or explicit
  window, hourly up to 48 h, the ATO range covering the window), `buildReportModel(results, { window, generatedAt,
organizationName, sections })` (cards, 18 charts, tables, omitted sections with reasons, ≤ 8 summary figures) and
  `renderReportHtml(model, { maxBytes })` (one self-contained document: constant CSP meta and `<style>`, static SVG,
  data appendix, no script, link or external resource; every data string sanitized, capped and escaped; size cap
  fallback to 50 appendix rows per table, else `ReportTooLargeError`).
- **Recipient rule** (`src/reports/recipients.ts`): `normalizeRecipient` (one plain ASCII address) and
  `classifyRecipient(address, directory)` → `self` | `member` | `domain` | `null` (exact domain match); the api
  supplies the directory and evaluates it at proposal and confirm.
- **Confirmation and results**: the `report_send_email` spec (`native: 'report_send_email'`, no precondition read),
  its impact template (`ImpactInput.native` snapshot: report, recipient, remaining limits), `reportStateDigest`, the
  executed action-update line naming the queued recipient, the card kind `report` (`reportCard`) and the
  `report_generate` envelope (`reportEnvelope`, `reportRefs`). The fake provider has the report demo intents.

## Hardening and operations (step AI-6)

Design [`34-ai-chat-hardening-operations.md`](../../docs/plan/steps/34-ai-chat-hardening-operations.md) (D3, D5, D6, D7,
D9, D12):

- `src/pseudonym/*`: the `pseudonymized` data-sharing level. `Pseudonymizer` (per conversation, built from the stored
  mapping) replaces e-mail addresses, IPs, domains and person names by stable tokens (`[EMAIL_3]`, `[IP_1]`,
  `[DOMAIN_4]`, `[PERSON_2]`) in free text (`text`, `displayName`) and tool envelopes (`envelope`: keys unchanged,
  key rules for domains and names, `{ untrusted_text }` as free text), neutralizes forged tokens first
  (`neutralizePlaceholders`), caps the mapping (`[KIND_REDACTED]`, `overflowCount`), de-maps tool arguments
  (`demapArguments`, unknown tokens → `UNKNOWN_PLACEHOLDER_CODE`) and streamed text (`TextDemapper`, hold-back of one
  token); `added()` are the new rows to store.
- Providers: reason `auth` (401/403, not a breaker failure), `probe()` (Anthropic `models.retrieve`, OpenAI
  `GET /models/{model}`, fake), `src/providers/routing.ts` (`breakerKeyFor`, `isSwitchableFailure`,
  `createProviderFromSpec`), the fake's `latencyMs` and `failure` test options.
- `planWindow({ forceNewSegment })` starts a recap segment on a provider or model change.
- Background reports: card status (`queued | running | available | failed`), `reportQueuedCard`,
  `reportQueuedEnvelope`, `REPORT_QUEUED_NOTE`, `reportJobRoutePaths()` (the job token's GET allow-list) and the
  report-job action-update line.
- The generator also writes [`docs/assistant/CHAT_CAPABILITY_REPORT.md`](../../docs/assistant/CHAT_CAPABILITY_REPORT.md)
  (`renderCapabilityReport`, checked by `registry:check`); program phase `AI-6`.

## API-mode protection (step API-1)

Design [`35-api-mode-protection.md`](../../docs/plan/steps/35-api-mode-protection.md) D15. `ASSISTANT_PROGRAM_PHASE`
stays `AI-6` and the prompt is unchanged (`assistant-system/7`). The 16 new operations: the 9 reads (organization
protection mode, API-mode overview, connections, connection detail, setup guide, mailboxes, mailbox detail,
detections, detection detail) are ordinary enabled `read` tools (phase AI-1) covered by the read sweep
(`READ_TOOLS_TESTED_BY`), with display hints and `untrustedFields` (mailbox addresses and aliases, the masked sender
and withheld subject of copies, tenant-authored connection and source names, health evidence, guide sections); the
5 writes (organization and domain protection mode, change-feed settings, inventory sync, mailbox resync) were
`not_applicable` until step API-3 (see below); the public Graph callbacks (tag
`provider-notifications`) are in `NOT_APPLICABLE_TAGS` ("provider callback (no user principal)").
`DomainsController_create_v1` omits `body.protectionMode` (a chat-created domain inherits the organization's mode).
Totals after API-1: 455 operations, 363 operation tools (all enabled) + 2 native = 365 enabled tools (197 reads,
168 writes), 92 not applicable, `MISSING` 0.

Step API-2 (docs/plan/steps/36-api-mode-remediation.md R16) adds the 9 remediation operations: the 3 reads (remediation
policy, remediation history list and detail) are enabled `read` tools (phase AI-1, read sweep), with `untrustedFields`
(mailbox addresses, policy rule ids and domain names, the operator-typed request reason and the whole `decision`); the 6
writes (organization and domain policy, domain policy removal, retry, remediate, restore) were deferred to API-3 as
well. The existing quarantine write tools also act on mailbox-located entries (same
operations, confirmation and risk; a release is a restore to the Inbox). Phase `AI-6` and the prompt are unchanged.
Totals after API-2: 464 operations, 366 operation tools (all enabled) + 2 native = 368 enabled tools (200 reads,
168 writes), 98 not applicable, `MISSING` 0.

Step API-3 (docs/plan/steps/37-api-mode-clawback-reporting.md C15, C16) adds 19 operations and turns the API-mode
writes into confirmed write tools: `MODULE_WRITE_PHASE['api-mode'] = 'AI-6'`; the 20 writes of
`API_MODE_WRITES_TESTED_BY` (remediate `medium`, restore `high`, retry `low`, organization and domain policy put and
domain policy delete `high`, connection settings `high` (the remediation pause), inventory sync and mailbox resync
`low`; clawback create `medium`, submit `high`, approve `high`, deny `low`, cancel `medium`, restore `high`; report
triage, clawback from a report, report mailbox add and set `medium`; organization settings `high`) each have a
confirmation spec, an impact template and the suite `apps/api/integration/assistant-writes-api-mode.test.ts`; `high`
means password + TOTP in the card. Approve and deny carry the four-eyes guards (`not_self_field` on the requester and the
submitter, `require_read_value` on `hints.canApprove`; message `api_mode_purge_four_eyes`). The hard-delete purge
(`ApiModeClawbackController_submitHardDelete_v1`) is a `CRITICAL_OPERATIONS` entry (portal only, risk `critical`). The two
protection-mode writes stay portal only (`API_MODE_PORTAL_ONLY_WRITES`, reason `apiModePortalOnly`: "API-mode protection
mode: portal only (MX conflict checks and the open domain-onboarding decision PO-D1)"); `apiModeDeferred` is gone. The 7
new reads (clawbacks list, detail, targets; reports list, detail; report mailboxes; settings) are enabled read tools with
`untrustedFields` (target senders and subjects, report originals' senders and subject keys, analyst notes, reasons,
mailbox and reporter addresses). The AI report gains the section `api_mode` ("Mailbox protection (API mode)", source
`api_mode_overview`, no window arguments; skipped with a note without `remediation:read` or without an API-mode
connection). Phase `AI-6` and the prompt `assistant-system/7` are unchanged. Totals after API-3: 483 operations, 393
operation tools (all enabled) + 2 native = 395 enabled tools (207 reads, 188 writes), 90 not applicable, `MISSING` 0.

Step API-4 (docs/plan/steps/38-api-mode-parity-onboarding.md B10): the three onboarding reads
`api_mode_onboarding_protection_coverage` (protection by mode; domain names untrusted), `api_mode_onboarding_domain_onboarding`
and `api_mode_onboarding_get_scope` (department names untrusted) are enabled read tools of the sweep suite; the mailbox
scope put `api_mode_onboarding_put_scope` is a confirmed write, risk `high` (narrowing the scope removes protection;
password + TOTP), and the ownership check through the bound provider tenant `domains_provider_ownership_check` a confirmed
write, risk `low` (it can only prove ownership the bound tenant already shows), both tested in
`apps/api/integration/assistant-writes-api-mode.test.ts` with their specs and impact templates (the remediation-policy
cards also show `policyMapping` and the detect-only period). The protection-mode writes stay portal only with the
reason "API-mode protection mode: portal only (MX conflict checks and the add-domain wizard)" (PO-D1 is decided). The
`api_mode` report section adds "Policy evaluations (24 h)" and "Outbound detections (24 h)" when the overview carries
them. Phase `AI-6` and the prompt `assistant-system/7` are unchanged. Totals: **488 operations, 398 operation tools (all
enabled) + 2 native = 400 enabled tools (210 reads, 190 writes), 90 not applicable, `MISSING` 0**.

Step AI-7a (docs/plan/steps/40-assistant-own-org-scope.md D2–D4, ADR-0111): the assistant works only with the
signed-in user's own organization, for every role (platform staff and super administrators included).
`src/registry/scope.ts` exports the loopback marker header `ASSISTANT_LOOPBACK_HEADER` (`x-eg-assistant-loopback`, a
restriction-only marker), `ASSISTANT_EXCLUDED_PERMISSIONS` (`platform:organizations`, `platform:tenant_override`,
`platform:scan_training`, `platform:scan_rescan`, `platform:dead_letter_replay`; extend it when a new platform permission
grants cross-organization access), `narrowPermissionsForAssistant` and the `assistant_foreign_organization` refusal code
and message. The manifest adds the not-applicable reason `crossOrganization` for the 14 operations that list, return or
write another organization's data (`CROSS_ORGANIZATION_OPERATIONS`: organization create, deletion state and cancel,
feature and limit overrides and resets, the cross-organization audit search, attachment rescans, dead-letter replay,
scan training; their specs and impact templates are removed), the own-account reads `OWN_ACCOUNT_READS` (`auth_me`
"Your account", `sessions_list` "Your sign-in sessions", `meta_get` "Service version"; GET only, the only exception to
the `auth`/`sessions`/`meta` tag rule) and the 13 reviewed platform-global tools `PLATFORM_GLOBAL_TOOLS` (dead-letter
depth, the platform threat catalogue, its sources, sync runs and search, and the catalogue writes). Every tool record
carries `orgScope` (`own_organization`, or `platform_global` for those 13; native tools own); the matrix shows it in the
"Org scope" column and the capability report has an "Own organization only" bullet. The consistency check adds six
rules: no enabled cross-organization operation; enabled `platformOnly` tools equal `PLATFORM_GLOBAL_TOOLS`; no
organization field (`organizationId`, `organizationPublicId`, `organization`, `organizations`, `organizationName`,
`organizationSlug`, any depth) in a platform-global tool's 2xx response (computed in memory by the generator); every
`organization`/`organizationId`/`organizationPublicId` input and the `{id}` below `/organizations/{id}` bound to
`self_organization`; no requirement that depends on an excluded permission; only the own-account reads of the
never-a-tool tags enabled. Prompt `assistant-system/8` (v7 kept). Totals: **513 operations, 399 operation tools (all
enabled) + 2 native = 401 enabled tools (217 reads, 184 writes), 114 not applicable (`crossOrganization` 14, ceremony
17), 13 platform-global tools, `MISSING` 0**.

## Meta tools

The model sees two strict tools: `describe_tool { name }` and `call_tool { name, arguments }`. Strict tool use requires
fully declared objects, so `arguments` is a JSON object serialized to a string; `parseMetaToolInput` parses and checks
it before the executor validates it against the operation's input schema.

## Tests

`pnpm --filter @email-gateway/assistant test` (unit only). Providers run against injected `fetch` with synthetic
recorded fixtures; no test reaches an LLM API or the internet, and no API key is used anywhere. The report suites
(`src/reports/*.test.ts`, synthetic fixtures in `fixtures.test-support.ts`) include a byte-stable snapshot of a full
report, a `parse5` allow-list walk of every fixture report and a `fast-check` property test with hostile data strings.

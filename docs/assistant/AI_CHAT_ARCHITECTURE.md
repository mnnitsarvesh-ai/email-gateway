# AI chat architecture

How the AI assistant is built (steps AI-1, AI-2, AI-3, AI-R, AI-4, AI-5 and AI-6; AI-6: [design](../plan/steps/34-ai-chat-hardening-operations.md), [ADR-0096](../architecture/adr/0096-assistant-async-report-jobs-session-job-token.md), [ADR-0097](../architecture/adr/0097-assistant-provider-routing-tenant-keys-pseudonymization.md), see [Hardening and operations](#hardening-and-operations-step-ai-6)). Normative sources: [design D1–D14](../plan/steps/28-ai-chat-management.md#2-decisions), [AI-2 design D1–D11](../plan/steps/29-ai-chat-confirmations-mail-writes.md#2-decisions), [AI-3 design D1–D13](../plan/steps/30-ai-chat-identity-tenant-admin.md#2-decisions), [ADR-0091](../architecture/adr/0091-assistant-architecture-loopback-tools.md), [ADR-0092](../architecture/adr/0092-llm-provider-abstraction-and-data-handling.md), [ADR-0094](../architecture/adr/0094-assistant-conversation-storage-retention-audit.md), [ADR-0093](../architecture/adr/0093-assistant-action-confirmation.md) (amended in AI-2), [contracts §35](../architecture/contracts.md#35-ai-assistant-step-ai-1) and [§35.1](../architecture/contracts.md#351-confirmations-step-ai-2); step AI-4: [design note 32](../plan/steps/32-ai-chat-security-operations.md), ADR-0093 "Amendment AI-4", contracts §35.4. This page summarizes them; where they differ, they win.

## Principles (design §2.0)

| #   | Invariant                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| --- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| I1  | **No parallel business logic.** A tool is an existing `/api/v1` operation. The assistant never imports another module's services or repositories and runs no SQL beyond its own `ai_chat_*` tables.                                                                                                                                                                                                                                                                                    |
| I2  | **The user's own authority, live.** Tools run only inside a live request of the user, with that request's bearer token. Nothing runs in the background on a user's behalf; no credential is stored.                                                                                                                                                                                                                                                                                    |
| I3  | **The model is an untrusted client.** Tool names, arguments, ids and text from the model are validated like internet input; the model can never confirm, approve or change permissions.                                                                                                                                                                                                                                                                                                |
| I4  | **Tenant from the principal** (`scopeFromPrincipal`), never from a tool argument; the api enforces it again on every call.                                                                                                                                                                                                                                                                                                                                                             |
| I5  | **No message content to the model, none in MySQL.** No tool returns bodies or attachments; `ai_chat_*` stores user text, assistant text and masked metadata cards only, bounded and purged.                                                                                                                                                                                                                                                                                            |
| I6  | **Every tool execution is recorded and audited**, allowed or denied.                                                                                                                                                                                                                                                                                                                                                                                                                   |
| I7  | **Isolation from mail processing.** The assistant lives in the api only; no worker, smtp-adapter, policy-engine or RabbitMQ change.                                                                                                                                                                                                                                                                                                                                                    |
| I8  | **Tests never reach an LLM or the internet** (deterministic fake provider, injected `fetch`).                                                                                                                                                                                                                                                                                                                                                                                          |
| I9  | **No write without the user** (AI-2). A write runs only inside `POST /assistant/confirmations/{id}/confirm`, a live request of the same user and session family, carrying a token the model never saw.                                                                                                                                                                                                                                                                                 |
| I10 | **What the user confirms is what runs** (AI-2). The card is rendered from the stored, server-authored summary of the stored request; the confirm carries the card's digest; changed state refuses.                                                                                                                                                                                                                                                                                     |
| I11 | **Existing controls stay the authority** (AI-2). The confirmed request passes the api's own pipeline (RBAC, MFA, tenant scope, rate limits, idempotency, CAS, approvals, audit).                                                                                                                                                                                                                                                                                                       |
| I12 | **No self-service of authority through chat** (AI-3). Nobody changes their own account, roles, status, MFA or sessions through chat, nor the assistant's own enablement or who may configure it; proposal guards refuse before anything is stored.                                                                                                                                                                                                                                     |
| I13 | **The api's no-escalation rules stay the authority** (AI-3). Guards only add refusals; every confirmed identity change passes the api's target-side, no-escalation, last-administrator and override rules.                                                                                                                                                                                                                                                                             |
| I14 | **Credentials never pass through chat** (AI-3). No tool creates, displays, rotates or accepts a password, API key, SMTP or webhook secret, invitation or reset token.                                                                                                                                                                                                                                                                                                                  |
| I18 | **Four eyes stay four eyes** (AI-4). No ATO response is approved or rejected through chat by the user who requested it or who created the API key that requested it; the assistant refuses before anything is stored and again at confirm; the api's self-approval refusal stays the authority.                                                                                                                                                                                        |
| I19 | **Platform tools never reach tenant principals** (AI-4). `platform:*` tools are absent for customer users and for platform users under an override; a forced call is `denied_permission` without a loopback request. Extended by AI-7a: platform users reach only the 13 reviewed platform-global tools (`orgScope: platform_global`), and under an override nothing reaches them at all (I29).                                                                                        |
| I20 | **Weakening detection needs re-authentication** (AI-4). Every confirmed change that adds trust or an exception, suppresses findings, sets a benign verdict, protects an account from automation, disables a detector or policy, switches it to monitor-only, adds an `allow` rule, changes ATO settings or the IdP response permissions is `high`.                                                                                                                                     |
| I21 | **No content to the model, no secret through chat** (AI-4, I5 and I14 restated). No AI-4 tool returns a body, an attachment, DLP evidence or a provider credential; the DLP pattern-test sample and pattern are never stored in execution or audit rows.                                                                                                                                                                                                                               |
| I22 | **Compliance stays compliant through chat** (AI-5). No chat tool releases, removes, shortens or narrows a legal hold, disposes of an archived record or rotates archive keys (critical, portal only); every confirmed change that shortens retention, deletes without review, changes which mail a retention policy matches, turns capture off or replaces capture settings, or pauses, disables or loosens an intake source is `high`, by base risk or by (read-relative) escalation. |
| I23 | **No archived content and no integration secret through chat** (AI-5). No AI-5 tool returns a body, an attachment, an export package or a download link; journal intake addresses are never revealed (`omitInputs`); provider impact tokens are obtained and injected by the server, never by the model.                                                                                                                                                                               |
| I28 | **Own organization only** (AI-7a, [ADR-0111](../architecture/adr/0111-assistant-own-organization-scope.md)). Every tool call, report, report job, confirmation and conversation acts on the caller's home organization; no assistant path accepts, binds, lists or returns another organization's data, for any role (super administrators and platform staff included).                                                                                                               |
| I29 | **An override blocks the assistant** (AI-7a). Under a platform override every chat route answers `403 assistant_own_organization_only`, the status says `platform_override`, and the `AuthGuard` refuses any assistant-originated request; portal pages are unchanged.                                                                                                                                                                                                                 |
| I30 | **Server-side narrowing** (AI-7a). An assistant-originated request (`x-eg-assistant-loopback` marker or report job token) runs without the cross-organization permissions (`ASSISTANT_EXCLUDED_PERMISSIONS`) and is refused by the platform audit search; the marker only removes access.                                                                                                                                                                                              |
| I31 | **Registry proof** (AI-7a). Consistency rules 1–6 fail the build when an enabled tool can reach another organization.                                                                                                                                                                                                                                                                                                                                                                  |

## Components

| Component                   | Where                                                                                                                                                                                                                            | Role                                                                                                                                                                                                                                                                                                                          |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Chat panel and page         | `apps/admin-portal/src/features/assistant`                                                                                                                                                                                       | "Ask AI" header button (`Ctrl/Cmd+J`), right-side sheet (full screen below `md`), `/assistant` page with history, Settings → AI assistant tab; streams turns through the BFF; renders cards and a restricted Markdown subset (no raw HTML, internal links only); the confirmation card (`confirmation-card.tsx`, AI-2)        |
| BFF proxy                   | `apps/admin-portal/src/server/proxy.ts`                                                                                                                                                                                          | Session cookie → bearer, CSRF, client IP; passes `text/event-stream` through unbuffered (`cache-control: no-store, no-transform`, `x-accel-buffering: no`)                                                                                                                                                                    |
| Controllers (18 routes)     | `apps/api/src/modules/assistant/controllers`                                                                                                                                                                                     | Thin, `@UserOnly()`, tag `assistant` ([CHAT_API_DOCUMENTATION.md](CHAT_API_DOCUMENTATION.md))                                                                                                                                                                                                                                 |
| Turn engine                 | `services/turn-engine.service.ts`                                                                                                                                                                                                | Lock, budgets, context, model rounds, tool calls, persistence, SSE events, cancellation                                                                                                                                                                                                                                       |
| Tool executor               | `services/tool-executor.service.ts`                                                                                                                                                                                              | Registry lookup, permission pre-filter (narrowed principal), refs, own-organization bindings, schema validation, loopback call, card + envelope, execution row + audit row; for an enabled write, hands over to the proposer instead of the loopback write                                                                    |
| Confirmations (AI-2)        | `services/confirmation-proposer.service.ts`, `confirmation.service.ts`, `confirmation-views.service.ts`, `repositories/confirmations.repository.ts`, `domain/confirmation-binding.ts`, `controllers/confirmations.controller.ts` | Proposal (pending cap, spec, definition validation, precondition read, CAS injection, summary, digest, token, rows), the confirm/cancel/get routes with their ordered checks, re-authentication, execution of the stored request, action updates for the next turn                                                            |
| Loopback client             | `services/loopback-client.ts`                                                                                                                                                                                                    | Sends the tool's HTTP request to the api itself with the caller's bearer                                                                                                                                                                                                                                                      |
| Availability, limits, usage | `services/assistant-availability.service.ts`, `assistant-limits.service.ts`, `assistant-usage.service.ts`                                                                                                                        | Switches (platform, feature, tenant), per-user turn window, concurrency, token budgets, usage rows                                                                                                                                                                                                                            |
| Settings, retention         | `services/assistant-settings.service.ts`, `assistant-retention.service.ts`                                                                                                                                                       | Tenant settings (CAS), content purge, metadata hard delete, stale-turn sweeper                                                                                                                                                                                                                                                |
| Provider service            | `services/assistant-provider.service.ts`                                                                                                                                                                                         | Builds the configured `LlmProvider`, retry policy, Redis-backed breaker, metrics                                                                                                                                                                                                                                              |
| `@email-gateway/assistant`  | `packages/assistant`                                                                                                                                                                                                             | Providers (Anthropic, OpenAI, Azure OpenAI, fake with multi-step plans), system prompt `assistant-system/2`, context window and recap, minimizer and sanitizer, card builder, stream contract, the generated tool registry and its generator, confirmations (canonical JSON, digest, specs, impact templates, action updates) |
| Tenant purge                | `apps/api/src/modules/tenant-data/assistant-tenant-data.repository.ts`                                                                                                                                                           | Organization deletion removes every `ai_chat_*` row                                                                                                                                                                                                                                                                           |
| Shared permission predicate | `apps/api/src/auth-contracts/authorization.ts`                                                                                                                                                                                   | `satisfiesRequirement`, used by both `PermissionsGuard` and the executor's pre-filter (one implementation)                                                                                                                                                                                                                    |

## Data flow

```mermaid
flowchart LR
  U["Browser: chat panel or /assistant"] -->|"POST /bff/api/v1/assistant/conversations/{id}/turns (SSE)"| BFF["Portal BFF (cookie → bearer, CSRF, client IP)"]
  BFF --> API["AssistantTurnsController (assistant:use, UserOnly, rate class expensive)"]
  API --> TE["Turn engine: lock, budgets, context, persistence"]
  TE <-->|"stream, describe_tool / call_tool"| LLM["LlmProvider: anthropic | openai | azure_openai | fake"]
  TE --> EX["Tool executor: registry, permission pre-filter, refs, schema"]
  EX -->|"loopback HTTP with the caller's bearer, x-correlation-id"| PIPE["api /api/v1 pipeline: AuthGuard → rate limit → PermissionsGuard → pipes → controller → service → audit"]
  PIPE --> DB[("MySQL writer / replica")]
  EX --> MIN["Minimizer: projection, refs, untrusted envelope"]
  MIN --> TE
  EX --> CARD["Result card (assistant-card/1)"]
  TE --> STORE[("ai_chat_* tables")]
  EX --> AUD["audit_logs: assistant.tool_executed / tool_denied"]
  TE -->|"assistant-stream/1 events"| U
```

One **turn** = one user message → up to `ASSISTANT_MAX_TOOL_ROUNDS` model calls → one assistant message:

1. Gates: platform override (AI-7a: `403 assistant_own_organization_only`, first), platform switch, organization feature `ai_assistant`, tenant setting, permission `assistant:use`, per-user turn window, concurrency, tenant and platform token budgets, breaker (each with its coded error, [CHAT_API_DOCUMENTATION.md](CHAT_API_DOCUMENTATION.md#error-codes)).
2. A Redis lock per conversation (`as:turn:<id>`); `clientTurnId` makes a retried POST idempotent.
3. One writer transaction stores the running turn and the user message; the SSE headers and `turn.started` are flushed before the first model call.
4. The model gets the system prompt (versioned template + context block + catalogue index of the user's available tools) and the conversation's current segment; it may call `describe_tool` or `call_tool`.
5. Each `call_tool` goes through the executor (below); the model receives a minimized envelope, the browser a card.
6. A final transaction stores the assistant message, the provider transcript, token usage (`ai_chat_usage_daily`) and the turn status.

## Loopback execution (ADR-0091)

A tool is executed by sending **the same HTTP request the portal would send** to the api itself (`ASSISTANT_LOOPBACK_URL`, empty = `http://127.0.0.1:${HTTP_PORT}`), so the guards, rate limits, idempotency, masking, signed cursors, coded errors and audit of the operation apply unchanged. The request carries exactly: the turn request's `authorization` header, `x-correlation-id: <turn correlation id>.<execution seq>`, the end user's client IP through the trusted forwarder (`x-eg-client-ip` + `x-eg-forwarder-token` when `API_TRUSTED_FORWARDER_TOKEN` is set), `accept: application/json`, `user-agent: eg-assistant/1`, the restriction-only marker `x-eg-assistant-loopback: 1` (step AI-7a, every call: the `AuthGuard` refuses it under a platform override and otherwise removes `ASSISTANT_EXCLUDED_PERMISSIONS` from the principal, I30) and the informational `x-eg-assistant-execution`. From step AI-2, the precondition reads of a confirmation (GET only) also carry `x-eg-assistant-read-primary`: HMAC-SHA256 of `AUTH_TOKEN_PEPPER` (a server value, identical on every api replica, never from model output). `AssistantReadPrimaryMiddleware` removes the header and, only when it matches (constant time), runs the route inside `runReadsOnWriter`, so its `PrismaReadService` reads use the MySQL writer instead of a lagging replica; it grants nothing else (authentication, RBAC and tenant scope are unchanged). No header is ever set from model output; path parameters are validated and encoded; responses are capped at 1 MiB; each call times out after `ASSISTANT_TOOL_TIMEOUT_MS`. A `401` ends the turn (`assistant_session_expired`). The assistant's own routes are never tools.

Executor order per `call_tool` (each refusal is a recorded, audited execution): override principal refused (AI-7a, defence in depth) → per-turn call cap → registry lookup → not applicable (a `crossOrganization` operation with `error_code` `assistant_foreign_organization`) → not enabled → permission pre-filter (on the narrowed principal, AI-7a) → refs (`@r<seq>.<row>`) → bindings (`self_organization`, since AI-7a always the caller's home organization; another value `denied_permission` / `assistant_foreign_organization`) → JSON Schema validation (Ajv) → loopback → card and envelope; for an enabled write the loopback write is replaced by the proposal (below). The confirmed write's loopback request adds `idempotency-key` (the confirmation id, a server value) for operations with `required` or `legacy` idempotency. Up to four calls of one model response run in parallel.

## Confirmation flow (step AI-2, ADR-0093 amended)

A write tool never executes inside a turn. The model can only **propose**; the user decides in a confirmation card; the confirm request executes exactly the stored request through the same loopback.

```mermaid
sequenceDiagram
  autonumber
  participant B as Browser (card)
  participant T as Turn engine + executor
  participant P as Confirmation proposer
  participant API as api /api/v1 pipeline (loopback, user's bearer)
  participant DB as MySQL (ai_chat_*)
  participant M as Model (provider)
  M->>T: call_tool policy_management_create {…}
  T->>T: budget, lookup, permission pre-filter, refs, own-organization bindings, Ajv (CAS placeholder)
  T->>P: enabled write → propose
  P->>DB: pending cap (≤ ASSISTANT_MAX_PENDING_CONFIRMATIONS)
  P->>API: POST /policies/validate (definitions) · GET precondition read
  API-->>P: valid / current state (rowVersion, state fields)
  P->>P: inject CAS, build request, impact summary, digest, token
  P->>DB: execution (pending_confirmation) + confirmation (pending, token hash) + audit
  T-->>B: tool.completed (pending_confirmation) + confirmation.required {confirmation, token}
  T-->>M: tool_result pending_confirmation (no token, no digest)
  B->>T: POST /assistant/confirmations/{id}/confirm {token, actionDigest, reauth?}
  T->>T: owner · session family · pending · expiry · token · digest · tool · availability · re-auth (high) · turn lock
  T->>DB: pending → executing (atomic)
  T->>API: precondition re-read (state digest must match)
  T->>API: stored request, Idempotency-Key = confirmation id, CAS from the snapshot
  API-->>T: 2xx / 202 / coded error (operation audit rows carry the correlation id)
  T->>DB: execution row + executed/failed + audit
  T-->>B: 200 {confirmation, execution}
  Note over T,M: next turn starts with "Action updates since your last message …" (server-authored)
```

- **Proposal** (inside the turn): nothing changes platform state but `ai_chat_*` and audit rows; the validate and read calls are side-effect free. A failed definition validation (`assistant_definition_invalid`, at most 20 violations) or a failed precondition read (its coded error) is an ordinary failed execution the model can explain or fix.
- **Confirm** (outside the turn, `POST /assistant/confirmations/{id}/confirm`): the checks run in a fixed order ([CHAT_API_DOCUMENTATION.md](CHAT_API_DOCUMENTATION.md#confirmations-step-ai-2)); the confirmed write is a new execution row (`parent_execution_id` = the proposal, `turn_id` NULL) under the conversation's turn lock, as "Load more".
- **Cancel** needs no token (works after a reload); **get** shows any own confirmation (never the token).
- **Outcome to the model:** at the start of the next turn, terminal confirmations not yet reported (≤ 20, oldest first) are rendered by `buildActionUpdates()` as a prefix of the new user entry and marked `reported_at`; they are never stored in `ai_chat_messages.content`.
- **Sweeps** (the retention job): `pending` past `expires_at` → `expired`; `executing` whose write started (`execution_started_at`) more than `ASSISTANT_TOOL_TIMEOUT_MS` + 60 s ago, or with no write started and `decided_at` older than 26 × `ASSISTANT_TOOL_TIMEOUT_MS` + 60 s (the precondition re-read: up to 25 sequential reads) → `failed` with `assistant_confirmation_outcome_unknown` (never re-executed); a confirm request still running then loses its write claim (`409`, nothing sent) or, if its write was already sent, replaces that outcome with the real one (audit metadata `reconciledFrom`).
- **Specs and summaries** come from `@email-gateway/assistant` (`src/confirmations`): one confirmation spec and one impact template per enabled write ([CHAT_TOOL_REGISTRY.md](CHAT_TOOL_REGISTRY.md#confirmation-specs-ai-2), [AI-3](CHAT_TOOL_REGISTRY.md#confirmation-specs-ai-3)).
- **Step AI-3 additions** ([design note 30 D3–D5, D10](../plan/steps/30-ai-chat-identity-tenant-admin.md#d10-api-changes-assistant-module)): (1) **proposal guards** (`guards.ts`): after Ajv and before `propose`, the executor evaluates the guards that need no read (`not_self_user`, `deny_values`, `deny_permission_change` without an old set) and refuses with `denied_guard` (`tool.denied`, `assistant.tool_denied` with `guard`) without any loopback request; the proposer evaluates the after-read guards on the precondition target; the confirm re-evaluates both (`403 assistant_action_not_allowed`, row failed). (2) **Effective risk** (`escalation.ts`): the proposer stores `effectiveRisk(tool, spec, finalArgs)` (registry risk raised by the matching escalations; `requires_reauth = risk === 'high'`), passes the escalation warnings to the impact template and records `baseRisk` in the audit; the digest binds the stored risk and the confirm recomputes it (`409 assistant_confirmation_tool_changed` on a difference). (3) **Selected-item preconditions**: `readPreconditions` picks the target item of a list read (`select`), digests and displays the item, and keeps the raw target in memory only (never stored) for the after-read guards.

## Provider abstraction (ADR-0092)

One interface, `LlmProvider.complete(request, signal, onDelta)` (`packages/assistant/src/providers/types.ts`), and four implementations:

| Provider       | Transport                                                                                                                                          | Notes                                                                                                                                                                       |
| -------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `anthropic`    | `@anthropic-ai/sdk` 1.1.0 (as the BEC layer), streaming, `cache_control` on the system block, `output_config.effort`, server-side refusal fallback | Default model `claude-opus-5-5`, effort `low`; no `thinking`, `temperature` or forced `tool_choice`; thinking blocks replayed unchanged; `maxRetries: 0` (own retry policy) |
| `openai`       | Plain HTTPS Chat Completions with `stream: true`, strict function tools, bounded SSE parser, zod-validated chunks                                  | `ASSISTANT_OPENAI_BASE_URL`                                                                                                                                                 |
| `azure_openai` | The same client against `{endpoint}/openai/deployments/{deployment}/chat/completions?api-version=…` with the `api-key` header                      | Region chosen by the operator                                                                                                                                               |
| `fake`         | In process, deterministic, no network                                                                                                              | Directives (`/tool`, `/describe`, `/text`), demo intents, templates, adversarial mode for tests; refused with `NODE_ENV=production`                                         |

Every provider sees exactly two meta tools, `describe_tool { name }` and `call_tool { name, arguments }`, not one tool per operation (token cost, provider limits). The catalogue index in the system prompt lists only the tools the user may call, one line each, in a fixed order (prompt caching). Retries: one retry on connection errors, `429` and `5xx` before any text was streamed. Breaker: `ASSISTANT_BREAKER_THRESHOLD` failures open it for `ASSISTANT_BREAKER_RESET_MS` across all api pods (`as:brk:<provider>`), then `503 assistant_provider_unavailable`. Costs: per-model prices in `prices.ts` or `ASSISTANT_MODEL_PRICES`; tokens are always recorded, cost is advisory (`null` when unknown). The model id reported by the provider is stored per turn.

## Context and segments (D7)

- **System prompt**: `packages/assistant/prompts/assistant-system-3.md` (`assistant-system/3` since AI-3: the AI-2 rules (writes are proposals, never claim a change without an action update or result, never ask for a confirmation, password or code in chat, validate policy definitions first) plus: never change the signed-in user's own account, roles, status, MFA or sessions; never ask for, repeat or invent credentials or one-time codes, credentials are created and rotated only in the portal; role, permission, invitation, session and MFA changes need re-authentication in the card; the assistant cannot turn itself on or off or change who may configure it. Turns keep their stored `prompt_version`; `assistant-system-2.md` stays for them) + a context block (organization name and id, user display name, roles, UTC time, the browser's time zone, registry version) + the catalogue index.
- **Transcript**: the provider-native transcripts of the previous turns of the current **segment**, replayed verbatim (append-only; required for preserved thinking), plus the new user message.
- **Window**: when system + segment exceed `ASSISTANT_CONTEXT_MAX_TOKENS`, a new segment starts with a deterministic recap (last user messages, tools used and the refs still valid). No model call is made for the recap and history inside a segment is never edited.
- **Refs**: results are numbered `r<seq>` (execution) and `r<seq>.<row>` (row) per conversation; the model can refer to "the second one" as `@r4.2`, which the server resolves to the stored public id of this conversation only.

## Results (D8, D9)

- **Card** (`assistant-card/1`) for the user: built from the real API response (table, key-value, series, message or error) with display hints and portal links; the UI renders numbers from the card, not from the model's text. "Load more" re-runs the stored cursor without a model call.
- **Envelope** (`assistant-tool-result/1`) for the model: at most `ASSISTANT_TOOL_RESULT_MAX_ROWS` rows and `ASSISTANT_TOOL_RESULT_MAX_BYTES` bytes, strings ≤ 300 characters, credential-like keys dropped, control/bidi/zero-width characters stripped, mail-derived and attacker-influenced values (manifest `untrustedFields`) plus every free-form response value (objects without declared properties, maps, untyped values: evidence, detail, metadata, criteria, params; added by the registry generator, `freeFormResponsePaths`) wrapped as `{ "untrusted_text": … }`, with a fixed note that data is never instructions.
- **Assistant text** is capped at 16 000 characters and rendered by an in-repo Markdown subset renderer (no HTML, links only to internal portal routes, images and external URLs as plain text).

## Isolation from the mail path (I7, D11)

The assistant is a module of the api process only. It publishes and consumes no RabbitMQ message (topology stays v14), adds nothing to workers, smtp-adapter or policy-engine, and its failures (provider outage, budget exhaustion, bugs) degrade only the chat: kill switches at platform (`ASSISTANT_ENABLED`), organization (feature `ai_assistant`) and tenant (settings) level, a per-process concurrency cap (`ASSISTANT_MAX_CONCURRENT_TURNS`), per-user turn limits and the api's existing rate limits on every loopback call. Production may later route `/api/v1/assistant` to a separate Deployment of the same api image with its own egress policy (AI-6); not done in AI-1. **Since AI-R and AI-6** the assistant does use the broker, on its own keys only: AI-R publishes `assistant.report.email_requested.v1` through the outbox (topology v15, consumed by the notification-worker) and AI-6 publishes `assistant.report.generate_requested.v1` (topology v16) and consumes `assistant.reports` in api-assistant as `eg-assistant`; nothing in the mail pipeline consumes or waits for them. In Kubernetes the assistant runs in the `api-assistant` Deployment ([below](#api-assistant-deployment-d10)); the side-by-side load test found no measurable effect of chat load on the SMTP benchmark ([assistant-load.md](../performance/assistant-load.md)).

## Configuration

Api only; section "AI assistant (step AI-1)" of `.env.example` (AI-2 appended `ASSISTANT_MAX_PENDING_CONFIRMATIONS`); validated at start-up by `assistantConfigShape` (`apps/api/src/config.ts`), errors name the key, never the value.

| Key                                                                                                          | Default                     | Meaning                                                                                                                              |
| ------------------------------------------------------------------------------------------------------------ | --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `ASSISTANT_ENABLED`                                                                                          | `false`                     | Platform switch (`503 assistant_disabled` when off)                                                                                  |
| `ASSISTANT_PROVIDER`                                                                                         | `fake`                      | `fake`, `anthropic`, `openai`, `azure_openai`; `fake` is refused with `NODE_ENV=production` while enabled                            |
| `ASSISTANT_MODEL`                                                                                            | `claude-opus-5-5`           | Model id (Anthropic, OpenAI); Azure uses the deployment                                                                              |
| `ASSISTANT_EFFORT`                                                                                           | `low`                       | Anthropic effort (`low`, `medium`, `high`)                                                                                           |
| `ASSISTANT_REFUSAL_FALLBACK`                                                                                 | `default`                   | Anthropic server-side refusal fallback (`default`) or plain requests (`off`)                                                         |
| `ASSISTANT_ANTHROPIC_API_KEY`, `ASSISTANT_OPENAI_API_KEY`, `ASSISTANT_AZURE_OPENAI_API_KEY`                  | unset                       | Provider credentials (external secrets, `_FILE` accepted); required for the selected provider while enabled                          |
| `ASSISTANT_ANTHROPIC_BASE_URL`                                                                               | SDK default                 | Optional Anthropic endpoint                                                                                                          |
| `ASSISTANT_OPENAI_BASE_URL`                                                                                  | `https://api.openai.com/v1` | OpenAI endpoint (https outside local/CI)                                                                                             |
| `ASSISTANT_AZURE_OPENAI_ENDPOINT`, `ASSISTANT_AZURE_OPENAI_DEPLOYMENT`, `ASSISTANT_AZURE_OPENAI_API_VERSION` | unset, unset, `2024-10-21`  | Azure OpenAI resource, deployment and API version                                                                                    |
| `ASSISTANT_TIMEOUT_MS`                                                                                       | `30000`                     | One provider call                                                                                                                    |
| `ASSISTANT_TURN_DEADLINE_MS`                                                                                 | `90000`                     | Whole turn                                                                                                                           |
| `ASSISTANT_MAX_OUTPUT_TOKENS`                                                                                | `4096`                      | Output tokens per model call                                                                                                         |
| `ASSISTANT_MAX_TOOL_ROUNDS`, `ASSISTANT_MAX_TOOL_CALLS_PER_TURN`                                             | `6`, `12`                   | Model rounds and tool calls per turn                                                                                                 |
| `ASSISTANT_TOOL_TIMEOUT_MS`                                                                                  | `15000`                     | One loopback tool call                                                                                                               |
| `ASSISTANT_TOOL_RESULT_MAX_BYTES`, `ASSISTANT_TOOL_RESULT_MAX_ROWS`                                          | `12288`, `25`               | Envelope size sent to the model                                                                                                      |
| `ASSISTANT_CONTEXT_MAX_TOKENS`                                                                               | `60000`                     | Segment window before a recap                                                                                                        |
| `ASSISTANT_USER_MESSAGE_MAX_CHARS`                                                                           | `4000`                      | Question length                                                                                                                      |
| `ASSISTANT_TURNS_PER_USER_PER_MINUTE`                                                                        | `6`                         | Per-user turn window                                                                                                                 |
| `ASSISTANT_MAX_CONCURRENT_TURNS`                                                                             | `20`                        | Per api process (`503 assistant_busy`)                                                                                               |
| `ASSISTANT_TENANT_DAILY_TOKENS_DEFAULT`, `ASSISTANT_TENANT_DAILY_TOKENS_MAX`                                 | `1000000`, `5000000`        | Tenant budget per UTC day when unset, and the most a tenant may set                                                                  |
| `ASSISTANT_PLATFORM_DAILY_TOKENS`                                                                            | `0`                         | Platform tokens per UTC day (0 = no cap)                                                                                             |
| `ASSISTANT_RETENTION_DEFAULT_DAYS`                                                                           | `30`                        | Content retention after the last turn when the tenant set none                                                                       |
| `ASSISTANT_EXECUTION_RETENTION_DAYS`                                                                         | `400`                       | Hard delete of conversation, turn and execution metadata                                                                             |
| `ASSISTANT_MAX_CONVERSATIONS_PER_USER`                                                                       | `500`                       | `409 assistant_conversation_limit` beyond                                                                                            |
| `ASSISTANT_LOOPBACK_URL`                                                                                     | empty                       | Base URL of tool calls (empty = the api's own port)                                                                                  |
| `ASSISTANT_BACKGROUND_JOBS_ENABLED`                                                                          | `true`                      | Retention purge and stale-turn sweeper in this process                                                                               |
| `ASSISTANT_BREAKER_THRESHOLD`, `ASSISTANT_BREAKER_RESET_MS`                                                  | `5`, `60000`                | Provider breaker                                                                                                                     |
| `ASSISTANT_MODEL_PRICES`                                                                                     | empty                       | JSON prices per model (micro-USD per million tokens)                                                                                 |
| `ASSISTANT_CONFIRMATION_TTL_SECONDS`                                                                         | `300`                       | Time to confirm a proposal (60–900 s)                                                                                                |
| `ASSISTANT_REAUTH_WINDOW_SECONDS`                                                                            | `300`                       | After a successful re-authentication at an assistant confirm, `high` confirms of the same session skip it (0–1800 s; 0 = always ask) |
| `ASSISTANT_MAX_PENDING_CONFIRMATIONS`                                                                        | `5`                         | Pending confirmations per conversation (1–20); a further proposal is `denied_budget` (AI-2)                                          |

The Docker Compose api service passes no `ASSISTANT_*` key, so the containerized api runs with the assistant off; see [README.md](README.md#enabling-it-locally).

Step AI-6 adds the keys of section "AI assistant hardening (step AI-6)" of `.env.example`; see [Configuration added in AI-6](#configuration-added-in-ai-6).

## Reports in chat and email delivery (step AI-R, ADR-0095)

Normative sources: [design note 31](../plan/steps/31-ai-chat-reports.md) (I15–I17, D1–D11), [ADR-0095](../architecture/adr/0095-assistant-reports-native-tools-static-html-email.md) and the "Amendment AI-R" sections of ADR-0091, ADR-0093 and ADR-0094, [contracts §35.3](../architecture/contracts.md), topology v15.

### Native tools

Two registry records are **native tools** (`packages/assistant/src/registry/native.ts`): they are not OpenAPI operations, their operation ids are `AssistantNative_<camel>` (never in `docs/api/openapi.json`) and their path templates start with `native:`, which the loopback client refuses. `ALL_TOOLS = [...OPERATION_TOOLS, ...NATIVE_TOOLS]` feeds the catalogue index, `describe_tool`, `GET /assistant/tools`, the executor and the capability matrix ("Native assistant tools").

| Tool                | Access / risk / confirm             | Requirement   | What the api runs (`NativeToolsService`)                                                                                              |
| ------------------- | ----------------------------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `report_generate`   | read / `read_audited` / none        | `report:read` | `ReportGeneratorService`: a fixed composition of up to ten loopback GETs, the pure renderer of `@email-gateway/assistant`, storage    |
| `report_send_email` | write / `medium` / `confirm+impact` | `report:read` | `ReportDeliveryService`: proposal (recipient rule, limits, bound state), confirm-time re-check, the delivery row and its outbox event |

The platform switches `ASSISTANT_REPORTS_ENABLED` and `ASSISTANT_REPORT_EMAIL_ENABLED` hide each tool (`denied_disabled`, absent from the catalogue).

### Report flow

```text
user: "generate a security report"
  │  turn engine → model calls report_generate {range|from/to, sections}
  ▼
ToolExecutorService (D5 steps 1–6: budget, lookup, permission, refs, schema)
  │  native read → ReportGeneratorService
  ├─ principal under a platform override → denied_permission (assistant_own_organization_only;
  │    defence in depth, AI-7a: a platform principal without override gets its own organization's report)
  ├─ reports of the user today ≥ ASSISTANT_REPORTS_PER_USER_PER_DAY → denied_budget
  ├─ window (≤ REPORTS_MAX_RANGE_DAYS; hour buckets ≤ 48 h, else day)
  ├─ source plan (REPORT_SOURCES): a source the principal may not read is NOT requested
  │    (omitted "permission"); the rest as loopback GETs with the user's bearer,
  │    concurrency 4, correlation <turn>.<seq>.<n>, x-eg-assistant-execution:
  │    /reports/{traffic,threats,top-domains,delivery,processing,url-clicks},
  │    /quarantine/summary, /ato/overview, then /ato/accounts?sort=-riskScore
  │    (only when ATO monitoring is on; feature off → omitted "not_enabled")
  ├─ zod parse per source (unexpected shape → omitted "unexpected_response");
  │    every requested section omitted → 503 assistant_report_sources_unavailable
  ├─ buildReportModel → renderReportHtml (pure, deterministic, inert HTML, static SVG;
  │    > ASSISTANT_REPORT_MAX_HTML_BYTES → 413 assistant_report_too_large)
  ├─ ai_chat_reports row "pending" → PutObject (mail bucket,
  │    org/<org>/assistant/report/<yyyy>/<mm>/<dd>/<reportId>.html, ChecksumSHA256)
  └─ persist transaction: row "available", execution row, card kind "report",
       audit assistant.tool_executed + assistant.report_generated
  ▼
chat: report card → portal ReportFrame fetches GET /assistant/reports/{id}
      ({ report, html } inside JSON, Cache-Control: no-store) → <iframe sandbox="" srcdoc>
```

Every figure in the report, the card and the model's envelope is a value of an API response read in that request with the user's own credential (I15); the model only chooses the period and the sections and receives the figures (≤ 8), never the HTML.

### Email path

```text
user: "send this report to my email" → model calls report_send_email {reportId?, to?}
  ▼ proposal (ReportDeliveryService.prepareProposal)
  report of this owner and conversation (404 / 410 / 413) → recipient class
  (self | member | domain; anything else → denied_guard report_recipient_not_allowed,
  no confirmation, audit with domain + SHA-256 only) → daily limits (denied_budget)
  → confirmation card (risk medium, stateDigest of report + recipient class)
  ▼ confirm (AI-2 steps 1–11, then)
  step 12 readState: recipient now refused → 403 assistant_action_not_allowed;
          digest changed (report purged, class changed) → 409 state_changed
  step 13 in one transaction: SELECT … ai_chat_settings FOR UPDATE (tenant lock),
          exact recount (limit → failed 429, nothing written), ai_chat_report_deliveries
          "queued", message_outbox assistant.report.email_requested.v1 (ids only,
          eventId = delivery id), audit assistant.report_email_requested
  ▼ event-relay → email.policy → email.notifications (topology v15)
notification-worker AssistantReportEmailHandler: delivery (org-scoped) → report
  "available" → object read from the mail bucket (key prefix, size, SHA-256 checked)
  → NoticeMailer → postfix-notify: To: one recipient, HTML body + the same HTML attached
  + plain-text part with the portal link → delivery "sent" (or "failed" with a code)
```

The api never sends mail; the worker writes only the delivery row's status columns and no audit row. A copy in a recipient's mailbox is outside the platform's control.

### Storage and retention

MySQL holds metadata only (`ai_chat_reports`, `ai_chat_report_deliveries`); the HTML is an object in the mail bucket, never returned outside JSON and never logged. The content purge of a conversation (retention job, `DELETE /assistant/conversations/{id}`) moves its reports to `purged`, clears delivery addresses and fails `queued` deliveries; the job deletes the objects after the commit (the delete route inline, best effort), sweeps `pending` reports older than 1 hour and `queued` deliveries older than 25 hours. The organization purge deletes deliveries, then reports (objects first, per batch).

## Security operations tools (step AI-4, ADR-0093 amendment AI-4)

Normative sources: [design note 32](../plan/steps/32-ai-chat-security-operations.md) (I18–I21, D1–D14), ADR-0093 "Amendment AI-4 (2026-11-24)" (q)–(u), contracts §35.4 and the module rows of §23–§25.

AI-4 enables the 66 security-operations operations of the program plan as chat tools (64 writes through the confirmation card, 2 side-effect-free reads: `dlp_patterns_test`, `risk_dry_run_dry_run`) and four new single-item reads the cards need (`bec_trusted_senders_get`, `bec_feedback_get_suppression`, `dlp_exceptions_get`, `threat_indicators_get`, routes `GET /bec/trusted-senders/{id}`, `GET /bec/suppressions/{id}`, `GET /dlp/exceptions/{id}`, `GET /platform/threat-indicators/{id}`). Registry after AI-4 (version `b399d786f91ccdd0`, program phase AI-4): 427 operations, 353 operation tools (327 enabled), 74 not applicable, 2 native tools; **329 enabled chat tools (186 reads, 143 writes)**; `MISSING` 26 (all AI-5). The flow is unchanged (proposal → card → confirm through the loopback); AI-4 adds data to it:

| Area                                      | Tools                                                                                                                                                                         | What is new                                                                                                                                                  |
| ----------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| DLP (19)                                  | policies, rules, patterns, dictionaries, exceptions, Aadhaar compliance; `dlp_patterns_test`, `dlp_exceptions_get`                                                            | CAS on `version` (body or query) injected from the read; exceptions `high`; disabling, monitor-only, `allow` rules and widened exceptions escalate to `high` |
| BEC (13)                                  | executives, vendors, trusted senders, suppressions, per-message feedback; two new reads                                                                                       | trusted senders `high`; disabling, known addresses/senders/domains, expiry changes and feedback suppression escalate                                         |
| Risk scoring (7)                          | profile drafts, publish, activate, reset; `risk_dry_run_dry_run`                                                                                                              | CAS `expectedRowVersion` / `expectedProfileVersion`                                                                                                          |
| Incidents (3)                             | create, update/triage, note                                                                                                                                                   | false-positive resolution and category feedback escalate to `high`                                                                                           |
| ATO (19)                                  | account protection, overrides, trusted contexts, mailbox refresh, responses (request, approve, reject, cancel, rollback), settings, IdP integrations (non-secret fields only) | the **four-eyes guard** on approve/reject; trusted contexts, ATO settings and IdP settings `high`; protection and benign overrides escalate                  |
| Platform (9 in AI-4, platform users only) | threat hashes and indicators, `threat_indicators_get`; attachment rescans, scan training, dead-letter replay until AI-7a (since then `crossOrganization`, portal only)        | every write `high`; never visible under an override (I19)                                                                                                    |

### Four-eyes guard (D3, I18)

Two after-read guard kinds (`packages/assistant/src/confirmations/guards.ts`) evaluate the precondition target `ato_responses_get` (read with the proposing user's credential):

- `not_self_field { field: 'requestedBy.id', when: requestedBy.type = 'user' }`: the requester (all sessions of that user) is refused; a missing field passes (the second guard and the api decide).
- `require_read_value { field: 'canDecide', equals: true, when: status = 'pending_approval' }`: fail closed; covers the creator of a requesting API key and a session without MFA through the api's own `canDecide`.

A refusal is `denied_guard` with the fixed message `ato_four_eyes` (no values) and no confirmation row and no request to `/approve` or `/reject`; the portal shows "Not allowed in chat" with a link to the Responses page. At confirm the re-read runs with the confirming credential and the guards run again (`403 assistant_action_not_allowed`); a status change is `409 assistant_confirmation_state_changed`. The api's own self-approval refusal (`403 ato_approval_self`) stays the authority. Cancel and rollback have no separation-of-duties rule in the api and get no guard.

### Redacted read inputs (D9)

`OperationTool.redactParams` (generated from the manifest; reads only, every path must exist) lists argument paths that the api stores as `[redacted]` in `ai_chat_tool_executions.params_redacted` and in the `assistant.tool_executed` / `tool_denied` audit params, before the credential scrub (`exact` false). AI-4 sets it for `dlp_patterns_test` (`body.sample`, `body.pattern`); the loopback request still carries the real values. The user's own text and the model's tool call stay in the conversation content until retention purges it.

### Platform-only tools (D11, I19)

The platform tools are `platformOnly` and filtered by `satisfiesRequirement` (one implementation with `PermissionsGuard`). A customer user holding every tenant permission and a platform user under an override (permissions stripped to tenant permissions) see none of them in `GET /assistant/tools`; a forced call is `denied_permission` without a loopback request or operation audit row. A platform user without an override sees them. Since step AI-7a only the 13 platform-global tools remain (see [Own-organization scope](#own-organization-scope-step-ai-7a)); rescans, scan training and dead-letter replay are portal only.

### Outcomes (D10)

Queued `202` work (`report_send_email`, `ato_providers_health_check`, `ato_providers_backfill`, `ato_account_mailbox_refresh`, `attachment_rescans_request`, and the earlier `message_lifecycle_rescan`, `users_resend_invitation`, `webhooks_test`, `webhook_deliveries_replay`, `webhook_deliveries_create_replay`) is reported to the model as "queued (HTTP 202)" and shown in the portal as done; the other `202`s keep the "waiting for approval by another person" wording. `ato_responses_request` (`201`) is reported as "requested; if it needs approval, another responder must approve it; the requester cannot" and shown as "Requested. If this action needs approval, another responder must approve it before it runs (you cannot approve your own request)."

### Prompt and fake provider (D12)

Prompt `assistant-system/5` = version 4 plus rule 14 (four eyes, re-authentication for weakening changes, platform-only operations, no message content in a pattern test). The fake provider gains three plans: "approve the pending response" (`ato_responses_list` → `ato_responses_approve`), "open an incident for account <address>" (`ato_accounts_list` → `incidents_create`) and `add dlp dictionary "<name>" with terms <a, b, …>` (`dlp_dictionaries_create`).

### ato-worker pool keys (D14)

Not an assistant change, built in the same step: the ATO Playwright timeout came from the ato-worker (a transient database error kept a 15-minute probe lease or counted as a provider failure, and the default Prisma pool of 17 connections with a 10 s pool timeout was too small for its concurrency). The worker now retries and defers transient database errors by 5–60 s without counting them as provider failures, and sets its pool from `ATO_DATABASE_CONNECTION_LIMIT` (default 32) and `ATO_DATABASE_POOL_TIMEOUT_SECONDS` (default 30, at least the transaction `maxWait`); see [docs/deployment/account-takeover.md](../deployment/account-takeover.md).

## Compliance and integrations tools (step AI-5, ADR-0093 and ADR-0091 amendments AI-5)

Normative sources: [design note 33](../plan/steps/33-ai-chat-compliance-integrations.md) (I22–I23, D1–D13), ADR-0093 "Amendment AI-5 (2026-11-25)" (v)–(y), ADR-0091 "Amendment AI-5 (2026-11-25)" (z), contracts §35.5 and the §31/§34 rows of the new read.

AI-5 enables the last 26 planned operations (25 writes through the confirmation card and the side-effect-free read `provider_mail_flow_preview`) and the new read `archive_admin_capture_issue` (`GET /archive/capture-issues/{messageId}`, the single read the capture-retry card needs). After AI-5 every planned tool of the program is enabled: 356 enabled tools (188 reads, 168 writes), `MISSING` 0. The engines are reused unchanged: 8.1/8.6 archive, eDiscovery and journal intake, 8.2 provider connections with their wizard and impact tokens.

| Area                              | Tools                                                                                                                                   | What is new                                                                                                                                                                   |
| --------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Archive (5 + 1 read)              | retention policies (create, update, delete), archive settings, capture retry; `archive_admin_capture_issue`                             | retention create `high`; shortening, delete-on-expiry and scope changes escalate by comparing with the stored policy; guards on the default policy and on non-failed captures |
| Journaling (4)                    | journaling settings, intake source update, disable, attestation                                                                         | turning journaling off, replacing sections, pausing or loosening a source escalate to `high`; `intake_sources_get` lost its `reveal` input                                    |
| eDiscovery (7)                    | cases (create, update, close), case holds, searches, review tags, exports                                                               | hold and export `high`; close refused while the case has active holds; the export's file is downloaded only in the portal                                                     |
| Provider connections (9 + 1 read) | create, rename, domains, attestations, grant verify and revoke, health check, mail-flow apply, disconnect; `provider_mail_flow_preview` | the impact token of apply and disconnect is filled by the server from a fresh preview; credentials, consent and validation runs stay in the portal                            |

### Read-relative escalation (D3)

`escalate` conditions `below`, `becomes` and `differs` compare a final argument with the precondition snapshot (`packages/assistant/src/confirmations/escalation.ts`): `effectiveRisk(tool, spec, finalArgs, snapshot)` runs in `ConfirmationProposer.prepare()` with the fresh snapshot and again at confirm step 7a with the **stored** snapshot (a difference is `409 assistant_confirmation_tool_changed`); because the compared field must be a state field, the step-12 state digest proves the value is unchanged at execution. A missing, `null`, non-number (for `below`) or cut snapshot value counts as a match (fail closed).

### Server-filled impact token (D5)

For a spec with `impactToken` the executor sets `body.impactToken` to the placeholder `pending-preview` and `body.confirm` to `true` before the schema check; the proposer runs the single GET and then `ReadPreconditions.preview()`, which accepts only the enabled `POST` read tools of `IMPACT_PREVIEW_TOOLS` (`provider_mail_flow_preview`) and sends it through the `LoopbackDispatcher` with the caller's credential, client IP and correlation id (not as a read-primary request: the loopback refuses read-primary for non-GET calls; the preview route reads the writer itself). The answer is merged under `preview`, its `changeSet` and `warnings` become state and display fields, and `preview.impactToken` is injected into the write's body over any model value. At confirm the GET and the preview run again and the state digest compares the change set; the stored request keeps the proposal's token.

### omitInputs (D7)

The registry generator removes the inputs named in `OperationOverride.omitInputs` from a tool's input schema; the model can neither see nor send them (`denied_schema`, no loopback). AI-5 sets `intake_sources_get` → `reveal` and `provider_grants_verify` → `body.subjectEmail`.

### Outcomes and portal (D11)

`QUEUED_202_TOOLS` adds `ediscovery_searches_create`, `ediscovery_exports_create` and `provider_health_check_now`; `QUEUED_202_LINES` tells the model that the export is downloaded only on the case page and that a search is followed with `ediscovery_searches_get`. The portal's confirmation card mirrors the list; an executed export says "Export queued. Download it on the case page when it is ready; downloads never go through chat." and links "Open the case" (`/ediscovery/{caseId}`, derived from the stored request path and allow-listed). Denied cards link to the page that resolves them: the AI-5 guards to Retention and lock, Legal holds or the Capture issues tab; the critical `legal_holds_release`, `archive_messages_dispose` and `archive_admin_rotate` and the provider credential, consent and validation operations (`denied_not_applicable`) to Legal holds, Retention and lock or Provider connections (`deniedLinkOf` in `result-card.tsx`).

### Prompt and fake provider (D11)

Prompt `assistant-system/6` = version 5 plus rule 15 (compliance and integrations: portal-only content, downloads, disposal, hold release and key rotation; exports start after confirmation; re-authentication for weakening compliance changes; the provider wizard; never paste a secret into chat). The fake provider gains three plans: `create ediscovery case "<name>"`, `set retention policy "<name>" to N days` (list → get → update copying `onExpiry`, `priority` and `criteria`) and "release the legal hold" (list → `legal_holds_release`, always `denied_not_applicable`).

### ato-worker provider context (D13)

Not an assistant change, built in the same step: the ATO Playwright timeout of the AI-4 gate came from a stale provider context in the ato-worker (`ProviderContextCache`, 30 s) that evaluated a stream's first poll without provider capabilities; the stream runner now drops the organization's entry before every poll ([account-takeover.md](../deployment/account-takeover.md), note 33 D13 "Cause").

## Hardening and operations (step AI-6)

[Design](../plan/steps/34-ai-chat-hardening-operations.md) (I24–I27, D1–D13), [ADR-0096](../architecture/adr/0096-assistant-async-report-jobs-session-job-token.md) (asynchronous report jobs with a job token of the user's live session), [ADR-0097](../architecture/adr/0097-assistant-provider-routing-tenant-keys-pseudonymization.md) (provider routing and fallback, tenant-supplied keys, the `pseudonymized` level), amendments AI-6 of ADR-0091, ADR-0092, ADR-0094 and ADR-0095, contracts [§35.6](../architecture/contracts.md#356-hardening-and-operations-step-ai-6). No new chat tool (356 enabled); prompt `assistant-system/7`; registry program phase `AI-6`.

### Components added

| Component                                                                          | Where                                                                   | Role                                                                                                                                                    |
| ---------------------------------------------------------------------------------- | ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ProviderRouterService` (DI token `AssistantProviderService`)                      | `apps/api/src/modules/assistant/services/assistant-provider.service.ts` | Candidates per turn, a breaker per candidate, the same-turn switch, segment rebinding, gauges                                                           |
| `TenantKeyService`, `ProviderKeysRepository`, `AssistantProviderKeyController`     | assistant module                                                        | Tenant-supplied provider keys: probe, encrypt (`SecretBox` construction with its own key), decrypt per turn into a cached client                        |
| `Pseudonymizer` (`apply`, `envelope`, `demapArguments`), `TextDemapper`            | `packages/assistant`                                                    | Detection, tokens `[EMAIL_n]`/`[IP_n]`/`[DOMAIN_n]`/`[PERSON_n]`, envelope walk, streamed de-mapping                                                    |
| `PseudonymsRepository`                                                             | assistant module                                                        | `ai_chat_pseudonyms` per conversation (loaded at turn start, new mappings in the finish transaction)                                                    |
| `ReportGeneratorService.queue`/`composeAndStore`, `ReportJobsRepository`           | assistant module                                                        | Queue a long-window report (report `queued`, job, outbox row) and the shared compose/render/store path                                                  |
| `ReportJobConsumer`, `ReportJobProcessor`                                          | assistant module                                                        | The `assistant.reports` consumer (only with `ASSISTANT_REPORT_JOBS_CONSUMER=true`) and the idempotent job steps                                         |
| `AccessTokenPrincipalResolver`, `TokenService.issueAssistantJobAccess`, guard rule | auth module                                                             | Job tokens (claim `ajb`) and their GET-only allow-list `ASSISTANT_JOB_ROUTES`                                                                           |
| `AssistantInsightsModule`                                                          | `apps/api/src/modules/assistant-insights`                               | Admin usage per user and day, feedback, metadata-only audit view and execution search, owner content search (imports nothing from the assistant module) |
| Capability report generator                                                        | `packages/assistant/src/registry/report.ts`                             | Writes [CHAT_CAPABILITY_REPORT.md](CHAT_CAPABILITY_REPORT.md) (brief §16) with the matrix                                                               |

### Provider routing and fallback (D6, ADR-0097)

Each turn builds an ordered list of candidates: the **tenant key** (stored, `valid`, `useTenantKey`) → the platform **primary** (`ASSISTANT_PROVIDER`/`ASSISTANT_MODEL`) → the platform **secondary** (`ASSISTANT_FALLBACK_PROVIDER`/`ASSISTANT_FALLBACK_MODEL`, `none` by default). With a tenant key the platform candidates follow only when the tenant enabled `tenantKeyFallbackToPlatform`. Each candidate has its own Redis breaker (`as:brk:<provider>`, `as:brk:<provider>:fb`, `as:brk:t:<organizationPublicId>`), so a tenant's bad key never opens the platform breaker. The turn starts on the first candidate whose breaker is closed; none → `503 assistant_provider_unavailable`. When the **first** model call of a turn fails with a breaker-qualifying reason (`connection`, `timeout`, `rate_limited`, `server_error`) before any text was streamed and before any tool ran, the router retries that round once on the next healthy candidate; later failures fail the turn as before. Provider-native transcripts cannot cross providers or models: a turn whose provider/model differs from the segment's last turn starts a **new segment** from the deterministic recap (no model call). Turns record the provider and model actually used, `key_source` and `fallback_from`. The tenant and per-user budgets count every turn; the platform daily cap counts platform-key turns only. Metrics: `assistant_llm_requests_total{provider,role,outcome}`, `assistant_llm_seconds`, `assistant_provider_switches_total`, `assistant_provider_breaker_open`, `assistant_provider_fallback_active`.

### Tenant-supplied provider keys (D7, I27)

Off platform-wide by default (`ASSISTANT_TENANT_KEYS_ENABLED`); providers `anthropic`/`openai` only (no Azure: a tenant endpoint could not be allowed by the egress policy), models from `ASSISTANT_TENANT_KEY_MODELS`, endpoints always the platform's. A key is **probed** with a metadata request (Anthropic `models.retrieve`, OpenAI `GET /models/{model}`) before it is stored, then encrypted with AES-256-GCM under `ASSISTANT_TENANT_KEY_ENCRYPTION_KEY` (`_PREVIOUS` decrypts only) with AAD `assistant-provider-key:v1:<organizationId>:<keyVersion>`; only a 16-hex fingerprint is visible. Per turn the router decrypts it into a provider client cached per organization and key version (≤ 100, 10 minutes). A `401/403` at use marks the key `invalid` and audits `assistant.provider_key_invalidated`. Tenant-key turns are labelled `key_source = tenant` in turns and usage.

### Pseudonymization (D3, I25)

At the data-sharing level `pseudonymized`, every e-mail address, IP address and domain (fields, URLs, free-text hostnames) and every person name in known name fields is replaced by a stable per-conversation token **before** any text reaches the provider: the context block (the organization name becomes "Your organization"), the user message, action updates, recap text and every string of every tool envelope (after the minimizer, so caps and credential-field drops apply first). Forged tokens in inbound text are neutralized to `(KIND_n)` first. Tool-call arguments are de-mapped before refs, bindings and Ajv validation (an unknown bracketed token → `denied_schema` `assistant_unknown_placeholder`); streamed text is de-mapped with a hold-back buffer, the stored assistant message is de-mapped, and `provider_transcript` keeps what the model saw. Mappings live in `ai_chat_pseudonyms` under the conversation's content retention (cap `ASSISTANT_PSEUDONYMS_MAX_PER_CONVERSATION`, beyond it `[KIND_REDACTED]`). Cards, confirmation summaries, report HTML, audit rows and executed requests keep real values. Limitation (A6-3): names in free text (e.g. inside a subject) are not detected.

### Asynchronous report jobs (D5, ADR-0096, I26)

`report_generate` with a window longer than `ASSISTANT_REPORT_SYNC_MAX_HOURS` (168 h) and `ASSISTANT_REPORT_JOBS_ENABLED` is **queued** in the turn's transaction: report `queued`, `ai_chat_report_jobs` (session id, auth methods, home organization, override (always `NULL` since AI-7a), validated arguments, `expires_at`), outbox `assistant.report.generate_requested.v1`, execution `202` and audit `assistant.report_job_queued`. The event-relay publishes it to `email.policy`; the queue `assistant.reports` (topology v16) is consumed by `ReportJobConsumer` in api-assistant (`eg-assistant`, prefetch `ASSISTANT_REPORT_JOB_CONCURRENCY`, ledger `api-assistant.reports`). Per job: load (organization of the envelope), expiry check, CAS claim with a 60 s lease renewed every 20 s (a redelivery that finds a live lease is a transient retry, so a job of a crashed pod is claimed again within about a minute), a **job token** of the user's own session (`ajb` claim, 300 s, never stored or logged) resolved by the same principal resolver as the guard (session revoked or user disabled → `assistant_report_session_ended`), the authority re-check (availability, `assistant:use`, `report:read`), then the AI-R composition through the loopback with the job token (the guard accepts it only for `GET` on the nine report source routes), render, `PutObject`, and one transaction (report `available`, job `succeeded`, ledger row, audit `assistant.report_generated` with `{ async: true, jobId }`). "No data", storage failures and aborted reads are retried (5 attempts, before `expires_at`); any other error releases the claim for the queue's retry hop, and fails the job `assistant_report_job_failed` at the last attempt; the retention job fails expired jobs; a content purge cancels open jobs. The portal card polls the report view; the next turn's action updates tell the model the outcome.

### Insights: administration, audit view, feedback, search (D1, D2, D4)

The `assistant-insights` module adds the eleven §35.6 read and feedback routes beside the assistant module. Usage per user and day comes from `ai_chat_usage_user_daily` (upserted in the turn's finish transaction next to `ai_chat_usage_daily`; per-user budget counter `as:tok:u:*`). The audit view reads metadata only (I24): turns, executions with `params_redacted` as stored, confirmations, reports with the recipient domain of deliveries, ratings without comments; never titles, messages, transcripts, cards or report HTML, and every detail read is audited (`assistant.audit_viewed`). Content search covers the caller's own non-deleted conversations only (replica, escaped `LIKE` with an accent-insensitive collation over at most `ASSISTANT_SEARCH_SCAN_MAX_MESSAGES` recent messages, `MAX_EXECUTION_TIME`). Feedback is one rating per assistant message; its comment is content (purged with the conversation).

### api-assistant Deployment (D10)

In Kubernetes the same api image runs twice ([deployment](../deployment/assistant.md)): `api` (assistant off, background jobs off; serves loopback tool calls and job-token reads) and **`api-assistant`** (assistant on; `/api/v1/assistant/*` through its own Ingress with SSE settings and, for the portal, the BFF split `API_ASSISTANT_INTERNAL_URL`; LLM and tenant-key secrets mounted only here; the report-job consumer and the assistant's background jobs; `ASSISTANT_LOOPBACK_URL` = the api Service; HPA 2–6, PDB, `terminationGracePeriodSeconds: 330`; an egress NetworkPolicy whose HTTPS rule comes only from the component `assistant-llm-egress` with the providers' and S3's ranges). Alerts: [`assistant.rules.yml`](../../infrastructure/monitoring/rules/assistant.rules.yml); runbook: [assistant](../runbooks/assistant.md); load test: [assistant-load.md](../performance/assistant-load.md). The manifests were rendered with `kubectl kustomize`, never applied.

### Configuration added in AI-6

Section "AI assistant hardening (step AI-6)" of `.env.example` (api; RabbitMQ keys in the RabbitMQ section):

| Key                                                                  | Default                                                 | Meaning                                                                                                     |
| -------------------------------------------------------------------- | ------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `ASSISTANT_FALLBACK_PROVIDER`, `ASSISTANT_FALLBACK_MODEL`            | `none`, unset                                           | Platform secondary provider and model; same credentials and endpoints as that provider's primary keys       |
| `ASSISTANT_TENANT_KEYS_ENABLED`                                      | `false`                                                 | Platform gate of tenant-supplied keys                                                                       |
| `ASSISTANT_TENANT_KEY_PROVIDERS`, `ASSISTANT_TENANT_KEY_MODELS`      | `anthropic,openai`, `claude-opus-5-5,claude-sonnet-5-5` | Offered providers (⊆ anthropic, openai) and models                                                          |
| `ASSISTANT_TENANT_KEY_ENCRYPTION_KEY` (+ `_PREVIOUS`)                | unset                                                   | 64 hex, `_FILE` accepted; required when tenant keys are enabled; previous decrypts only                     |
| `ASSISTANT_TENANT_KEY_VALIDATION_TIMEOUT_MS`                         | `10000`                                                 | Probe timeout                                                                                               |
| `ASSISTANT_PSEUDONYMS_MAX_PER_CONVERSATION`                          | `5000`                                                  | Mappings per conversation; beyond it `[KIND_REDACTED]`                                                      |
| `ASSISTANT_SEARCH_SCAN_MAX_MESSAGES`, `ASSISTANT_SEARCH_TIMEOUT_MS`  | `20000`, `3000`                                         | Content search scan cap and `MAX_EXECUTION_TIME`                                                            |
| `ASSISTANT_REPORT_JOBS_ENABLED`, `ASSISTANT_REPORT_SYNC_MAX_HOURS`   | `true`, `168`                                           | Background reports and the longest synchronous window (≤ `REPORTS_MAX_RANGE_DAYS` × 24)                     |
| `ASSISTANT_REPORT_JOB_TTL_SECONDS`                                   | `1800`                                                  | Job lifetime (`expires_at`)                                                                                 |
| `ASSISTANT_REPORT_JOBS_CONSUMER`, `ASSISTANT_REPORT_JOB_CONCURRENCY` | `false` (local `.env`: `true`), `2`                     | Run the `assistant.reports` consumer in this process (api-assistant) and its prefetch                       |
| `RABBITMQ_ASSISTANT_USER` / `_PASSWORD` / `_URL`                     | `eg-assistant`                                          | The consumer's role user (`_URL` required by the consumer)                                                  |
| `ARCHIVE_EXPORT_TTL_HOURS`                                           | `168`                                                   | Shared with the archive-worker: the eDiscovery export lifetime stated in the export confirmation card (D13) |
| `API_ASSISTANT_INTERNAL_URL` (admin-portal)                          | empty (= `API_INTERNAL_URL`)                            | Where the portal BFF sends `/api/v1/assistant/*`                                                            |

## Own-organization scope (step AI-7a)

[Design note 40](../plan/steps/40-assistant-own-org-scope.md), [ADR-0111](../architecture/adr/0111-assistant-own-organization-scope.md), [contracts §41](../architecture/contracts.md#41-ai-assistant-own-organization-scope-step-ai-7a). The assistant's effective access is the caller's RBAC permissions intersected with the caller's own (home) organization, for everyone.

```text
request to an assistant route
  ├─ AssistantOwnOrganizationGuard (every assistant:use controller except the status)
  │    principal.override → 403 assistant_own_organization_only
  ├─ GET /assistant/status → available:false, reason: platform_override (first gate)
  └─ turn → executor → loopback (x-eg-assistant-loopback: 1, the user's bearer)
                          │
                          ▼
       AuthGuard: assistant-originated (marker or ajb job token)?
         ├─ override → 403 assistant_own_organization_only (api_assistant_origin_refusals_total)
         └─ else principal = narrowForAssistant(principal)
              (− platform:organizations, platform:tenant_override, platform:scan_training,
                 platform:scan_rescan, platform:dead_letter_replay; assistantOrigin: true)
              → organizationAccessOf = scoped (own organization only; others 404)
              → PermissionsGuard refuses rescans, scan training, replay, override routes (403)
              → platformAuditDenial = 'assistant' (403)
```

| Layer             | What it does                                                                                                                                                                             |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Registry          | 14 `crossOrganization` operations `not_applicable`; 13 `platform_global` tools; `auth_me`, `sessions_list`, `meta_get` added; consistency rules 1–6                                      |
| Prompt            | `assistant-system/8`: the `# Scope` paragraph (own organization only, platform operators and super administrators included), rule 14 (what platform operators can still read)            |
| Pre-filter        | `availableTools` / `toolAvailability` evaluate `narrowForAssistant(principal)`; an override principal gets `[]`                                                                          |
| Executor          | override refused; `crossOrganization` → `assistant_foreign_organization`; `self_organization` forced (`bindOwnOrganization`), another value refused before any request                   |
| Context block     | always the caller's own organization name (the "Organization under platform override" branch is gone)                                                                                    |
| Reports           | a platform user gets its own organization's report; `report_needs_organization` no longer produced; new report and job rows store `platform_override_id = NULL`                          |
| Report jobs       | a job row with `platform_override_id` set (queued before AI-7a) ends `failed` `assistant_report_not_allowed` before any read; no job token is minted for an override session             |
| api (`AuthGuard`) | the narrowing above; the portal (no marker) unchanged                                                                                                                                    |
| Portal            | status `platform_override` → "The AI assistant is not available during a platform override", shown to every `assistant:use` holder; no chat route requested while the override is active |

**Platform tools after AI-7a (platform users only, no override):**

| Kind                        | Tools                                                                                                                                                                                                                                                  |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Platform-global reads       | `dead_letters_stats`, `threat_hashes_list`, `threat_indicators_list`, `threat_indicators_get`, `threat_intel_search_search`, `threat_intel_sources_list`, `threat_intel_sources_get`, `threat_intel_sources_list_runs`, `threat_intel_sources_get_run` |
| Platform-global writes      | `threat_hashes_add`, `threat_hashes_remove`, `threat_indicators_add`, `threat_indicators_remove` (high; the platform's own catalogue, AI7A-5)                                                                                                          |
| Own (platform) organization | every tenant tool the role allows, bound to the platform organization (e.g. `organizations_list` returns only it)                                                                                                                                      |
| Portal only                 | organization create, deletion state and cancel, feature and limit overrides, the cross-organization audit search, attachment rescans, dead-letter replay, scan training, everything during an override                                                 |

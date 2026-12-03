# ADR-0116: `ESCALATE` policy action and `email_threat` security incidents in the shared incident model

**Status:** Proposed (2026-12-03, step ATP-4). Design: [docs/plan/steps/44-atp-score-response-incidents.md](../../plan/steps/44-atp-score-response-incidents.md) A5, A6, A9, A10, §7. Contracts §45. **Extends** [ADR-0045](0045-policy-action-semantics.md) (a tenth action; the existing rows stay in force) and [ADR-0075](0075-security-incident-model-shared-ato-atp.md) (appends a category, subject type and origin as that ADR planned). Product-owner decisions D14, D15 (2026-11-16); D5 retention pending (design §7).

**Context.** Brief §15 asks for escalation to security operations; the DSL has no escalation action and no incident object exists for mail threats. Step 8.4 built one incident model (`security_incidents`, events, links, `IncidentStore`, category registry, generic api routes, portal pages, webhooks) for ATO and declared it shared with ATP (D15).

**Decision.**

1. **`ESCALATE`** is a non-terminal action (params: optional severity), merged to one message-level request (highest explicit severity, else the ATP severity). The policy-engine executes it in the evaluation transaction by opening or linking the message's active `email_threat` incident (one active incident per message; re-evaluation links and only raises severity). It never relaxes a decision and is allowed wherever `ALERT` is.
2. **Category `email_threat`**, subject type `message` (`subject_ref_time` = `received_at`), origin `policy` appended to the shared vocabularies; handler in `@email-gateway/security-incidents`; permissions `threat_incidents:read` / `threat_incidents:manage`; detail and reports bounded and content-free. Manual incidents through the generic `POST /incidents`.
3. **Escalation channels (D14):** the existing `security.incident.*` webhooks, the incident pages, and a new alert e-mail kind `security_incident` for every non-ATO category. No ticketing integrations.
4. **Retention:** closed `email_threat` incidents purged after a configurable period (proposed 730 days, pending D5), skipped while the organization has an active legal hold.

**Consequences.** SOC teams get one incident list for ATO and ATP; tenant policies decide what becomes an incident (no automatic flood). API-mode copies escalate only when a message row exists in the transaction.

**Alternatives considered.** A second ATP incident model (D15); automatic incidents for every critical message; ticketing integrations (D14); implementing escalation as an `ALERT` parameter (mixes notification with case management).

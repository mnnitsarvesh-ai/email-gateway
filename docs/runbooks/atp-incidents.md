# Runbook: advanced threat protection incidents (step ATP-4)

Design: [note 44](../plan/steps/44-atp-score-response-incidents.md) (A5, A6, A9, A10), [ADR-0116](../architecture/adr/0116-escalate-action-and-email-threat-incidents.md), [contracts §45.6](../architecture/contracts.md). Incidents of category `email_threat` share the incident model of account takeover ([account-takeover.md](account-takeover.md)).

## Where they come from

- **Policy `ESCALATE`** (origin `policy`): the policy-engine opens the message's incident in the evaluation transaction, or links the evaluation to the active one and raises its severity only upward. Metric `policy_escalations_total{result="opened"|"linked"}`. No incident without a tenant rule (no rule → nothing to check); the recommended rule is DSL example 13 (`atp.severity gte high`).
- **Manual** (origin `manual`): `POST /incidents` with `{ category: "email_threat", subject: { type: "message", id } }` or the portal's "New incident". One active incident per message (`409 incident_active`).
- **API-mode copies**: the mailbox-worker's detect evaluation executes `ESCALATE` the same way in the copies role's ledger transaction (`escalateCopyRound`; the copy has an `email_messages` row). A manual replay reuses the stored detect row and opens or links nothing. `policy_escalations_total` counts the policy-engine only.

## Triage

`/incidents?category=email_threat`; the detail shows the ATP score and severity, the top risk contributions with confidence and links to Email Details. Needs `threat_incidents:read` (read) / `threat_incidents:manage` (triage); `ato:read` alone never shows these incidents. Views, events, webhooks and alert e-mails carry ids, codes and enums only (no subject, address or attachment name).

## Alerts

Kind `security_incident` (not for `account_takeover`): requested by the webhook-worker on `security.incident.created.v1`, sent by the notification-worker to holders of `threat_incidents:manage`, under the organization's `alerts.threatDetected` settings (enabled, minimum severity, throttle; suppressed incidents are counted in the next alert). Users opt out under Settings → Your notifications. A missing or ATO incident dead-letters the request (`incident_not_found`).

## Retention (D5, approved 2026-12-03)

The policy-engine's leader-locked job (`GET_LOCK('eg:policy-atp-incident-retention')`) deletes closed (`resolved`, `false_positive`) `email_threat` incidents with their events and links `POLICY_ATP_INCIDENT_RETENTION_DAYS` (default 730, 30–3650) after `resolved_at`, every `POLICY_ATP_INCIDENT_RETENTION_INTERVAL_MS` (default 1 h), at most 20 × 500 per pass. Organizations with an **active legal hold** are skipped entirely (fail-safe). Active incidents are never purged.

- Metric `policy_atp_incident_retention_total{result="deleted"|"ok"|"skipped_not_leader"|"error"}`: `error` repeating → check the policy-engine logs and the writer; `skipped_not_leader` on all replicas for long → a stale lock connection (restart the holder).
- To keep incidents longer, raise the period (restart the policy-engine); deleted incidents cannot be restored (their audit rows remain).
- The ATO purge (`ATO_RETENTION_INCIDENT_DAYS`) is separate and does not yet skip legal holds (follow-up).

/**
 * Partition retention registry (docs/plan/steps/01-database.md D3, ADR-0014 §3).
 *
 * This is the reviewed source of truth for which tables the maintenance job manages, how
 * they are partitioned and when their partitions are dropped. Changing a retention value is a
 * product decision: update D3, docs/database/partitioning.md and docs/database/retention.md
 * together with this file.
 */

export type PartitionGranularity = 'month' | 'day';

/**
 * A drop guard is checked per partition before it is dropped. When it fails, the drop of that
 * partition is skipped, an error is logged and the run exits non-zero.
 */
export type PartitionDropGuard = {
  /** Skip the drop while any row in the partition has `<column> IS NULL`. */
  kind: 'no-null-rows';
  column: string;
  description: string;
};

export interface PartitionSpec {
  table: string;
  /** RANGE COLUMNS partitioning column (DATETIME(3)). */
  column: string;
  granularity: PartitionGranularity;
  /**
   * Platform retention in units of `granularity` (months or days). `null` means the job never
   * drops partitions of this table.
   */
  retention: number | null;
  /** False for tables whose partitions are never dropped automatically. */
  drop: boolean;
  guard?: PartitionDropGuard;
  /** Retention tier, for documentation and logs. */
  tier: 'core' | 'detail' | 'compliance' | 'operational';
}

const monthly = (
  table: string,
  column: string,
  retention: number | null,
  tier: PartitionSpec['tier'],
): PartitionSpec => ({
  table,
  column,
  granularity: 'month',
  retention,
  drop: retention !== null,
  tier,
});

/**
 * The 45 partitioned tables: the 16 of D3, the two delivery tables of step 2.3 (§3), the parse
 * stage table of step 3.1 (§3), the authentication results table of step 4.1 (§3), the
 * per-attachment results and sandbox submissions of step 4.2 (§3), the five URL tables of
 * step 4.3 (§3), the BEC results table of step 4.4 (§3), the two DLP tables of step 4.5 (§3),
 * the risk scores table of step 5.1 (§3), the webhook events and delivery attempts of
 * step 6.2 (§3), the archive capture intents and disposal log of step 8.1 (§3), the four
 * account takeover tables of step 8.4 (§3.3, D22), the journal intake messages and archive
 * record sources of step 8.6 (§3.2), the API-mode message copies of step API-1 (§3.2) and the
 * fingerprints and campaign members of step ATP-5 (§3).
 */
export const PARTITION_REGISTRY: readonly PartitionSpec[] = Object.freeze([
  monthly('email_messages', 'received_at', 6, 'core'),
  monthly('email_recipients', 'received_at', 6, 'core'),
  monthly('email_attachments', 'received_at', 6, 'core'),
  monthly('email_scans', 'received_at', 6, 'core'),
  monthly('email_deliveries', 'received_at', 6, 'core'),
  monthly('email_headers', 'received_at', 3, 'detail'),
  monthly('email_events', 'received_at', 3, 'detail'),
  monthly('email_message_status_history', 'received_at', 3, 'detail'),
  monthly('scan_engine_results', 'received_at', 3, 'detail'),
  // Step 5.2 (docs/plan/steps/16-policy-engine.md §3, P16): the policy decision record lives as
  // long as the scan round it decided (6 months, core; was 3 months, detail).
  monthly('policy_execution_logs', 'received_at', 6, 'core'),
  monthly('delivery_attempts', 'received_at', 3, 'detail'),
  // Step 2.3 (docs/plan/steps/05-routing.md §3): reinjection groups live as long as the
  // deliveries they carry; the status audit trail is detail data.
  monthly('delivery_reinjections', 'received_at', 6, 'core'),
  monthly('delivery_status_events', 'received_at', 3, 'detail'),
  // Step 3.1 (docs/plan/steps/06-mime-ingestion.md §3): the parse stage record lives as long
  // as the message and its attachments.
  monthly('email_message_parses', 'received_at', 6, 'core'),
  // Step 4.1 (docs/plan/steps/09-rspamd.md §3): SPF/DKIM/DMARC/ARC results of a scan round live
  // as long as the scan rounds (email_scans) they belong to.
  monthly('email_auth_results', 'received_at', 6, 'core'),
  // Step 4.2 (docs/plan/steps/10-attachment-scanning.md §3, A11, A18): per-attachment results of
  // a scan round and the sandbox submissions it made live as long as the scan rounds.
  monthly('attachment_scan_results', 'received_at', 6, 'core'),
  monthly('sandbox_submissions', 'received_at', 6, 'core'),
  // Step 4.3 (docs/plan/steps/11-url-protection.md §3): the URLs of a message, their per-round
  // results, the rewritten copies and the dynamic inspections live as long as the message. The
  // retention of message_urls (6 months) exceeds the maximum click-token expiry (90 days, U12).
  monthly('message_urls', 'received_at', 6, 'core'),
  monthly('url_scan_results', 'received_at', 6, 'core'),
  monthly('url_rewrites', 'received_at', 6, 'core'),
  monthly('url_dynamic_inspections', 'received_at', 6, 'core'),
  // Step ATP-2 (docs/plan/steps/42-atp-qr-code-phishing.md §3.1, QR10): decoded QR symbols and
  // incomplete images of a url round live as long as the URL results of the round.
  monthly('qr_code_findings', 'received_at', 6, 'core'),
  // Clicks are partitioned by the click instant (a click can come months after the message).
  monthly('url_click_events', 'clicked_at', 6, 'core'),
  // Step 4.4 (docs/plan/steps/12-phishing-bec.md §3, B14): the BEC result of a scan round lives
  // as long as the scan rounds (email_scans). The non-partitioned BEC tenant tables are swept
  // by row (bec_contact_history: per tenant retention; bec_feedback: 24 months, retention.md).
  monthly('bec_scan_results', 'received_at', 6, 'core'),
  // Step 4.5 (docs/plan/steps/13-dlp.md §3, D16, D19): the DLP result of a scan round lives as
  // long as the scan rounds. The evidence metadata rows are kept one month longer (7): each
  // evidence is crypto-shredded by the email-worker sweeper at its tenant retention (≤ 180 days),
  // so a dropped partition only ever holds already-purged rows. The non-partitioned DLP tenant
  // tables are configuration (deleted with the organization).
  monthly('dlp_scan_results', 'received_at', 6, 'core'),
  monthly('dlp_evidence', 'received_at', 7, 'core'),
  // Step 5.1 (docs/plan/steps/15-risk-scoring.md §3, R14): the risk scores of a scan round
  // (revision 0 and the sandbox revision 1) live as long as the scan rounds (email_scans).
  monthly('message_risk_scores', 'received_at', 6, 'core'),
  // Step ATP-5 (docs/plan/steps/45-atp-campaign-correlation.md §3, C10; ADR-0117): the
  // content-free fingerprints of an inbound round and the campaign membership snapshots live as
  // long as the scan rounds (6 months, core). Campaigns themselves are not partitioned (purged
  // row by row 365 days after their last member by the policy-engine `campaigns` role).
  monthly('message_fingerprints', 'received_at', 6, 'core'),
  monthly('campaign_members', 'received_at', 6, 'core'),
  // Legal hold and per-tenant archive retention are row-level (step 8.1): the archive-worker's
  // lifecycle role disposes of records one by one (docs/plan/steps/23-journaling-archiving.md
  // A13, A14); partitions are never dropped.
  monthly('email_archives', 'received_at', null, 'compliance'),
  // Step 8.1 (docs/plan/steps/23-journaling-archiving.md §3, A2): capture intents are the
  // capture scheduler's work queue. An intent is resolved within ARCHIVE_INTENT_MAX_AGE_DAYS
  // (≤ 30) of its message's receipt, or — a message waiting in quarantine — within
  // QUARANTINE_WAIT_MAX_DAYS (100, @email-gateway/archive), so 4 months (operational) only ever
  // drops resolved rows.
  monthly('archive_capture_intents', 'received_at', 4, 'operational'),
  // Step 8.1 (A14, A21): the per-record disposal log is the compliance trail of every deletion
  // of archived mail (append-only); partitioned by the disposal request instant, never dropped.
  monthly('archive_disposals', 'requested_at', null, 'compliance'),
  // Step 8.6 (docs/plan/steps/27-journal-intake-and-archive-split.md §3.2, D3): the journal
  // envelope and proof of an intake message live as long as the message (6 months, core). The
  // archive keeps its own copy of what it needs (journal object), so dropping them never loses
  // archived facts.
  monthly('journal_intake_messages', 'received_at', 6, 'core'),
  // Step 8.6 (§3.2, D7, ADR-0088): the merged copies of an archive record are compliance data,
  // partitioned by the record's received_at and never dropped (deleted row by row with the
  // record's disposal, like email_archives).
  monthly('archive_record_sources', 'archive_received_at', null, 'compliance'),
  // Step API-1 (docs/plan/steps/35-api-mode-protection.md §3.2, D7, ADR-0100): the per-mailbox
  // copy records (verdict, lag, hybrid link) live as long as the copy registry messages they
  // reference (6 months, core). Nothing references them, so the registry purge keeps nothing
  // extra for them.
  monthly('api_message_copies', 'received_at', 6, 'core'),
  monthly('bounce_events', 'occurred_at', 6, 'core'),
  // Compliance: export and drop are a later manual or ops decision.
  monthly('audit_logs', 'created_at', null, 'compliance'),
  monthly('webhook_deliveries', 'event_occurred_at', 2, 'operational'),
  // Step 6.2 (docs/plan/steps/19-webhooks-notifications.md §3, W13): the stored public events and
  // the delivery attempts live as long as the deliveries that reference them (2 months,
  // operational). Events are partitioned by the source event's `occurredAt` (deterministic across
  // redeliveries), attempts by the attempt instant.
  monthly('webhook_events', 'occurred_at', 2, 'operational'),
  monthly('webhook_delivery_attempts', 'attempted_at', 2, 'operational'),
  // Step 8.4 (docs/plan/steps/24-account-takeover-core.md §3.3, D22): enriched authentication
  // events are detail (3 months; login_audit_logs stays the 365-day system of record), the daily
  // per-account aggregates feed the baselines (6 months), and signals and score history are kept
  // 13 months so incidents of the last year keep their evidence.
  monthly('ato_auth_events', 'occurred_at', 3, 'detail'),
  monthly('ato_account_activity_daily', 'day_start', 6, 'core'),
  monthly('ato_risk_signals', 'detected_at', 13, 'core'),
  monthly('ato_risk_scores', 'computed_at', 13, 'core'),
  {
    table: 'message_outbox',
    column: 'created_at',
    granularity: 'day',
    retention: 7,
    drop: true,
    guard: {
      kind: 'no-null-rows',
      column: 'published_at',
      description: 'no unpublished rows',
    },
    tier: 'operational',
  },
]);

export interface RetentionPurgeConfig {
  idempotencyDays: number;
  apiIdempotencyGraceDays: number;
  batchSize: number;
  maxBatches: number;
  sleepMs: number;
}

/** Retention purges that are batched DML rather than partition drops (D3.4). */
export const RETENTION_PURGES: Readonly<RetentionPurgeConfig> = Object.freeze({
  /**
   * `message_idempotency` rows processed, and `message_consumer_progress` rows updated, more than
   * this many days ago are deleted.
   */
  idempotencyDays: 30,
  /**
   * `api_idempotency_keys` rows (the api's Idempotency-Key store, step 3.3 L11) expired more
   * than this many days ago are deleted. The api already ignores expired rows; the grace keeps a
   * just-expired record available for support while it is replaced.
   */
  apiIdempotencyGraceDays: 1,
  batchSize: 5000,
  /** Safety cap per purge per run (batchSize × maxBatches rows at most). */
  maxBatches: 200,
  /** Pause between batches so replicas and the purge thread keep up. */
  sleepMs: 50,
});

const IDENTIFIER = /^[a-z][a-z0-9_]{0,63}$/;

/** Throws unless every identifier in the spec is a plain lower-case SQL identifier. */
export function assertValidSpec(spec: PartitionSpec): void {
  for (const value of [spec.table, spec.column, spec.guard?.column]) {
    if (value !== undefined && !IDENTIFIER.test(value)) {
      throw new Error(`Invalid identifier in partition spec: ${JSON.stringify(value)}`);
    }
  }
  if (spec.retention !== null && (!Number.isInteger(spec.retention) || spec.retention < 1)) {
    throw new Error(`Invalid retention for ${spec.table}: ${spec.retention}`);
  }
}

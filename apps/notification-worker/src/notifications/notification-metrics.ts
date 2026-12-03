import { type Counter, type Histogram, type MetricsService } from '@email-gateway/common';

export type NoticeKind = 'policy_alert' | 'sender_non_delivery';
/** `sent`, `no_recipients`, `disabled` (no relay configured), `failed` (P24). */
export type NoticeResult = 'sent' | 'no_recipients' | 'disabled' | 'failed';

/** Results of a security alert (step 6.2 N3, N4): `disabled` = kind off or no relay. */
export type AlertResult = 'sent' | 'no_recipients' | 'disabled' | 'failed';
/**
 * Why a recipient or an alert was left out at send time (step 6.2 N4): `opt_out` (a user's
 * preference), `disabled` (the tenant switched the kind off, or raised `minSeverity`, after the
 * request), `invalid_contact` (`organization_settings.notification_email` is not an address).
 */
export type AlertSuppressionReason = 'opt_out' | 'disabled' | 'invalid_contact';

/**
 * The notification-worker's series (step 5.2 P24): `notification_policy_messages_total{kind,
 * result}` and `notification_send_duration_seconds`; step 5.3 Q20 adds
 * `notification_quarantine_messages_total{kind,result}`; step 6.2 N4 adds
 * `notification_alert_messages_total{kind,result}` and
 * `notification_alerts_suppressed_total{kind,reason}`; step 8.4 D16 adds
 * `notification_ato_messages_total{kind,audience,result}`; step AI-R D8 adds
 * `notification_assistant_report_emails_total{result}`; step API-3 C12 adds
 * `notification_report_feedback_messages_total{kind,result}`; step API-4 adds the alert kinds
 * `dlp_detected`, `api_mode_detect_only_ended` and (step ATP-4) `security_incident` to the `kind`
 * label values. Bounded labels;
 * never a tenant or address.
 */
export class NotificationMetrics {
  readonly messages: Counter<'kind' | 'result'>;
  readonly quarantineMessages: Counter<'kind' | 'result'>;
  readonly alertMessages: Counter<'kind' | 'result'>;
  readonly alertsSuppressed: Counter<'kind' | 'reason'>;
  readonly atoMessages: Counter<'kind' | 'audience' | 'result'>;
  readonly assistantReportEmails: Counter<'result'>;
  readonly reportFeedback: Counter<'kind' | 'result'>;
  readonly sendDuration: Histogram<'kind'>;

  constructor(metrics: MetricsService) {
    this.messages = metrics.counter(
      'notification_policy_messages_total',
      'Policy notification events handled, by kind (policy_alert, sender_non_delivery; policy_alert includes the step API-4 detect variant of API-mode copies) and result (sent, no_recipients, disabled, failed)',
      ['kind', 'result'],
    );
    this.quarantineMessages = metrics.counter(
      'notification_quarantine_messages_total',
      'Quarantine notification events handled (step 5.3 Q20), by kind (user_digest, approval_requested, approval_decided, release_blocked, admin_alert, sender_rejected) and result (sent, no_recipients, no_entries, not_applicable, disabled, failed)',
      ['kind', 'result'],
    );
    this.alertMessages = metrics.counter(
      'notification_alert_messages_total',
      'Security alert events handled (step 6.2 N4), by kind (threat_detected, domain_dns_failed, webhook_disabled, integration_unhealthy, journal_intake_silent, api_mode_unhealthy, api_mode_purge_approval, api_mode_report_received, dlp_detected, api_mode_detect_only_ended, security_incident) and result (sent, no_recipients, disabled, failed)',
      ['kind', 'result'],
    );
    this.alertsSuppressed = metrics.counter(
      'notification_alerts_suppressed_total',
      'Recipients or alerts left out at send time (step 6.2 N4), by kind (alert kinds, policy_alert, quarantine_admin_alert, quarantine_approval_requested) and reason (opt_out, disabled, invalid_contact)',
      ['kind', 'reason'],
    );
    this.atoMessages = metrics.counter(
      'notification_ato_messages_total',
      'Account takeover notices handled (step 8.4 D16), by kind (incident_alert, approval_requested, response_failed, digest), audience (tenant, soc, platform_soc) and result (sent, no_recipients, disabled, not_applicable, failed)',
      ['kind', 'audience', 'result'],
    );
    this.assistantReportEmails = metrics.counter(
      'notification_assistant_report_emails_total',
      'Assistant report email events handled (step AI-R D8), by result (sent, failed, not_applicable, skipped)',
      ['result'],
    );
    this.reportFeedback = metrics.counter(
      'notification_report_feedback_messages_total',
      'Reporter feedback events handled (step API-3 C12), by kind (report_feedback_received, report_feedback_resolved) and result (sent, duplicate, report_missing, rejected, no_verdict, external_reporter, reporter_unresolved, disabled, failed)',
      ['kind', 'result'],
    );
    this.sendDuration = metrics.histogram(
      'notification_send_duration_seconds',
      'Duration of one SMTP submission of a policy, quarantine, security alert, ATO notice, assistant report email or reporter feedback to the relay, by kind',
      ['kind'],
      [0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20],
    );
  }
}

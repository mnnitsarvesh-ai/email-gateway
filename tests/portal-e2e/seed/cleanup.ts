/**
 * Removes every row and object of the previous run (organizations whose slug starts with
 * `e2e-portal-`, and the platform users of the run, `@e2e-portal.test`). Follows the cleanup
 * order of the api integration helpers (apps/api/integration/support: the quarantine purge order
 * of QuarantineTenantDataRepository, then the message graph of lifecycle.ts / messages-data.ts,
 * then Fixtures.cleanup; step 7.2 adds `saved_views` before the users); partitioned tables
 * are deleted with a predicate on their partition column as well (pruning), S3 objects by key
 * under `org/<organizationId>/`. `audit_logs` stays (append-only by policy, as in the
 * integration suites). Table names come from the fixed lists below, never from input.
 */
import { DeleteObjectsCommand, ListObjectsV2Command } from '@aws-sdk/client-s3';
import { PLATFORM_ORGANIZATION_SLUG, Prisma, type PrismaClient } from '@email-gateway/database';
import { ARCHIVE_TABLES, cleanupArchiveStores } from './archive';
import { ATO_PARTITION_COLUMNS, ATO_TABLES } from './ato';
import { mailBucket } from './db';
import { LATE_MESSAGE_AGE_DAYS } from './plan';
import { cleanupThreatIntel } from './threat-intel';

export const ORG_SLUG_PREFIX = 'e2e-portal-';
export const PLATFORM_EMAIL_SUFFIX = '@e2e-portal.test';

/** Partitioned tables and their partition column (docs/database/partitioning.md). */
const PARTITION_COLUMN: Record<string, string> = {
  archive_capture_intents: 'received_at',
  api_message_copies: 'received_at',
  // Step 8.6: journal intake messages and merged copies.
  archive_record_sources: 'archive_received_at',
  journal_intake_messages: 'received_at',
  archive_disposals: 'requested_at',
  attachment_scan_results: 'received_at',
  bec_scan_results: 'received_at',
  bounce_events: 'occurred_at',
  delivery_attempts: 'received_at',
  delivery_reinjections: 'received_at',
  delivery_status_events: 'received_at',
  dlp_evidence: 'received_at',
  dlp_scan_results: 'received_at',
  email_archives: 'received_at',
  email_attachments: 'received_at',
  email_auth_results: 'received_at',
  email_deliveries: 'received_at',
  email_events: 'received_at',
  email_headers: 'received_at',
  email_message_parses: 'received_at',
  email_message_status_history: 'received_at',
  email_messages: 'received_at',
  email_recipients: 'received_at',
  email_scans: 'received_at',
  message_outbox: 'created_at',
  message_risk_scores: 'received_at',
  message_urls: 'received_at',
  policy_execution_logs: 'received_at',
  qr_code_findings: 'received_at',
  sandbox_submissions: 'received_at',
  scan_engine_results: 'received_at',
  url_click_events: 'clicked_at',
  url_dynamic_inspections: 'received_at',
  url_rewrites: 'received_at',
  url_scan_results: 'received_at',
  webhook_deliveries: 'event_occurred_at',
  webhook_delivery_attempts: 'attempted_at',
  webhook_events: 'occurred_at',
  // Step ATP-5: campaign members and message fingerprints.
  campaign_members: 'received_at',
  message_fingerprints: 'received_at',
  // Step 8.4: account takeover tables (seed/ato.ts).
  ...ATO_PARTITION_COLUMNS,
};

/** Delete order (every table with `organization_id` except `audit_logs` and `organizations`). */
const ORDER = [
  // Step AI-1: assistant conversations and their children, usage and settings (the purge order of
  // AssistantTenantDataRepository; every table references organizations RESTRICT). Step AI-R:
  // report deliveries, then reports (their objects under `org/<id>/` go with deleteObjects).
  // Step AI-6: report jobs, feedback, pseudonyms, per-user usage and provider keys (the order of
  // ASSISTANT_PURGE_ORDER).
  'ai_chat_report_deliveries',
  'ai_chat_report_jobs',
  'ai_chat_reports',
  'ai_chat_feedback',
  'ai_chat_pseudonyms',
  'ai_chat_action_confirmations',
  'ai_chat_tool_executions',
  'ai_chat_messages',
  'ai_chat_turns',
  'ai_chat_conversations',
  'ai_chat_usage_daily',
  'ai_chat_usage_user_daily',
  'ai_chat_provider_keys',
  // Step ATP-8: AI analysis authorizations (organizations RESTRICT, users SET NULL).
  'ai_feature_authorizations',
  'ai_chat_settings',
  // Step 8.4: account takeover and security incident rows (seed/ato.ts ATO_TABLES order).
  ...ATO_TABLES,
  // Step ATP-9: false-positive review decisions (organizations RESTRICT, users SET NULL).
  'false_positive_reviews',
  // Step ATP-5: tenant campaigns (seed/campaigns.ts); indicators and events before their
  // campaign (FK), members and fingerprints are partitioned rows without foreign keys.
  'campaign_indicators',
  'threat_campaign_events',
  'threat_campaigns',
  'campaign_members',
  'message_fingerprints',
  // Step API-1: the API-mode tables (copies and dedupe keys before mailboxes, counters and
  // mailboxes before the API-mode connections, those before the provider connections). Step
  // API-2: remediation actions (RESTRICT on mailboxes and connections) and policies (RESTRICT on
  // domains) first, as API_MODE_PURGE_ORDER. Step API-3 (design §3.4): clawback targets,
  // clawbacks and user reports (RESTRICT on mailboxes and connections) before the actions, the
  // organization settings before the organization.
  'api_clawback_targets',
  'api_clawbacks',
  'api_user_reports',
  'api_remediation_actions',
  'api_remediation_policies',
  // Step API-4: per-domain onboarding and scope state (RESTRICT on organizations).
  'api_mode_domain_settings',
  'api_mode_org_settings',
  'api_message_copies',
  'api_copy_dedupe_keys',
  'api_mailbox_addresses',
  'api_mailboxes',
  'api_mode_counters',
  'api_mode_connections',
  // Step 8.2: provider connection rows (ProviderTenantDataRepository purge order, design §3.3);
  // `provider_connections` itself follows `smtp_connectors` (relay connectors reference it).
  'provider_relay_counters',
  'provider_probe_observations',
  'provider_health_events',
  'provider_health_checks',
  'provider_validation_runs',
  'provider_consent_states',
  'provider_connection_domains',
  'provider_connection_grants',
  // Quarantine purge order (step 5.3 Q17).
  'quarantine_download_grants',
  'quarantine_approval_requests',
  'quarantine_release_logs',
  'quarantine_actions',
  'quarantine_object_purges',
  'quarantine_digests',
  'quarantine_digest_runs',
  'quarantine_user_preferences',
  'quarantine_messages',
  'quarantine_settings',
  // Message graph (quarantine.ts deleteQuarantineFixtures, messages-data.ts, lifecycle.ts).
  'message_outbox',
  // Step 8.1: archive and eDiscovery rows (seed/archive.ts ARCHIVE_TABLES order). Step AI-5:
  // also delta's retention policies, archive settings, its case with an active hold (holds are
  // deleted with their case rows here, never released) and the case the assistant spec creates.
  ...ARCHIVE_TABLES,
  // Step 8.6: journal intake (sources reference provider_connections RESTRICT; counters CASCADE).
  'journal_intake_counters',
  'journal_intake_messages',
  'journal_intake_sources',
  'message_risk_scores',
  'email_auth_results',
  'scan_engine_results',
  'attachment_scan_results',
  'url_click_events',
  'url_rewrites',
  'url_dynamic_inspections',
  'url_scan_results',
  // Step ATP-2: QR-code findings of the url round (seed/details.ts).
  'qr_code_findings',
  'message_urls',
  'email_attachments',
  'email_headers',
  'policy_execution_logs',
  'bec_scan_results',
  'dlp_scan_results',
  'dlp_evidence',
  'sandbox_submissions',
  'sandbox_analyses',
  'email_scans',
  'email_message_status_history',
  'email_events',
  'api_idempotency_keys',
  'email_message_parses',
  'delivery_status_events',
  'delivery_attempts',
  'delivery_reinjections',
  'bounce_events',
  'email_deliveries',
  'email_recipients',
  'email_messages',
  'message_identities',
  'delivery_suppressions',
  'delivery_routes',
  // Fixtures.cleanup order (auth, connectors, domains, roles, users, organization rows).
  'login_audit_logs',
  'user_tokens',
  'user_mfa_recovery_codes',
  'user_sessions',
  'api_keys',
  'smtp_connector_networks',
  'smtp_connectors',
  'provider_connections',
  'domain_recipient_addresses',
  'domain_mail_servers',
  'domain_mx_records',
  'domain_dkim_keys',
  'domain_dns_records',
  'domain_verifications',
  'domain_settings',
  'domains',
  'tenant_department_members',
  'tenant_departments',
  'notification_user_preferences',
  // Step 7.2: saved explorer views (FK organizations RESTRICT, users CASCADE), before users.
  'saved_views',
  'user_roles',
  'webhook_replays',
  'webhook_delivery_attempts',
  'webhook_deliveries',
  'webhook_events',
  'webhook_subscriptions',
  'notification_alert_windows',
  'notification_settings',
  // Tenant configuration written by the api during a run (policies, scanning, DLP, BEC).
  'policy_actions',
  'policy_conditions',
  'policy_exceptions',
  'policy_versions',
  'email_policies',
  'policy_settings',
  'risk_scoring_profile_versions',
  'risk_scoring_profiles',
  'scan_engine_settings',
  'dlp_policy_rules',
  'dlp_policies',
  'dlp_exceptions',
  'dlp_custom_patterns',
  'dlp_keyword_dictionaries',
  'dlp_compliance_settings',
  'bec_feedback',
  'bec_suppression_rules',
  'bec_trusted_senders',
  'bec_vendor_profiles',
  'bec_executive_profiles',
  'bec_contact_history',
  'attachment_rescan_jobs',
  // Step ATP-1: tenant indicators and the tenant cache generation (THREAT_INTEL_PURGE_ORDER).
  'threat_indicators',
  'threat_intel_generations',
  'yara_rules',
  'roles',
  'users',
  'organization_limits',
  'organization_features',
  'organization_settings',
  'organization_deployments',
] as const;

/**
 * Partitioned rows of a run are never older than this: the seeder writes at most 7 days back,
 * except the late-quarantine message of step 7.2 (`LATE_MESSAGE_AGE_DAYS`, 120), plus a margin.
 * A cutoff that missed it left that message's partitioned rows behind (step 7.2 closer).
 */
const PARTITION_CUTOFF_DAYS = LATE_MESSAGE_AGE_DAYS + 30;

function isForeignKeyError(error: unknown): boolean {
  const text = String((error as { message?: string }).message ?? error);
  return text.includes('1451') || text.includes('foreign key constraint');
}

async function deleteTable(
  prisma: PrismaClient,
  table: string,
  orgIds: readonly bigint[],
  cutoff: Date,
): Promise<number> {
  const column = PARTITION_COLUMN[table];
  const partition = column
    ? Prisma.sql` AND ${Prisma.raw(`\`${column}\``)} >= ${cutoff}`
    : Prisma.empty;
  return prisma.$executeRaw`DELETE FROM ${Prisma.raw(`\`${table}\``)}
    WHERE organization_id IN (${Prisma.join(orgIds)})${partition}`;
}

async function deleteObjects(orgIds: readonly bigint[]): Promise<number> {
  const { s3, bucket } = mailBucket();
  let deleted = 0;
  try {
    for (const id of orgIds) {
      let token: string | undefined;
      do {
        const page = await s3.send(
          new ListObjectsV2Command({
            Bucket: bucket,
            Prefix: `org/${id.toString()}/`,
            ContinuationToken: token,
          }),
        );
        const keys = (page.Contents ?? []).flatMap((o) => (o.Key ? [{ Key: o.Key }] : []));
        if (keys.length > 0) {
          await s3.send(new DeleteObjectsCommand({ Bucket: bucket, Delete: { Objects: keys } }));
          deleted += keys.length;
        }
        token = page.IsTruncated ? page.NextContinuationToken : undefined;
      } while (token);
    }
  } finally {
    s3.destroy();
  }
  return deleted;
}

export interface CleanupResult {
  organizations: number;
  platformUsers: number;
  objects: number;
}

export async function cleanup(prisma: PrismaClient): Promise<CleanupResult> {
  const orgs = await prisma.organization.findMany({
    where: { slug: { startsWith: ORG_SLUG_PREFIX } },
    select: { id: true },
  });
  const orgIds = orgs.map((o) => o.id);
  const platformUsers = await prisma.user.findMany({
    where: {
      email: { endsWith: PLATFORM_EMAIL_SUFFIX },
      organization: { slug: PLATFORM_ORGANIZATION_SLUG },
    },
    select: { id: true },
  });
  const userIds = platformUsers.map((u) => u.id);
  // Step ATP-1: the run's platform sources (`e2e-portal-*`) with their rows, before the users
  // their audit columns reference (SET NULL either way).
  await cleanupThreatIntel(prisma);

  if (userIds.length > 0) {
    const byUser = { userId: { in: userIds } };
    await prisma.savedView.deleteMany({ where: byUser });
    await prisma.loginAuditLog.deleteMany({ where: byUser });
    await prisma.userToken.deleteMany({ where: byUser });
    await prisma.userMfaRecoveryCode.deleteMany({ where: byUser });
    await prisma.userSession.deleteMany({ where: byUser });
    await prisma.userRole.deleteMany({ where: byUser });
    await prisma.user.deleteMany({ where: { id: { in: userIds } } });
  }
  await prisma.loginAuditLog.deleteMany({
    where: { emailAttempted: { endsWith: 'e2e-portal.test' } },
  });

  let objects = 0;
  if (orgIds.length > 0) {
    objects = await deleteObjects(orgIds);
    // Step 8.1: archive bucket versions, index documents and alias, worker cursors.
    objects += await cleanupArchiveStores(prisma, orgIds);
    const cutoff = new Date(Date.now() - PARTITION_CUTOFF_DAYS * 86_400_000);
    let pending: string[] = [...ORDER];
    for (let pass = 0; pending.length > 0; pass++) {
      const failed: string[] = [];
      for (const table of pending) {
        try {
          await deleteTable(prisma, table, orgIds, cutoff);
        } catch (error) {
          if (!isForeignKeyError(error) || pass >= 4) throw error;
          failed.push(table);
        }
      }
      pending = failed;
    }
    // The notification-worker's digest scheduler may add a quarantine_digest_runs row for any
    // organization at any moment (Fixtures.cleanup): delete and retry a few times.
    for (let attempt = 0; ; attempt++) {
      await prisma.quarantineDigestRun.deleteMany({ where: { organizationId: { in: orgIds } } });
      await prisma.notificationAlertWindow.deleteMany({
        where: { organizationId: { in: orgIds } },
      });
      try {
        await prisma.organization.deleteMany({
          where: { id: { in: orgIds }, slug: { startsWith: ORG_SLUG_PREFIX } },
        });
        break;
      } catch (error) {
        if (!isForeignKeyError(error) || attempt >= 4) throw error;
      }
    }
  }
  return { organizations: orgIds.length, platformUsers: userIds.length, objects };
}

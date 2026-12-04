/**
 * Route coverage of step 6.1 (docs/plan/steps/18-rest-api.md §3.8): the concatenation of the
 * three manifests, one entry per route the api serves —
 *
 * - `legacy.ts` (WP4): every pre-6.1 route except the messages module, plus the probes and the
 *   Prometheus scrape;
 * - `messages.ts` (WP2): the messages module (pre-6.1 lifecycle and scans, the 6.1 data routes);
 * - `insights.ts` (WP3): audit logs, reports, usage, billing, threat-intelligence lookup;
 * - `webhooks.ts` (step 6.2 WP3): webhooks, delivery history, replays, notification settings
 *   and preferences;
 * - `explorer.ts` (step 7.2): saved views (WP1), headers and reveal (WP2);
 * - `policy-builder.ts` (step 7.3): policy validation and the sample dry-run;
 * - `archive.ts` (step 8.1): archive, legal hold and eDiscovery operations;
 * - `ato.ts` and `incidents.ts` (step 8.4): account takeover and security incident operations;
 * - `provider-connections.ts` (step 8.2): Microsoft 365 and Google Workspace connections;
 * - `ato-providers.ts` (step 8.5): ATO identity-provider integrations and mailbox state;
 * - `journaling.ts` (step 8.6): journaling settings, status and journal intake sources;
 * - `assistant.ts` (step AI-1): the AI assistant (status, settings, usage, tools, conversations,
 *   messages, turns, executions);
 * - `api-mode.ts` (step API-1): protection modes, API-mode coverage, connections, mailboxes,
 *   detections and the public Graph callbacks;
 * - `threat-intel.ts` (step ATP-1): platform threat-intelligence sources, sync runs, search and
 *   suppression, and the organization's own threat indicators;
 * - `campaigns.ts` (step ATP-5): the tenant threat campaign reads;
 * - `bec-brands.ts` (step ATP-7): the protected brand and trusted relationship routes;
 * - `ai-analysis.ts` (step ATP-8): AI-assisted analysis and its per-feature authorizations;
 * - `false-positives.ts` (step ATP-9): false-positive candidates, review decisions and the
 *   false-positive report.
 *
 * Consumed by `test/route-inventory.e2e.test.ts`, which fails when a served route has no entry,
 * when an entry names a route that does not exist, or when a named test file is missing or does
 * not carry the marker comment `@covers <method> <path>`.
 */
import { COVERAGE as AI_ANALYSIS } from './ai-analysis';
import { COVERAGE as API_MODE } from './api-mode';
import { COVERAGE as ARCHIVE } from './archive';
import { COVERAGE as ASSISTANT } from './assistant';
import { COVERAGE as ATO } from './ato';
import { COVERAGE as ATO_PROVIDERS } from './ato-providers';
import { COVERAGE as BEC_BRANDS } from './bec-brands';
import { COVERAGE as CAMPAIGNS } from './campaigns';
import { COVERAGE as EXPLORER } from './explorer';
import { COVERAGE as FALSE_POSITIVES } from './false-positives';
import { COVERAGE as INCIDENTS } from './incidents';
import { COVERAGE as INSIGHTS } from './insights';
import { COVERAGE as JOURNALING } from './journaling';
import { COVERAGE as LEGACY } from './legacy';
import { COVERAGE as MESSAGES } from './messages';
import { COVERAGE as POLICY_BUILDER } from './policy-builder';
import { COVERAGE as PROVIDER_CONNECTIONS } from './provider-connections';
import { COVERAGE as THREAT_INTEL } from './threat-intel';
import { COVERAGE as WEBHOOKS } from './webhooks';

/** The §3.8 manifest entry (each manifest declares the same structure). */
export interface RouteCoverage {
  /** `get /api/v1/messages/:messageId` — Nest path syntax, lower-case method. */
  route: string;
  /** Repo-relative test files that contain the marker comment `@covers <route>`. */
  e2e: string;
  integration: string;
  /** File with the cross-tenant assertion, or why none applies. */
  crossTenant:
    string | { na: 'public' | 'self-only' | 'platform-only' | 'no-tenant-data'; why: string };
  cursor?: 'v0' | 'v1';
}

/** Which manifest an entry comes from (reported by the inventory on a failure). */
export type CoverageArea =
  | 'legacy'
  | 'messages'
  | 'insights'
  | 'webhooks'
  | 'explorer'
  | 'policy-builder'
  | 'archive'
  | 'ato'
  | 'incidents'
  | 'provider-connections'
  | 'ato-providers'
  | 'journaling'
  | 'assistant'
  | 'api-mode'
  | 'threat-intel'
  | 'campaigns'
  | 'bec-brands'
  | 'ai-analysis'
  | 'false-positives';

export const COVERAGE_BY_AREA: Readonly<Record<CoverageArea, readonly RouteCoverage[]>> =
  Object.freeze({
    legacy: LEGACY,
    messages: MESSAGES,
    insights: INSIGHTS,
    webhooks: WEBHOOKS,
    explorer: EXPLORER,
    'policy-builder': POLICY_BUILDER,
    archive: ARCHIVE,
    ato: ATO,
    incidents: INCIDENTS,
    'provider-connections': PROVIDER_CONNECTIONS,
    'ato-providers': ATO_PROVIDERS,
    journaling: JOURNALING,
    assistant: ASSISTANT,
    'api-mode': API_MODE,
    'threat-intel': THREAT_INTEL,
    campaigns: CAMPAIGNS,
    'bec-brands': BEC_BRANDS,
    'ai-analysis': AI_ANALYSIS,
    'false-positives': FALSE_POSITIVES,
  });

export const COVERAGE: readonly RouteCoverage[] = Object.freeze([
  ...LEGACY,
  ...MESSAGES,
  ...INSIGHTS,
  ...WEBHOOKS,
  ...EXPLORER,
  ...POLICY_BUILDER,
  ...ARCHIVE,
  ...ATO,
  ...INCIDENTS,
  ...PROVIDER_CONNECTIONS,
  ...ATO_PROVIDERS,
  ...JOURNALING,
  ...ASSISTANT,
  ...API_MODE,
  ...THREAT_INTEL,
  ...CAMPAIGNS,
  ...BEC_BRANDS,
  ...AI_ANALYSIS,
  ...FALSE_POSITIVES,
]);

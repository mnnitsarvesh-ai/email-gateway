import { Inject, Injectable } from '@nestjs/common';
import { API_CONFIG } from '../../api-config.token';
import type { TenantScope } from '../../auth-contracts/tenant-scope';
import type { ApiConfig } from '../../config';
import {
  addLatency,
  averageMs,
  DELIVERY_LATENCY_BOUNDS_MS,
  emptyLatency,
  histogramOf,
  type LatencySamples,
  percentileUpperBound,
  PROCESSING_LATENCY_BOUNDS_MS,
  successRate,
} from './domain/latency-histogram';
import {
  bucketStarts,
  DEFAULT_REPORT_RANGE_MS,
  maxRangeDays,
  type ReportGranularity,
  type ReportWindow,
  resolveReportWindow,
} from './domain/report-window';
import {
  rankTopDomains,
  tallyDomains,
  THREAT_VERDICTS,
  TOP_DOMAINS_DEFAULT_LIMIT,
  topDomainCandidates,
} from './domain/top-domains';
import { ReportExecutor } from './report-executor';
import {
  DELIVERY_STATUSES,
  type OutcomeCountRow,
  QUARANTINE_PRIMARY_ENGINES,
  QUARANTINE_REASONS,
  ReportsRepository,
  SCAN_STATUSES,
  URL_CLICK_DECISIONS,
} from './reports.repository';
import {
  ACTION_KEYS,
  ATP_REPORT_INCIDENT_SEVERITIES,
  ATP_REPORT_SEVERITY_KEYS,
  type AtpReport,
  type AtpReportQuery,
  type DeliveryReport,
  type DeliveryReportQuery,
  FP_REPORT_SOURCES,
  FP_REPORT_VERSION,
  type FalsePositivesReport,
  type FalsePositivesReportQuery,
  PROCESSING_DEFINITION,
  type ProcessingReport,
  type ProcessingReportQuery,
  type ThreatsReport,
  type ThreatsReportQuery,
  type TopDomainsReport,
  type TopDomainsReportQuery,
  type TrafficReport,
  type TrafficReportQuery,
  type UrlClicksReport,
  type UrlClicksReportQuery,
  SANDBOX_REPORT_VERDICT_KEYS,
  SANDBOX_SUBMISSION_STATUSES,
  VERDICT_KEYS,
  zeroCounts,
} from './reports.schemas';

/** `n ÷ base` rounded to 4 decimals; null on a 0 base (step ATP-9 M3). */
export function ratio(n: number, base: number): number | null {
  return base === 0 ? null : Math.round((n / base) * 10_000) / 10_000;
}

/** Default bucket size of the traffic and URL-click reports. */
export const DEFAULT_REPORT_GRANULARITY: ReportGranularity = 'day';

type TrafficCounts = TrafficReport['totals'];
type ClickCounts = UrlClicksReport['totals'];

const emptyTraffic = (): TrafficCounts => ({
  total: 0,
  inbound: 0,
  outbound: 0,
  internal: 0,
  verdicts: zeroCounts(VERDICT_KEYS),
});

const emptyClicks = (): ClickCounts => ({ total: 0, decisions: zeroCounts(URL_CLICK_DECISIONS) });

type DeliveryCounts = DeliveryReport['totals'];

interface DeliveryAccumulator {
  total: number;
  statuses: DeliveryCounts['statuses'];
}

const emptyDeliveries = (): DeliveryAccumulator => ({
  total: 0,
  statuses: zeroCounts(DELIVERY_STATUSES),
});

interface RoundAccumulator {
  rounds: number;
  statuses: ProcessingReport['totals']['statuses'];
  latency: LatencySamples;
}

const emptyRounds = (): RoundAccumulator => ({
  rounds: 0,
  statuses: zeroCounts(SCAN_STATUSES),
  latency: emptyLatency(PROCESSING_LATENCY_BOUNDS_MS),
});

/**
 * The verdict × action pairs of the threats report (step 7.1 P15): non-zero pairs, ordered by
 * count (descending), then verdict and action (code-point order).
 */
export function outcomePairs(rows: readonly OutcomeCountRow[]): ThreatsReport['outcomes'] {
  const pairs = new Map<string, ThreatsReport['outcomes'][number]>();
  for (const row of rows) {
    const verdict = row.verdict ?? 'none';
    const action = row.action ?? 'none';
    const key = `${verdict}|${action}`;
    const pair = pairs.get(key) ?? { verdict, action, count: 0 };
    pair.count += row.count;
    pairs.set(key, pair);
  }
  const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
  return [...pairs.values()]
    .filter((p) => p.count > 0)
    .sort((a, b) => b.count - a.count || cmp(a.verdict, b.verdict) || cmp(a.action, b.action));
}

const windowParams = (window: ReportWindow) => ({
  from: window.from.toISOString(),
  to: window.to.toISOString(),
  granularity: window.granularity,
});

/**
 * Traffic, threat and URL-click reports (step 6.1 D12) and the delivery, processing and
 * top-domains reports (step 7.1 §3.3) of the caller's organization: bounded,
 * bucket-aligned UTC windows, computed on the replica by ReportsRepository (one GROUP BY per
 * table, `MAX_EXECUTION_TIME`), zero-filled, and cached per organization and normalized window by
 * ReportExecutor. No count is invented: every number is a COUNT(*) of recorded rows.
 */
@Injectable()
export class ReportsService {
  constructor(
    private readonly repository: ReportsRepository,
    private readonly executor: ReportExecutor,
    @Inject(API_CONFIG) private readonly config: Pick<ApiConfig, 'REPORTS_MAX_RANGE_DAYS'>,
  ) {}

  traffic(
    scope: TenantScope,
    query: TrafficReportQuery,
    now: Date = new Date(),
  ): Promise<TrafficReport> {
    const window = this.window(query, query.granularity ?? DEFAULT_REPORT_GRANULARITY, now);
    const direction = query.direction;
    const params = { ...windowParams(window), direction: direction ?? null };
    return this.executor.run(scope, 'traffic', params, async () => {
      const rows = await this.repository.traffic(scope, window, window.granularity, direction);
      const buckets = new Map(
        bucketStarts(window).map((start) => [start.getTime(), emptyTraffic()]),
      );
      const totals = emptyTraffic();
      for (const row of rows) {
        const bucket = buckets.get(row.bucket.getTime());
        for (const target of bucket ? [bucket, totals] : [totals]) {
          target.total += row.count;
          target[row.direction] += row.count;
          target.verdicts[row.verdict ?? 'none'] += row.count;
        }
      }
      return {
        from: window.from.toISOString(),
        to: window.to.toISOString(),
        generatedAt: new Date().toISOString(),
        granularity: window.granularity,
        direction: direction ?? null,
        buckets: [...buckets].map(([start, counts]) => ({
          start: new Date(start).toISOString(),
          ...counts,
        })),
        totals,
      };
    });
  }

  threats(
    scope: TenantScope,
    query: ThreatsReportQuery,
    now: Date = new Date(),
  ): Promise<ThreatsReport> {
    // Totals only; the window is aligned to hours so repeated dashboard calls share an entry.
    const window = resolveReportWindow(query, {
      granularity: 'hour',
      maxDays: this.config.REPORTS_MAX_RANGE_DAYS,
      defaultMs: DEFAULT_REPORT_RANGE_MS.day,
      now,
    });
    const params = { from: window.from.toISOString(), to: window.to.toISOString() };
    return this.executor.run(scope, 'threats', params, async () => {
      const [outcomes, quarantine] = await Promise.all([
        this.repository.outcomes(scope, window),
        this.repository.quarantine(scope, window),
      ]);
      const verdicts = zeroCounts(VERDICT_KEYS);
      const actions = zeroCounts(ACTION_KEYS);
      let messages = 0;
      for (const row of outcomes) {
        messages += row.count;
        verdicts[row.verdict ?? 'none'] += row.count;
        actions[row.action ?? 'none'] += row.count;
      }
      const reasons = zeroCounts(QUARANTINE_REASONS);
      const primaryEngines = zeroCounts(QUARANTINE_PRIMARY_ENGINES);
      let entries = 0;
      for (const row of quarantine) {
        entries += row.count;
        reasons[row.reason] += row.count;
        primaryEngines[row.primaryEngine] += row.count;
      }
      return {
        from: window.from.toISOString(),
        to: window.to.toISOString(),
        generatedAt: new Date().toISOString(),
        messages: { total: messages, verdicts, actions },
        outcomes: outcomePairs(outcomes),
        quarantine: { total: entries, reasons, primaryEngines },
      };
    });
  }

  /**
   * The advanced threat protection summary (step ATP-4 A8): messages by ATP severity, BEC,
   * malicious URLs, sandbox submissions by outcome, QR analysis, `email_threat` incidents (active
   * now and detected in the window) and tenant campaigns (step ATP-5 C11: active now by
   * severity, detected in the window). Same window rules as
   * the threats report (aligned to whole hours, default 7 days, at most
   * `REPORTS_MAX_RANGE_DAYS`); one statement per source, organization first and partition-pruned.
   * Counts and codes only: no message content.
   */
  atp(scope: TenantScope, query: AtpReportQuery, now: Date = new Date()): Promise<AtpReport> {
    const window = resolveReportWindow(query, {
      granularity: 'hour',
      maxDays: this.config.REPORTS_MAX_RANGE_DAYS,
      defaultMs: DEFAULT_REPORT_RANGE_MS.day,
      now,
    });
    const params = { from: window.from.toISOString(), to: window.to.toISOString() };
    return this.executor.run(scope, 'atp', params, async () => {
      const [
        severityRows,
        bec,
        maliciousUrls,
        sandboxRows,
        qr,
        activeRows,
        openedInWindow,
        campaignRows,
        detectedInWindow,
      ] = await Promise.all([
        this.repository.atpSeverity(scope, window),
        this.repository.atpBec(scope, window),
        this.repository.atpMaliciousUrls(scope, window),
        this.repository.atpSandbox(scope, window),
        this.repository.atpQr(scope, window),
        this.repository.atpActiveIncidents(scope),
        this.repository.atpOpenedIncidents(scope, window),
        this.repository.atpActiveCampaigns(scope),
        this.repository.atpDetectedCampaigns(scope, window),
      ]);
      const severity = { total: 0, ...zeroCounts(ATP_REPORT_SEVERITY_KEYS) };
      for (const row of severityRows) {
        severity.total += row.count;
        severity[row.severity ?? 'unscored'] += row.count;
      }
      const statuses = zeroCounts(SANDBOX_SUBMISSION_STATUSES);
      const verdicts = zeroCounts(SANDBOX_REPORT_VERDICT_KEYS);
      let submissions = 0;
      for (const row of sandboxRows) {
        submissions += row.count;
        statuses[row.status] += row.count;
        verdicts[row.verdict ?? 'none'] += row.count;
      }
      const active = { total: 0, ...zeroCounts(ATP_REPORT_INCIDENT_SEVERITIES) };
      for (const row of activeRows) {
        active.total += row.count;
        active[row.severity] += row.count;
      }
      const campaignBySeverity = zeroCounts(ATP_REPORT_INCIDENT_SEVERITIES);
      for (const row of campaignRows) campaignBySeverity[row.severity] += row.count;
      return {
        from: window.from.toISOString(),
        to: window.to.toISOString(),
        generatedAt: new Date().toISOString(),
        severity,
        bec: { messages: bec },
        maliciousUrls,
        sandbox: { submissions, statuses, verdicts },
        qr,
        incidents: { active, openedInWindow },
        campaigns: {
          available: true,
          active: campaignRows.reduce((n, row) => n + row.count, 0),
          bySeverity: campaignBySeverity,
          detectedInWindow,
        },
      };
    });
  }

  /**
   * The false-positive report (step ATP-9 M3, `fp-report/1`): per source the signals (BEC
   * false-positive feedback; first dispatched or delivered releases of policy quarantine entries;
   * clicks continued past a warning), their base (BEC results flagged suspicious or malicious;
   * policy entries created; warned plus continued clicks) and the rate (null on a 0 base), counted
   * by event time in the same window; signals by detector; the analysts' review decisions of the
   * window (`false_positive_reviews`), the window's signals still without a review and the top
   * confirmed reason codes. Same window rules as the ATP report; one statement per source,
   * organization first. Counts and codes only.
   */
  falsePositives(
    scope: TenantScope,
    query: FalsePositivesReportQuery,
    now: Date = new Date(),
  ): Promise<FalsePositivesReport> {
    const window = resolveReportWindow(query, {
      granularity: 'hour',
      maxDays: this.config.REPORTS_MAX_RANGE_DAYS,
      defaultMs: DEFAULT_REPORT_RANGE_MS.day,
      now,
    });
    const params = { from: window.from.toISOString(), to: window.to.toISOString() };
    return this.executor.run(scope, 'false_positives', params, async () => {
      const [bec, becBase, releases, releaseBase, clicks, reviewRows, topCodes] = await Promise.all(
        [
          this.repository.fpBecSignals(scope, window),
          this.repository.fpBecBase(scope, window),
          this.repository.fpReleaseSignals(scope, window),
          this.repository.fpReleaseBase(scope, window),
          this.repository.fpClicks(scope, window),
          this.repository.fpReviews(scope, window),
          this.repository.fpTopConfirmedCodes(scope, window),
        ],
      );
      const release = releases.reduce(
        (acc, row) => ({
          signals: acc.signals + row.signals,
          reviewed: acc.reviewed + row.reviewed,
        }),
        { signals: 0, reviewed: 0 },
      );
      const bySource: Record<
        (typeof FP_REPORT_SOURCES)[number],
        { signals: number; base: number }
      > = {
        bec_feedback: { signals: bec.signals, base: becBase },
        quarantine_release: { signals: release.signals, base: releaseBase },
        url_warn_continue: {
          signals: clicks.continued.signals,
          base: clicks.warned + clicks.continued.signals,
        },
      };
      const detectors = new Map<string, number>();
      const add = (detector: string, n: number) => {
        if (n > 0) detectors.set(detector, (detectors.get(detector) ?? 0) + n);
      };
      add('bec', bec.signals);
      add('url', clicks.continued.signals);
      for (const row of releases) add(row.detector, row.signals);
      const verdicts = { confirmed_false_positive: 0, not_false_positive: 0, inconclusive: 0 };
      for (const row of reviewRows) verdicts[row.verdict] += row.count;
      const decided = verdicts.confirmed_false_positive + verdicts.not_false_positive;
      const signals = bec.signals + release.signals + clicks.continued.signals;
      const reviewed = bec.reviewed + release.reviewed + clicks.continued.reviewed;
      return {
        version: FP_REPORT_VERSION,
        window: { from: window.from.toISOString(), to: window.to.toISOString() },
        generatedAt: new Date().toISOString(),
        sources: FP_REPORT_SOURCES.map((source) => ({
          source,
          ...bySource[source],
          rate: ratio(bySource[source].signals, bySource[source].base),
        })),
        byDetector: [...detectors.entries()]
          .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
          .map(([detector, n]) => ({
            detector: detector as FalsePositivesReport['byDetector'][number]['detector'],
            signals: n,
          })),
        reviews: {
          confirmedFalsePositive: verdicts.confirmed_false_positive,
          notFalsePositive: verdicts.not_false_positive,
          inconclusive: verdicts.inconclusive,
          pending: Math.max(0, signals - reviewed),
          confirmedRate: ratio(verdicts.confirmed_false_positive, decided),
        },
        topConfirmedReasonCodes: topCodes,
      };
    });
  }

  /**
   * Deliveries of messages received in the window by bucket and status, the success rate and
   * the delivery latency histogram (step 7.1 §3.3).
   */
  delivery(
    scope: TenantScope,
    query: DeliveryReportQuery,
    now: Date = new Date(),
  ): Promise<DeliveryReport> {
    const window = this.window(query, query.granularity ?? DEFAULT_REPORT_GRANULARITY, now);
    return this.executor.run(scope, 'delivery', windowParams(window), async () => {
      const rows = await this.repository.deliveries(scope, window, window.granularity);
      const buckets = new Map(
        bucketStarts(window).map((start) => [start.getTime(), emptyDeliveries()]),
      );
      const totals = emptyDeliveries();
      const latency = emptyLatency(DELIVERY_LATENCY_BOUNDS_MS);
      for (const row of rows) {
        const bucket = buckets.get(row.bucket.getTime());
        for (const target of bucket ? [bucket, totals] : [totals]) {
          target.total += row.count;
          target.statuses[row.status] += row.count;
        }
        addLatency(latency, row.latency);
      }
      const withRate = (counts: DeliveryAccumulator): DeliveryCounts => ({
        ...counts,
        successRate: successRate(counts.statuses),
      });
      return {
        from: window.from.toISOString(),
        to: window.to.toISOString(),
        generatedAt: new Date().toISOString(),
        granularity: window.granularity,
        buckets: [...buckets].map(([start, counts]) => ({
          start: new Date(start).toISOString(),
          ...withRate(counts),
        })),
        totals: withRate(totals),
        latency: {
          delivered: latency.samples,
          averageMs: averageMs(latency),
          p50UpperBoundMs: percentileUpperBound(DELIVERY_LATENCY_BOUNDS_MS, latency, 50),
          p95UpperBoundMs: percentileUpperBound(DELIVERY_LATENCY_BOUNDS_MS, latency, 95),
          histogram: histogramOf(DELIVERY_LATENCY_BOUNDS_MS, latency),
        },
      };
    });
  }

  /**
   * Initial scan rounds of messages received in the window by bucket and status, and the time
   * to verdict (receipt → initial round completed) per bucket and in total (step 7.1 §3.3).
   */
  processing(
    scope: TenantScope,
    query: ProcessingReportQuery,
    now: Date = new Date(),
  ): Promise<ProcessingReport> {
    const window = this.window(query, query.granularity ?? DEFAULT_REPORT_GRANULARITY, now);
    const bounds = PROCESSING_LATENCY_BOUNDS_MS;
    return this.executor.run(scope, 'processing', windowParams(window), async () => {
      const rows = await this.repository.scanRounds(scope, window, window.granularity);
      const buckets = new Map(
        bucketStarts(window).map((start) => [start.getTime(), emptyRounds()]),
      );
      const totals = emptyRounds();
      for (const row of rows) {
        const bucket = buckets.get(row.bucket.getTime());
        for (const target of bucket ? [bucket, totals] : [totals]) {
          target.rounds += row.count;
          target.statuses[row.status] += row.count;
          addLatency(target.latency, row.latency);
        }
      }
      return {
        from: window.from.toISOString(),
        to: window.to.toISOString(),
        generatedAt: new Date().toISOString(),
        granularity: window.granularity,
        buckets: [...buckets].map(([start, acc]) => ({
          start: new Date(start).toISOString(),
          rounds: acc.rounds,
          statuses: acc.statuses,
          averageMs: averageMs(acc.latency),
          p95UpperBoundMs: percentileUpperBound(bounds, acc.latency, 95),
        })),
        totals: {
          rounds: totals.rounds,
          statuses: totals.statuses,
          averageMs: averageMs(totals.latency),
          p50UpperBoundMs: percentileUpperBound(bounds, totals.latency, 50),
          p95UpperBoundMs: percentileUpperBound(bounds, totals.latency, 95),
          histogram: histogramOf(bounds, totals.latency),
        },
        definition: PROCESSING_DEFINITION,
      };
    });
  }

  /**
   * Inbound messages with a threat verdict per tenant domain (step 7.1 §3.3): the top `limit`
   * domains with threats, names resolved inside the tenant, plus the unattributed messages.
   */
  topDomains(
    scope: TenantScope,
    query: TopDomainsReportQuery,
    now: Date = new Date(),
  ): Promise<TopDomainsReport> {
    // Aligned to whole hours like the threats report so dashboard calls share a cache entry.
    const window = resolveReportWindow(query, {
      granularity: 'hour',
      maxDays: this.config.REPORTS_MAX_RANGE_DAYS,
      defaultMs: DEFAULT_REPORT_RANGE_MS.day,
      now,
    });
    const limit = query.limit ?? TOP_DOMAINS_DEFAULT_LIMIT;
    const params = { from: window.from.toISOString(), to: window.to.toISOString(), limit };
    return this.executor.run(scope, 'top-domains', params, async () => {
      const tallies = tallyDomains(await this.repository.domainVerdicts(scope, window));
      const candidates = topDomainCandidates(tallies.domains, limit);
      const domains = await this.repository.domains(
        scope,
        candidates.map((c) => c.domainId),
      );
      const named = candidates.map((c) => ({ ...c, domain: domains.get(c.domainId)! }));
      const ranked = rankTopDomains(
        named.map((c) => ({ ...c, name: c.domain.name })),
        limit,
      );
      return {
        from: window.from.toISOString(),
        to: window.to.toISOString(),
        generatedAt: new Date().toISOString(),
        threatVerdicts: [...THREAT_VERDICTS],
        domains: ranked.map((d) => ({
          domainId: d.domain.publicId,
          name: d.domain.name,
          status: d.domain.status,
          deleted: d.domain.deleted,
          inbound: d.inbound,
          threats: d.threats,
          verdicts: d.verdicts,
        })),
        unattributed: tallies.unattributed,
      };
    });
  }

  urlClicks(
    scope: TenantScope,
    query: UrlClicksReportQuery,
    now: Date = new Date(),
  ): Promise<UrlClicksReport> {
    const window = this.window(query, query.granularity ?? DEFAULT_REPORT_GRANULARITY, now);
    return this.executor.run(scope, 'url_clicks', windowParams(window), async () => {
      const rows = await this.repository.clicks(scope, window, window.granularity);
      const buckets = new Map(
        bucketStarts(window).map((start) => [start.getTime(), emptyClicks()]),
      );
      const totals = emptyClicks();
      for (const row of rows) {
        const bucket = buckets.get(row.bucket.getTime());
        for (const target of bucket ? [bucket, totals] : [totals]) {
          target.total += row.count;
          target.decisions[row.decision] += row.count;
        }
      }
      return {
        from: window.from.toISOString(),
        to: window.to.toISOString(),
        generatedAt: new Date().toISOString(),
        granularity: window.granularity,
        buckets: [...buckets].map(([start, counts]) => ({
          start: new Date(start).toISOString(),
          ...counts,
        })),
        totals,
      };
    });
  }

  private window(
    query: { from?: Date | undefined; to?: Date | undefined },
    granularity: ReportGranularity,
    now: Date,
  ): ReportWindow {
    return resolveReportWindow(query, {
      granularity,
      maxDays: maxRangeDays(granularity, this.config.REPORTS_MAX_RANGE_DAYS),
      now,
    });
  }
}

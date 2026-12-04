/**
 * Fixtures of the step ATP-9 false-positive route suites
 * (docs/plan/steps/48-atp-monitoring-acceptance.md M3–M5): synthetic source rows of the three
 * signal sources for one organization — BEC results with false-positive and false-negative
 * feedback, policy and manual quarantine entries with release logs, warned and continued URL
 * clicks — and the cleanup that removes them (reviews through the organization purge). Reserved
 * `.test` names only; no content (no subject, URL or file name) is stored anywhere.
 */
import { randomUUID } from 'node:crypto';
import { systemScope } from '../../src/auth-contracts/tenant-scope';
import { FalsePositiveTenantDataRepository } from '../../src/modules/tenant-data/false-positive-tenant-data.repository';
import { QuarantineTenantDataRepository } from '../../src/modules/tenant-data/quarantine-tenant-data.repository';
import type { IntegrationApp } from './app';
import type { FixtureOrganization, FixtureUser } from './fixtures';

export const FP_HOUR_MS = 3_600_000;
/** Fixture events lie a few hours back, inside whole-hour report windows. */
export const FP_BASE = new Date(Math.floor(Date.now() / FP_HOUR_MS) * FP_HOUR_MS - 6 * FP_HOUR_MS);
export const fpAt = (minutes: number): Date => new Date(FP_BASE.getTime() + minutes * 60_000);

export interface FpSourceOptions {
  /**
   * Two suspicious BEC results: the first with a false-positive feedback (codes), a
   * false-negative one and a later false-positive marking by another analyst (the same
   * detection, not a signal); the second with one false-positive feedback without codes.
   */
  bec?: boolean;
  /**
   * Quarantine entries: a policy entry released twice (one signal), a manual entry released
   * (not a signal), a policy entry whose release was refused (base only).
   */
  quarantine?: boolean;
  /** Clicks: one `continued` (signal) and one `warned` (base only). */
  clicks?: boolean;
}

export interface SeededFpSources {
  messageId: bigint;
  messagePublicId: string;
  messageReceivedAt: Date;
  becFeedback?: string;
  becNoCodes?: string;
  becDuplicate?: string;
  becFalseNegative?: string;
  policyEntry?: string;
  manualEntry?: string;
  refusedEntry?: string;
  click?: string;
  warnedClick?: string;
}

let scanSeq = BigInt(Date.now()) * 1000n + 500n;

async function entryWithReleases(
  ctx: IntegrationApp,
  org: FixtureOrganization,
  s: { messageId: bigint; messageReceivedAt: Date },
  origin: 'policy' | 'manual',
  rcptSeq: number,
  releases: Array<{ status: 'dispatched' | 'delivered' | 'refused'; createdAt: Date }>,
): Promise<string> {
  const p = ctx.prisma;
  const quarantinedAt = fpAt(5 + rcptSeq);
  const entry = await p.quarantineMessage.create({
    data: {
      organizationId: org.id,
      messageId: s.messageId,
      messageReceivedAt: s.messageReceivedAt,
      recipientId: BigInt(910_000 + rcptSeq),
      rcptSeq,
      recipientAddress: `rcpt${rcptSeq}@fp-routes.test`,
      direction: 'inbound',
      kind: 'quarantine',
      origin,
      reason: origin === 'policy' ? 'phishing' : 'manual',
      status: 'released',
      envelopeFrom: 'sender@fp-routes.test',
      reasonCodes: ['url.dnsbl_phishing', 'url.credential_form'],
      primaryEngine: 'url',
      emlObjectKey: `org/${org.id}/eml/fp-routes.eml`,
      quarantinedAt,
      expiresAt: new Date(quarantinedAt.getTime() + 30 * 86_400_000),
      stateChangedAt: quarantinedAt,
    },
    select: { id: true, publicId: true },
  });
  for (const release of releases) {
    const action = await p.quarantineAction.create({
      data: {
        organizationId: org.id,
        quarantineMessageId: entry.id,
        action: 'release',
        actorType: 'user',
        createdAt: release.createdAt,
      },
      select: { id: true },
    });
    await p.quarantineReleaseLog.create({
      data: {
        organizationId: org.id,
        quarantineMessageId: entry.id,
        actionId: action.id,
        releasePublicId: randomUUID(),
        mode: 'operator',
        requestedByType: 'user',
        releasedTo: 'original_recipients',
        status: release.status,
        createdAt: release.createdAt,
      },
    });
  }
  return entry.publicId;
}

/** Seeds the chosen sources (default all three) for one message of `org`. */
export async function seedFpSources(
  ctx: IntegrationApp,
  org: FixtureOrganization,
  user: FixtureUser | null,
  options: FpSourceOptions = { bec: true, quarantine: true, clicks: true },
): Promise<SeededFpSources> {
  const p = ctx.prisma;
  const messageReceivedAt = fpAt(0);
  const identity = await p.messageIdentity.create({
    data: {
      organizationId: org.id,
      ingestKey: `fp-routes-${randomUUID()}`,
      receivedAt: messageReceivedAt,
    },
    select: { id: true, publicId: true },
  });
  const out: SeededFpSources = {
    messageId: identity.id,
    messagePublicId: identity.publicId,
    messageReceivedAt,
  };
  const messageId = identity.id;
  if (options.bec) {
    const becResult = async () => {
      scanSeq += 1n;
      const scanId = scanSeq;
      const { id } = await p.becScanResult.create({
        data: {
          receivedAt: messageReceivedAt,
          messageId,
          organizationId: org.id,
          scanId,
          lifecycleRound: 0,
          engineVersion: 'bec/1;fixture',
          rulesVersion: 'bec-map/1',
          settingsVersion: 'bec-map/1;fixture',
          lexiconVersion: 'lex/1',
          textVersion: 'bec-text/1',
          deterministicScore: 60,
          score: 60,
          deterministicVerdict: 'suspicious',
          verdict: 'suspicious',
          inputs: {},
          rules: [
            {
              id: 'A1',
              code: 'bec.auth.dmarc_fail',
              category: 'auth',
              severity: 'medium',
              weight: 20,
              suppressed: null,
            },
          ],
          durationMs: 3,
        },
        select: { id: true },
      });
      return { scanId, id };
    };
    const feedback = (
      result: { scanId: bigint; id: bigint },
      kind: 'false_positive' | 'false_negative',
      minute: number,
      codes: string[] | null,
      createdByUserId: bigint | null,
    ) =>
      p.becFeedback
        .create({
          data: {
            publicId: randomUUID(),
            organizationId: org.id,
            messageId,
            messageReceivedAt,
            scanId: result.scanId,
            becResultId: result.id,
            kind,
            ...(codes !== null && { reasonCodes: codes }),
            createdByUserId,
            createdAt: fpAt(minute),
          },
          select: { publicId: true },
        })
        .then((r) => r.publicId);
    const first = await becResult();
    const second = await becResult();
    out.becFeedback = await feedback(
      first,
      'false_positive',
      30,
      ['bec.auth.dmarc_fail'],
      user?.id ?? null,
    );
    out.becFalseNegative = await feedback(first, 'false_negative', 31, null, null);
    out.becNoCodes = await feedback(second, 'false_positive', 32, null, null);
    // A later marking of the first result by another principal (no user; NULL creators never
    // collide on the (scan, user, kind) key): the same detection, not a second signal.
    out.becDuplicate = await feedback(first, 'false_positive', 33, null, null);
  }
  if (options.quarantine) {
    const s = { messageId, messageReceivedAt };
    out.policyEntry = await entryWithReleases(ctx, org, s, 'policy', 0, [
      { status: 'delivered', createdAt: fpAt(40) },
      { status: 'dispatched', createdAt: fpAt(41) },
    ]);
    out.manualEntry = await entryWithReleases(ctx, org, s, 'manual', 1, [
      { status: 'delivered', createdAt: fpAt(42) },
    ]);
    out.refusedEntry = await entryWithReleases(ctx, org, s, 'policy', 2, [
      { status: 'refused', createdAt: fpAt(43) },
    ]);
  }
  if (options.clicks) {
    const click = async (decision: 'continued' | 'warned', minute: number) => {
      const publicId = randomUUID();
      await p.urlClickEvent.create({
        data: {
          clickedAt: fpAt(minute),
          publicId,
          organizationId: org.id,
          messageId,
          messageReceivedAt,
          urlSeq: 0,
          decision,
          verdict: 'suspicious',
          reasonCodes: ['url.credential_form'],
          tokenKid: 1,
          durationMs: 5,
        },
      });
      return publicId;
    };
    out.click = await click('continued', 50);
    out.warnedClick = await click('warned', 51);
  }
  return out;
}

/** Removes every false-positive fixture row of the organization (idempotent). */
export async function deleteFpFixtures(ctx: IntegrationApp, organizationId: bigint): Promise<void> {
  const p = ctx.prisma;
  const where = { organizationId };
  await ctx.get(FalsePositiveTenantDataRepository).purgeOrganization(systemScope(organizationId));
  await ctx.get(QuarantineTenantDataRepository).purgeOrganization(systemScope(organizationId));
  await p.becFeedback.deleteMany({ where });
  await p.becScanResult.deleteMany({ where });
  await p.urlClickEvent.deleteMany({ where });
  await p.messageIdentity.deleteMany({ where });
  await p.auditLog.deleteMany({ where: { ...where, action: 'false_positive.reviewed' } });
}

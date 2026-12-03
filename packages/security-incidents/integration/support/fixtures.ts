import { randomUUID } from 'node:crypto';
import { PrismaClient } from '@email-gateway/database';

/** Values from the repository's .env (loaded by vitest.integration.config.ts). Never printed. */
export function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} must be set (see .env)`);
  return value;
}

/**
 * Synthetic `it-ato-si-<run>-*` organizations, users and ATO account rows on the real MySQL writer,
 * and removal of every row the IncidentStore writes for them. Never touches pre-existing data.
 */
export class Fixtures {
  readonly prisma: PrismaClient = new PrismaClient({ datasourceUrl: requireEnv('DATABASE_URL') });
  readonly suffix = randomUUID().slice(0, 8);
  readonly organizationIds: bigint[] = [];
  private planId: bigint | undefined;

  async organization(label: string): Promise<bigint> {
    if (this.planId === undefined) {
      const plan = await this.prisma.organizationPlan.create({
        data: {
          code: `it-ato-si-${this.suffix}`,
          name: 'security-incidents integration',
          defaultLimits: {},
          defaultFeatures: {},
        },
      });
      this.planId = plan.id;
    }
    const org = await this.prisma.organization.create({
      data: {
        slug: `it-ato-si-${this.suffix}-${label}`,
        name: `Incidents ${label}`,
        planId: this.planId,
        dataRegion: 'ap-south-1',
      },
    });
    this.organizationIds.push(org.id);
    return org.id;
  }

  async user(organizationId: bigint, label: string, status: 'active' | 'disabled' = 'active') {
    return this.prisma.user.create({
      data: {
        organizationId,
        email: `${label}-${this.suffix}@it-si.example.test`,
        displayName: `IT ${label}`,
        status,
      },
      select: { id: true, publicId: true },
    });
  }

  /** An `ato_accounts` row (the subject of an ATO incident). */
  async account(organizationId: bigint, label: string) {
    const now = new Date();
    return this.prisma.atoAccount.create({
      data: {
        organizationId,
        kind: 'mailbox',
        subjectHash: randomUUID().replace(/-/g, '').padEnd(64, '0'),
        address: `${label}-${this.suffix}@it-si.example.test`,
        firstSeenAt: now,
        lastSeenAt: now,
      },
      select: { id: true, publicId: true },
    });
  }

  /**
   * A synthetic inbound `email_messages` row with its `message_identities` row (step ATP-4 tests:
   * the subject of an `email_threat` incident). No content beyond synthetic `.test` addresses.
   */
  async message(organizationId: bigint, receivedAt: Date) {
    const identity = await this.prisma.messageIdentity.create({
      data: { organizationId, ingestKey: `it-si-${randomUUID()}`, receivedAt },
      select: { id: true, publicId: true },
    });
    await this.prisma.emailMessage.create({
      data: {
        id: identity.id,
        receivedAt,
        organizationId,
        direction: 'inbound',
        status: 'approved',
        statusChangedAt: receivedAt,
        envelopeFrom: `sender-${this.suffix}@it-si.example.test`,
        sizeBytes: 100,
        recipientCount: 1,
        emlObjectKey: `org/${organizationId.toString()}/eml/it/${randomUUID()}.eml`,
        emlSha256: '0'.repeat(64),
        finalVerdict: 'phishing',
        finalAction: 'quarantine',
        riskScore: 620,
        atpSeverity: 'high',
      },
    });
    this.messages.push({ id: identity.id, receivedAt });
    return { id: identity.id, publicId: identity.publicId, receivedAt };
  }

  /**
   * A synthetic `threat_campaigns` row (step ATP-5 C7 tests: the subject of a campaign incident).
   * Counts and enums only.
   */
  async campaign(organizationId: bigint, severity: 'low' | 'medium' | 'high' | 'critical') {
    const at = new Date('2026-12-03T07:00:00.000Z');
    return this.prisma.threatCampaign.create({
      data: {
        organizationId,
        severity,
        seedKind: 'url',
        seedHash: randomUUID().replace(/-/g, '').padEnd(64, '0'),
        memberCount: 3,
        threatMemberCount: 1,
        recipientTotal: 3,
        firstSeenAt: at,
        lastSeenAt: at,
        detectedAt: at,
        severityChangedAt: at,
        correlatorVersion: 'campaign-correlator/1',
      },
      select: { id: true, publicId: true, organizationId: true },
    });
  }

  /** A `campaign_members` row (snapshot fields synthetic; ids and enums only). */
  async campaignMember(
    organizationId: bigint,
    campaignId: bigint,
    message: { id: bigint; receivedAt: Date },
  ) {
    await this.prisma.campaignMember.create({
      data: {
        receivedAt: message.receivedAt,
        organizationId,
        campaignId,
        messageId: message.id,
        lifecycleRound: 0,
        joinedAt: message.receivedAt,
        matchedKind: 'seed',
        isThreat: false,
        scanVerdict: 'clean',
        recipientCount: 1,
        campaignSeverity: 'low',
      },
    });
  }

  /** An active legal hold of the organization (no case; legacy criteria). */
  async legalHold(organizationId: bigint) {
    return this.prisma.archiveLegalHold.create({
      data: {
        organizationId,
        name: `it-si-${this.suffix}`,
        reason: 'security-incidents integration',
        criteria: { custodians: [] },
      },
      select: { id: true },
    });
  }

  readonly messages: Array<{ id: bigint; receivedAt: Date }> = [];

  async cleanup(): Promise<void> {
    const ids = this.organizationIds;
    if (ids.length > 0) {
      const where = { organizationId: { in: ids } };
      await this.prisma.archiveLegalHold.deleteMany({ where });
      await this.prisma.campaignMember.deleteMany({ where });
      for (const m of this.messages) {
        await this.prisma.emailMessage.deleteMany({
          where: { id: m.id, receivedAt: m.receivedAt },
        });
      }
      await this.prisma.messageIdentity.deleteMany({ where });
      await this.prisma.securityIncidentLink.deleteMany({ where });
      await this.prisma.securityIncidentEvent.deleteMany({ where });
      await this.prisma.securityIncident.deleteMany({ where });
      await this.prisma.threatCampaign.deleteMany({ where });
      await this.prisma.messageOutbox.deleteMany({ where });
      await this.prisma.auditLog.deleteMany({ where });
      await this.prisma.atoAccount.deleteMany({ where });
      await this.prisma.user.deleteMany({ where });
      await this.prisma.organization.deleteMany({ where: { id: { in: ids } } });
    }
    if (this.planId !== undefined) {
      await this.prisma.organizationPlan.delete({ where: { id: this.planId } });
    }
    await this.prisma.$disconnect();
  }
}

import { ApiParam } from '@nestjs/swagger';
import { ApiCodedError } from '../../http/coded-exception';
import { TransactionalIdempotency } from '../messages/api-docs';
import type {
  CreateSourceBody,
  LicenceConfirmationBody,
  SearchResponse,
  SourcePage,
  SourceView,
  SyncRunPage,
  SyncRunView,
  UpdateSourceBody,
} from './dto/threat-intel-sources.schemas';
import { TI_SOURCE_ERROR_CODES as C } from './threat-intel-sources.errors';

/** A step ATP-1 keyed mutation: transactional Idempotency-Key, `sensitive` class. */
export const TiKeyedMutation = TransactionalIdempotency;

/** Query parameter descriptions of the v1 lists. */
export const SOURCE_LIST_PARAMETERS: Record<string, string> = {
  limit: 'Page size (1–100, default 25)',
  cursor: 'Signed cursor of the previous page (`nextCursor`)',
  sort: '`-id` (newest first)',
  enabled: 'Only enabled (`true`) or disabled (`false`) sources',
  format: 'Only these formats (comma separated)',
};
export const SYNC_RUN_LIST_PARAMETERS: Record<string, string> = {
  limit: 'Page size (1–100, default 25)',
  cursor: 'Signed cursor of the previous page (`nextCursor`)',
  sort: '`-id` (newest first)',
  status: 'Only runs with these statuses (comma separated)',
};

/** The keyed-mutation rule shared by the operation descriptions. */
export const TI_KEYED_RULE =
  ' Requires the Idempotency-Key header (transactional: the change, its audit row and the ' +
  'stored response commit together; a repeat with the same key returns the stored response with ' +
  '`Idempotency-Replayed: true`). Audited.';

export const ApiSourceId = (): MethodDecorator =>
  ApiParam({ name: 'publicId', description: 'Source public id (UUID)', format: 'uuid' });

export const ApiSourceNotFound = (): MethodDecorator =>
  ApiCodedError(404, 'No threat-intelligence source with that id', [C.notFound]);

export const ApiSourceConflicts = (
  codes: readonly string[],
  description: string,
): MethodDecorator =>
  ApiCodedError(409, description, codes, { currentVersion: { type: 'integer' } });

export const ApiSourceUnprocessable = (
  codes: readonly string[],
  description: string,
): MethodDecorator =>
  ApiCodedError(422, description, codes, {
    issues: {
      type: 'array',
      items: { type: 'object', properties: { issue: { type: 'string' } } },
    },
    field: { type: 'string' },
  });

const PUBLIC_ID = '0190f0f0-0000-7000-8000-0000000000c1';
const USER_ID = '0190f0f0-0000-7000-8000-0000000000a1';

/** Synthetic examples (no real feed, no secret-shaped value). */
export const CREATE_SOURCE_EXAMPLE = {
  sourceKey: 'example-phish-list',
  displayName: 'Example phishing list',
  description: 'Plain list of phishing hosts published by an example partner',
  format: 'plain_list',
  url: 'https://feeds.example.test/lists/phish.txt',
  config: { indicatorType: 'domain' },
  authKind: 'header',
  authHeaderName: 'X-Api-Key',
  trust: 'low',
  defaultConfidence: 60,
  defaultSeverity: 'high',
  defaultCategory: 'phishing',
  defaultTtlDays: 30,
  scheduleMinutes: 360,
  licenceName: 'Example Partner Data Licence 1.0',
  licenceUrl: 'https://feeds.example.test/licence',
  termsNote: 'Internal use for mail filtering only; no redistribution.',
} satisfies CreateSourceBody;

export const UPDATE_SOURCE_EXAMPLE = {
  version: 3,
  trust: 'high',
  defaultConfidence: 85,
  scheduleMinutes: 120,
} satisfies UpdateSourceBody;

export const LICENCE_CONFIRMATION_EXAMPLE = {
  confirm: true,
  termsSha256: '9b2f0c4d7a1e3b5c6d8e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e',
} satisfies LicenceConfirmationBody;

export const SOURCE_EXAMPLE = {
  id: PUBLIC_ID,
  sourceKey: 'example-phish-list',
  displayName: 'Example phishing list',
  description: 'Plain list of phishing hosts published by an example partner',
  format: 'plain_list',
  url: 'https://feeds.example.test/lists/phish.txt',
  config: { indicatorType: 'domain' },
  authKind: 'header',
  authHeaderName: 'X-Api-Key',
  hasCredential: true,
  credentialSetAt: '2026-11-28T09:00:00.000Z',
  trust: 'low',
  defaultConfidence: 60,
  defaultSeverity: 'high',
  defaultCategory: 'phishing',
  defaultTtlDays: 30,
  removalMode: 'expire_missing',
  scheduleMinutes: 360,
  enabled: true,
  status: 'active',
  rspamdExport: false,
  licenceName: 'Example Partner Data Licence 1.0',
  licenceUrl: 'https://feeds.example.test/licence',
  termsNote: 'Internal use for mail filtering only; no redistribution.',
  licence: {
    termsSha256: '9b2f0c4d7a1e3b5c6d8e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e',
    confirmed: true,
    confirmedAt: '2026-11-28T09:05:00.000Z',
    confirmedByUserId: USER_ID,
  },
  nextRunAt: '2026-11-28T15:10:00.000Z',
  syncRequestedAt: null,
  lastSuccessAt: '2026-11-28T09:10:12.000Z',
  lastFailureAt: null,
  consecutiveFailures: 0,
  lastErrorCode: null,
  activeIndicatorCount: 1842,
  stale: false,
  lastRun: {
    id: '981',
    trigger: 'manual',
    status: 'succeeded',
    startedAt: '2026-11-28T09:10:00.000Z',
    finishedAt: '2026-11-28T09:10:12.000Z',
    errorCode: null,
  },
  version: 4,
  createdAt: '2026-11-28T09:00:00.000Z',
  updatedAt: '2026-11-28T09:06:00.000Z',
} satisfies SourceView;

export const SOURCE_PAGE_EXAMPLE = {
  data: [SOURCE_EXAMPLE],
  nextCursor: null,
} satisfies SourcePage;

export const SYNC_RUN_EXAMPLE = {
  id: '981',
  sourceId: PUBLIC_ID,
  trigger: 'manual',
  requestedByUserId: USER_ID,
  status: 'succeeded',
  startedAt: '2026-11-28T09:10:00.000Z',
  finishedAt: '2026-11-28T09:10:12.000Z',
  durationMs: 12034,
  httpStatus: 200,
  bytesDownloaded: 48213,
  pages: 1,
  entriesTotal: 1850,
  entriesAccepted: 1842,
  entriesRejected: 8,
  inserted: 31,
  updated: 4,
  unchanged: 1807,
  reactivated: 0,
  removed: 2,
  rejectedByReason: { public_suffix: 3, invalid_value: 5 },
  errorCode: null,
  warnings: [],
  createdAt: '2026-11-28T09:10:00.000Z',
} satisfies SyncRunView;

export const SYNC_RUN_PAGE_EXAMPLE = {
  data: [SYNC_RUN_EXAMPLE],
  nextCursor: null,
} satisfies SyncRunPage;

export const SEARCH_EXAMPLE = {
  type: 'domain',
  valueSha256: '2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae',
  gate: 'suspicious',
  reputationScore: 50,
  sources: 1,
  rows: [
    {
      table: 'indicator',
      id: '5120',
      type: 'domain',
      value: 'login-portal.example',
      sourceKind: 'feed',
      source: 'feed:example-phish-list',
      sourceId: PUBLIC_ID,
      sourceName: 'Example phishing list',
      sourceEnabled: true,
      trust: 'low',
      severity: 'high',
      category: 'phishing',
      confidence: 60,
      effectiveConfidence: 50,
      gate: 'suspicious',
      status: 'active',
      matching: true,
      expiresAt: '2026-12-28T09:10:00.000Z',
      firstSeenAt: '2026-11-20T09:10:00.000Z',
      lastSeenAt: '2026-11-28T09:10:00.000Z',
      listedAt: '2026-11-20T09:10:00.000Z',
      hitCount: 4,
      lastHitAt: '2026-11-28T08:00:00.000Z',
      tags: ['tlp:green'],
    },
  ],
} satisfies SearchResponse;

import { Inject, Injectable, Optional } from '@nestjs/common';
import { type ConfirmationView, REGISTRY_VERSION } from '@email-gateway/assistant';
import { uuidv7 } from '@email-gateway/common';
import { API_CONFIG } from '../../../api-config.token';
import { AuditService } from '../../../audit/audit.service';
import type { UserPrincipal } from '../../../auth-contracts/principal';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import { TransactionRunner } from '../../../database/transaction-runner';
import { CursorCodec } from '../../../http/cursor/cursor-codec';
import { decideKeysetPage } from '../../../http/listing/scan-budget';
import {
  decimalKey,
  decodeListCursor,
  encodeListCursor,
  instantKey,
  intKey,
  listBinding,
} from '../../messages/domain/v1-list';
import {
  ASSISTANT_AUDIT,
  AUDIT_RESOURCE,
  type AssistantConfig,
  CONVERSATIONS_CURSOR_RESOURCE,
  MESSAGES_CURSOR_RESOURCE,
} from '../assistant.constants';
import { assistantConversationLimit, assistantConversationNotFound } from '../assistant.errors';
import { availableTools, nativeSwitchesOf } from '../domain/tool-catalog';
import { conversationView, executionView, messageView } from '../domain/views';
import type {
  ConversationListQuery,
  ConversationPage,
  ConversationView,
  CreateConversationBody,
  ExecutionView,
  MessageListItem,
  MessageListQuery,
  MessageFeedbackView,
  MessagePage,
  ToolsView,
  UpdateConversationBody,
} from '../dto/assistant.schemas';
import { AssistantSettingsRepository } from '../repositories/assistant-settings.repository';
import { ConfirmationsRepository } from '../repositories/confirmations.repository';
import {
  type ConversationRow,
  ConversationsRepository,
  type Owner,
} from '../repositories/conversations.repository';
import {
  type ExecutionWithRefs,
  ExecutionsRepository,
} from '../repositories/executions.repository';
import { MessageFeedbackRepository } from '../repositories/message-feedback.repository';
import { AssistantAvailabilityService } from './assistant-availability.service';
import { AssistantMetrics } from './assistant-metrics';
import { ConfirmationViewsService } from './confirmation-views.service';
import { ReportsService } from './reports/reports.service';
import { assertNotOverride } from '../assistant-own-organization.guard';

const DAY_MS = 86_400_000;

/** The caller as the owner of conversations: organization from the scope, the user's own rows. */
export const ownerOf = (principal: UserPrincipal, scope: TenantScope): Owner => ({
  scope,
  userId: principal.userId,
});

/**
 * Conversations, their messages and the tool catalogue of the caller (design §4.1, D12, Q9,
 * Q11). Conversations are private to their user (also from admins: another user's or another
 * organization's ids answer `404`); they live in the caller's own organization (step AI-7a D1:
 * never created under a platform override, `403 assistant_own_organization_only`; the column
 * `platform_override_id` of new rows is always NULL, older rows keep theirs). Deleting is a soft delete with an immediate content purge,
 * audited `assistant.conversation_deleted`; its pending confirmations are cancelled (step AI-2
 * D7, audited `assistant.confirmation_cancelled` each) and their content purged; its reports
 * become `purged` in the same transaction and their objects are deleted right after (step AI-R
 * D7).
 */
@Injectable()
export class ConversationService {
  constructor(
    @Inject(API_CONFIG) private readonly config: AssistantConfig,
    private readonly conversations: ConversationsRepository,
    private readonly executions: ExecutionsRepository,
    private readonly settings: AssistantSettingsRepository,
    private readonly availability: AssistantAvailabilityService,
    private readonly codec: CursorCodec,
    private readonly runner: TransactionRunner,
    private readonly audit: AuditService,
    private readonly confirmations: ConfirmationsRepository,
    private readonly confirmationViews: ConfirmationViewsService,
    private readonly metrics: AssistantMetrics,
    private readonly reports: ReportsService,
    @Optional() private readonly feedback?: MessageFeedbackRepository,
  ) {}

  now(): Date {
    return new Date();
  }

  /** `GET /assistant/tools`: the caller's enabled tools after the permission pre-filter. */
  tools(principal: UserPrincipal): ToolsView {
    return {
      registryVersion: REGISTRY_VERSION,
      tools: availableTools(principal, nativeSwitchesOf(this.config)).map((tool) => ({
        name: tool.name,
        module: tool.module,
        title: tool.display.title ?? tool.summary,
        access: tool.access,
        risk: tool.risk,
      })),
    };
  }

  /** The tenant's content retention in days (settings, else the platform default). */
  async retentionDays(scope: TenantScope): Promise<number> {
    const row = await this.settings.get(scope);
    return row?.retentionDays ?? this.config.ASSISTANT_RETENTION_DEFAULT_DAYS;
  }

  async list(
    principal: UserPrincipal,
    scope: TenantScope,
    query: ConversationListQuery,
  ): Promise<ConversationPage> {
    const binding = listBinding({
      resource: CONVERSATIONS_CURSOR_RESOURCE,
      principal,
      filters: query.filters,
      sort: query.sort,
    });
    const decoded = decodeListCursor(this.codec, binding, query.cursor, 2);
    const fetched = await this.conversations.list(ownerOf(principal, scope), {
      statuses: query.filters.status?.values ?? ['active', 'archived'],
      ...(query.filters.q?.values?.[0] !== undefined && {
        titleContains: query.filters.q.values[0],
      }),
      ...(decoded && {
        after: { lastTurnAt: instantKey(decoded.keys[0]), id: decimalKey(decoded.keys[1]) },
      }),
      take: query.limit + 1,
    });
    const decision = decideKeysetPage({
      fetched,
      limit: query.limit,
      keyOf: (row: ConversationRow) => [row.lastTurnAt!.toISOString(), row.id.toString()],
    });
    return {
      data: fetched.slice(0, decision.rows).map(conversationView),
      nextCursor:
        decision.next === null ? null : encodeListCursor(this.codec, binding, decision.next),
    };
  }

  async create(
    principal: UserPrincipal,
    scope: TenantScope,
    body: CreateConversationBody,
  ): Promise<ConversationView> {
    // Step AI-7a D1 (defence in depth; the route guard refuses first).
    assertNotOverride(principal);
    const now = this.now();
    await this.availability.assertAvailable(scope, now, false);
    const owner = ownerOf(principal, scope);
    const limit = this.config.ASSISTANT_MAX_CONVERSATIONS_PER_USER;
    if ((await this.conversations.countLive(owner)) >= limit) {
      throw assistantConversationLimit(limit);
    }
    const retention = await this.retentionDays(scope);
    const row = await this.conversations.create(owner, {
      publicId: uuidv7(),
      title: body.title ?? null,
      platformOverrideId: null,
      now,
      purgeAfter: new Date(now.getTime() + retention * DAY_MS),
    });
    return conversationView(row);
  }

  /** The caller's own conversation or `404 assistant_conversation_not_found`. */
  async load(
    principal: UserPrincipal,
    scope: TenantScope,
    publicId: string,
  ): Promise<ConversationRow> {
    const row = await this.conversations.findOwned(ownerOf(principal, scope), publicId);
    if (!row) throw assistantConversationNotFound();
    return row;
  }

  async get(
    principal: UserPrincipal,
    scope: TenantScope,
    publicId: string,
  ): Promise<ConversationView> {
    return conversationView(await this.load(principal, scope, publicId));
  }

  async update(
    principal: UserPrincipal,
    scope: TenantScope,
    publicId: string,
    body: UpdateConversationBody,
  ): Promise<ConversationView> {
    const row = await this.load(principal, scope, publicId);
    await this.conversations.update(ownerOf(principal, scope), row.id, {
      ...(body.title !== undefined && { title: body.title }),
      ...(body.status !== undefined && { status: body.status }),
    });
    return this.get(principal, scope, publicId);
  }

  /** Soft delete + immediate content purge, audited (D12). */
  async remove(
    principal: UserPrincipal,
    scope: TenantScope,
    publicId: string,
    sourceIp: string | null,
  ): Promise<void> {
    const owner = ownerOf(principal, scope);
    const row = await this.load(principal, scope, publicId);
    const now = this.now();
    const cancelled = await this.runner.run(async (tx) => {
      const pending = await this.confirmations.cancelPendingOfConversation(
        scope.organizationId,
        row.id,
        now,
        tx,
      );
      if (!(await this.conversations.deleteAndPurge(owner, row.id, now, tx))) {
        throw assistantConversationNotFound();
      }
      for (const confirmation of pending) {
        await this.audit.record(
          {
            organizationId: scope.organizationId,
            actor: this.audit.actorFrom(principal),
            action: ASSISTANT_AUDIT.confirmationCancelled,
            resourceType: AUDIT_RESOURCE.confirmation,
            resourceId: confirmation.publicId,
            sourceIp,
            metadata: {
              conversationId: row.publicId,
              executionId: confirmation.executionPublicId,
              tool: confirmation.toolName,
              operationId: confirmation.operationId,
              risk: confirmation.risk,
              requiresReauth: confirmation.requiresReauth,
              status: 'cancelled',
              reason: 'conversation_deleted',
            },
          },
          tx,
        );
      }
      await this.audit.record(
        {
          organizationId: scope.organizationId,
          actor: this.audit.actorFrom(principal),
          action: ASSISTANT_AUDIT.conversationDeleted,
          resourceType: AUDIT_RESOURCE.conversation,
          resourceId: row.publicId,
          sourceIp,
          metadata: { turnCount: row.turnCount, contentPurged: true },
        },
        tx,
      );
      return pending;
    });
    for (const confirmation of cancelled) {
      this.metrics.confirmations.inc({ risk: confirmation.risk, outcome: 'cancelled' });
    }
    // Step AI-R D7: the purged reports' objects, after the commit (best effort; the retention
    // job deletes whatever is left).
    await this.reports.deleteConversationObjects(scope.organizationId, row.id);
  }

  /** Oldest → newest pages of messages with their turn's executions and cards (v1 cursor). */
  async messages(
    principal: UserPrincipal,
    scope: TenantScope,
    publicId: string,
    query: MessageListQuery,
  ): Promise<MessagePage> {
    const owner = ownerOf(principal, scope);
    const conversation = await this.load(principal, scope, publicId);
    const binding = listBinding({
      resource: MESSAGES_CURSOR_RESOURCE,
      principal,
      filters: { conversation: { values: [conversation.publicId] } },
      sort: query.sort,
    });
    const decoded = decodeListCursor(this.codec, binding, query.cursor, 1);
    const afterSeq = decoded ? intKey(decoded.keys[0], 2_000_000_000) : undefined;
    const fetched = await this.conversations.listMessages(
      owner,
      conversation.id,
      afterSeq,
      query.limit + 1,
    );
    const decision = decideKeysetPage({
      fetched,
      limit: query.limit,
      keyOf: (row) => [String(row.seq)],
    });
    const page = fetched.slice(0, decision.rows);
    const turnIds = [...new Set(page.map((m) => m.turnId))];
    const executions = await this.executions.forTurns(owner, conversation.id, turnIds, 'replica');
    const confirmations = await this.confirmationViews.forExecutions(
      principal,
      owner,
      executions.filter((e) => e.status === 'pending_confirmation').map((e) => e.id),
      'replica',
    );
    const byTurn = groupByTurn(executions, confirmations);
    // Step AI-6 D2: the caller's ratings of the assistant messages of this page.
    const feedback = this.feedback
      ? await this.feedback.forMessages(
          owner,
          conversation.id,
          page.filter((m) => m.role === 'assistant').map((m) => m.id),
        )
      : new Map<bigint, MessageFeedbackView>();
    const hasAssistant = new Set(page.filter((m) => m.role === 'assistant').map((m) => m.turnId));
    const data: MessageListItem[] = page.map((m) => {
      const carries = m.role === 'assistant' || !hasAssistant.has(m.turnId);
      // A user message carries the executions only when its answer is not on this page and
      // the turn has no assistant message (failed or running turns).
      const shown =
        carries &&
        (m.role === 'assistant' || m.turn.status === 'failed' || m.turn.status === 'running')
          ? (byTurn.get(m.turnId) ?? [])
          : [];
      return {
        ...messageView(m, m.turn.publicId),
        turn: { id: m.turn.publicId, status: m.turn.status, errorCode: m.turn.errorCode },
        executions: shown,
        feedback: m.role === 'assistant' ? (feedback.get(m.id) ?? null) : null,
      };
    });
    return {
      data,
      nextCursor:
        decision.next === null ? null : encodeListCursor(this.codec, binding, decision.next),
    };
  }
}

/**
 * Executions per turn: a "more" page (no turn) belongs to the turn of its first ancestor that
 * has one.
 */
export function groupByTurn(
  rows: readonly ExecutionWithRefs[],
  confirmations: ReadonlyMap<bigint, ConfirmationView> = new Map(),
): Map<bigint, ExecutionView[]> {
  const byId = new Map(rows.map((r) => [r.id, r]));
  const turnOf = (row: ExecutionWithRefs): bigint | null => {
    let current: ExecutionWithRefs | undefined = row;
    for (let depth = 0; current && depth < 1000; depth += 1) {
      if (current.turnId !== null) return current.turnId;
      current =
        current.parentExecutionId === null ? undefined : byId.get(current.parentExecutionId);
    }
    return null;
  };
  const out = new Map<bigint, ExecutionView[]>();
  for (const row of rows) {
    const turn = turnOf(row);
    if (turn === null) continue;
    const list = out.get(turn) ?? [];
    list.push(executionView(row, confirmations.get(row.id) ?? null));
    out.set(turn, list);
  }
  return out;
}

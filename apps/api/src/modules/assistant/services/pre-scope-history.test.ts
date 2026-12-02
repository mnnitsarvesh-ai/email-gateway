/**
 * Step AI-7a (I28, review R1): assistant history written before the own-organization scope
 * (`assistant-system/1` … `/7`) by a platform user may hold other organizations' data. It is never
 * replayed to the model (the turn opens a new segment from the recap) and the retention job clears
 * its content turn by turn (child executions and decided confirmations included), leaving newer
 * turns, customer organizations and metadata alone.
 */
import { FakeProvider } from '@email-gateway/assistant';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { testUser } from '../../../../test/support/assistant-fixtures';
import { createAssistantHarness } from '../../../../test/support/assistant-harness';
import {
  OWN_ORGANIZATION_PROMPT_GENERATION,
  predatesOwnOrganizationScope,
  PRE_OWN_ORGANIZATION_PROMPT_VERSIONS,
} from '../domain/own-organization-scope';
import { ownerOf } from './conversation.service';
import type { LoopbackResult } from './loopback-client';

const ORG = 7001n;
/** Stands for another organization's data in a pre-scope tool result. */
const MARK = 'foreignorgmark42';

const markedPage = (): LoopbackResult => ({
  kind: 'response',
  status: 200,
  body: {
    data: [
      {
        id: '0193c000-0000-7000-8000-000000000001',
        name: `${MARK} policy`,
        status: 'active',
        direction: 'inbound',
      },
    ],
    nextCursor: 'cursor-2',
  },
});

/** One completed tool turn whose result carries MARK, then stamped with an older prompt. */
async function withOldTurn(kind: 'platform' | 'customer', promptVersion = 'assistant-system/7') {
  const principal = testUser({ organizationKind: kind });
  const h = createAssistantHarness({}, undefined, principal);
  h.world.enable(ORG);
  if (kind === 'platform') h.world.platformOrganizations.add(ORG);
  h.loopback.on('GET /api/v1/policies', () => markedPage());
  const owner = ownerOf(h.user, h.scope);
  const conversation = h.world.addConversation(owner);
  await h.ask(conversation.publicId, '/tool policy_management_list {}');
  const old = h.world.turns[0]!;
  expect(old.status).toBe('completed');
  expect(old.providerTranscript).toContain(MARK);
  old.promptVersion = promptVersion;
  return { h, owner, conversation, old };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('predatesOwnOrganizationScope', () => {
  it('is true for assistant-system/1..7 and unknown formats, false from /8 on', () => {
    expect(OWN_ORGANIZATION_PROMPT_GENERATION).toBe(8);
    for (let v = 1; v < 8; v += 1) {
      expect(predatesOwnOrganizationScope(`assistant-system/${v}`)).toBe(true);
    }
    expect(predatesOwnOrganizationScope('assistant-system/8')).toBe(false);
    expect(predatesOwnOrganizationScope('assistant-system/12')).toBe(false);
    expect(predatesOwnOrganizationScope('something-else')).toBe(true);
    expect(predatesOwnOrganizationScope(null)).toBe(true);
    expect(PRE_OWN_ORGANIZATION_PROMPT_VERSIONS).toEqual([
      'assistant-system/1',
      'assistant-system/2',
      'assistant-system/3',
      'assistant-system/4',
      'assistant-system/5',
      'assistant-system/6',
      'assistant-system/7',
    ]);
  });
});

describe('turn window after the scope change (no verbatim replay of pre-scope segments)', () => {
  it("opens a new segment from the recap for a platform user's pre-scope segment", async () => {
    const { h, conversation } = await withOldTurn('platform');
    const spy = vi.spyOn(FakeProvider.prototype, 'complete');
    await h.ask(conversation.publicId, '/text next answer');
    const input = JSON.stringify(spy.mock.calls[0]![0]);
    expect(input).not.toContain(MARK);
    expect(input).toContain('Conversation recap');
    expect(h.world.turns[1]).toMatchObject({ segment: 2, status: 'completed' });
    // The new segment holds only current-prompt turns: the turn after it replays it verbatim.
    spy.mockClear();
    await h.ask(conversation.publicId, '/text third answer');
    expect(h.world.turns[2]).toMatchObject({ segment: 2 });
    expect(JSON.stringify(spy.mock.calls[0]![0])).toContain('next answer');
  });

  it('keeps replaying a platform segment written under the current prompt', async () => {
    const { h, conversation } = await withOldTurn('platform', 'assistant-system/8');
    const spy = vi.spyOn(FakeProvider.prototype, 'complete');
    await h.ask(conversation.publicId, '/text next answer');
    expect(JSON.stringify(spy.mock.calls[0]![0])).toContain(MARK);
    expect(h.world.turns[1]).toMatchObject({ segment: 1 });
  });

  it("keeps replaying a customer user's older segment (always own-organization)", async () => {
    const { h, conversation } = await withOldTurn('customer');
    const spy = vi.spyOn(FakeProvider.prototype, 'complete');
    await h.ask(conversation.publicId, '/text next answer');
    expect(JSON.stringify(spy.mock.calls[0]![0])).toContain(MARK);
    expect(h.world.turns[1]).toMatchObject({ segment: 1 });
  });
});

/** Pre-scope history: the old turn's execution read the organization catalog (all organizations). */
function ranCrossOrganizationTool(
  h: { world: { executions: Array<{ turnId: bigint | null; operationId: string }> } },
  turnId: bigint,
): void {
  for (const e of h.world.executions)
    if (e.turnId === turnId) e.operationId = 'OrganizationsController_list_v1';
}

describe('AssistantRetentionService.purgePreScopePlatformContent', () => {
  it("clears a platform organization's pre-scope turns (and their child executions) only", async () => {
    const { h, owner, conversation, old } = await withOldTurn('platform');
    ranCrossOrganizationTool(h, old.id);
    // A next page continues the old list execution (no turn of its own).
    const listExecution = h.world.executions.find((e) => e.turnId === old.id)!;
    expect(listExecution.resultCard).not.toBeNull();
    await h.executions.more(
      h.user,
      h.scope,
      listExecution.publicId,
      { authorization: 'Bearer it', clientIp: null },
      new AbortController().signal,
    );
    const child = h.world.executions.find((e) => e.parentExecutionId === listExecution.id)!;
    expect(child.turnId).toBeNull();
    expect(child.resultCard).not.toBeNull();
    // A turn under the current prompt in the same conversation keeps its content.
    await h.ask(conversation.publicId, '/text kept answer');
    const current = h.world.turns[1]!;
    // Decided and pending confirmations of the old turn.
    const decided = { turnId: old.id, status: 'executed', request: {}, preconditions: {} };
    const pending = { turnId: old.id, status: 'pending', request: {}, preconditions: {} };
    h.world.confirmations.push(
      { ...confirmationRow(h, owner, conversation.id, 1n), ...decided } as never,
      { ...confirmationRow(h, owner, conversation.id, 2n), ...pending } as never,
    );

    expect(await h.retention.purgePreScopePlatformContent(1)).toBe(1);
    expect(old.providerTranscript).toBeNull();
    expect(
      h.world.messages.filter((m) => m.turnId === old.id).every((m) => m.content === null),
    ).toBe(true);
    for (const e of [listExecution, child]) {
      expect(e).toMatchObject({ resultCard: null, resultRefs: null, nextCursor: null });
      expect(e.decision).toBe('allowed');
    }
    const [k1, k2] = h.world.confirmations;
    expect(k1).toMatchObject({ request: null, preconditions: null, summary: null });
    expect(k2!.request).not.toBeNull();
    // Newer content and the conversation itself stay.
    expect(current.providerTranscript).not.toBeNull();
    expect(
      h.world.messages.filter((m) => m.turnId === current.id).every((m) => m.content !== null),
    ).toBe(true);
    const stored = h.world.conversations.find((c) => c.id === conversation.id)!;
    expect(stored.contentPurgedAt).toBeNull();
    expect(old.status).toBe('completed');
    // Idempotent; the pending confirmation is cleared once decided.
    expect(await h.retention.purgePreScopePlatformContent()).toBe(0);
    k2!.status = 'expired';
    expect(await h.retention.purgePreScopePlatformContent()).toBe(1);
    expect(k2).toMatchObject({ request: null, preconditions: null });
  });

  it('leaves customer organizations and current-prompt platform turns alone', async () => {
    const customer = await withOldTurn('customer');
    expect(await customer.h.retention.purgePreScopePlatformContent()).toBe(0);
    expect(customer.old.providerTranscript).toContain(MARK);

    const platform = await withOldTurn('platform', 'assistant-system/8');
    ranCrossOrganizationTool(platform.h, platform.old.id);
    expect(await platform.h.retention.purgePreScopePlatformContent()).toBe(0);
    expect(platform.old.providerTranscript).toContain(MARK);
  });

  it("keeps a platform user's pre-scope turns that used only own-organization tools", async () => {
    const { h, old } = await withOldTurn('platform');
    expect(await h.retention.purgePreScopePlatformContent()).toBe(0);
    expect(old.providerTranscript).toContain(MARK);
    const execution = h.world.executions.find((e) => e.turnId === old.id)!;
    expect(execution.resultCard).not.toBeNull();
  });

  it('runs in every retention run and right at start-up', async () => {
    const { h, old } = await withOldTurn('platform');
    ranCrossOrganizationTool(h, old.id);
    const result = await h.retention.runOnce();
    expect(result).toMatchObject({ preScopeTurnsPurged: 1 });
    expect(old.providerTranscript).toBeNull();

    const again = await withOldTurn('platform');
    ranCrossOrganizationTool(again.h, again.old.id);
    again.h.retention.onApplicationBootstrap();
    await again.h.retention.onModuleDestroy();
    expect(again.old.providerTranscript).toBeNull();
  });
});

function confirmationRow(
  h: ReturnType<typeof createAssistantHarness>,
  owner: ReturnType<typeof ownerOf>,
  conversationId: bigint,
  n: bigint,
) {
  return {
    id: h.world.id(),
    publicId: `0193e000-0000-7000-8000-00000000000${n}`,
    organizationId: owner.scope.organizationId,
    userId: owner.userId,
    conversationId,
    summary: { lines: [`${MARK} organization`] },
  };
}

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { sanitizeText } from '../results/sanitize';

/**
 * The versioned system prompt `assistant-system/8` (design 28 D7, D10; step AI-2 D9: writes are
 * proposals confirmed in a card; step AI-3 D11: rule 12, no self-service of authority, no
 * credentials, re-authentication for identity changes, the assistant's own settings; step AI-R
 * D10: rule 13, reports through `report_generate` and `report_send_email`; step AI-4 D12: rule
 * 14, ATO four eyes, re-authentication for weakening detection, platform-only operations, no
 * message content in DLP pattern tests; step AI-5 D11: rule 15, compliance and integrations:
 * portal-only content, disposal, hold release and key rotation, re-authentication for weakening
 * compliance changes, the provider wizard with server-filled impact tokens, no secrets in chat;
 * step AI-6 D9: rule 13 gains background reports, rule 16 pseudonymization placeholders; step
 * AI-7a D4, ADR-0111: the `# Scope` section limits the assistant to the signed-in user's own
 * organization for every role, platform operators and super administrators included, and rule
 * 14 lists what platform operators can still read).
 * `prompts/assistant-system-1.md` to `assistant-system-7.md` stay in the package because stored
 * turns reference their `prompt_version`. Layout, stable first for
 * prompt caching: the prompt text, then the catalogue index (stable per permission set and
 * registry version), then the volatile context block (organization, user, roles, current time,
 * time zone, registry version).
 */

export const PROMPT_VERSION = 'assistant-system/8';
export const PROMPT_FILE = 'assistant-system-8.md';
const PACKAGE_DIR = join(__dirname, '..', '..');

export interface PromptTemplate {
  version: string;
  text: string;
  sha256: string;
}

let cached: PromptTemplate | null = null;

export function loadSystemPromptTemplate(): PromptTemplate {
  if (cached) return cached;
  const text = readFileSync(join(PACKAGE_DIR, 'prompts', PROMPT_FILE), 'utf8').trim();
  cached = {
    version: PROMPT_VERSION,
    text,
    sha256: createHash('sha256').update(text).digest('hex'),
  };
  return cached;
}

export interface SystemPromptContext {
  organization: { name: string; publicId: string };
  user: { displayName: string };
  /** Role keys of the user. */
  roles: readonly string[];
  now: Date;
  /** The browser's IANA time zone from the turn body (validated by the api), or null. */
  timeZone: string | null;
  registryVersion: string;
  /** `renderCatalogueIndex(enabledTools(...))`. */
  catalogueIndex: string;
}

export interface SystemPrompt {
  version: string;
  text: string;
  /** SHA-256 of the template text (recorded per turn with the version). */
  templateSha256: string;
}

const line = (value: string, max = 120): string => sanitizeText(value.replace(/\s+/g, ' '), max);

/** Minute precision keeps the volatile block stable within a minute. */
function isoMinute(now: Date): string {
  return `${now.toISOString().slice(0, 16)}Z`;
}

export function buildSystemPrompt(context: SystemPromptContext): SystemPrompt {
  const template = loadSystemPromptTemplate();
  const catalogue = context.catalogueIndex.trim();
  const roles = context.roles.length > 0 ? context.roles.map((r) => line(r, 64)).join(', ') : '-';
  const text = [
    template.text,
    '',
    '# Catalogue index',
    '',
    catalogue.length > 0 ? catalogue : '(no tools are available to this user)',
    '',
    '# Context',
    '',
    `- Organization: ${line(context.organization.name)} (id ${line(context.organization.publicId, 64)})`,
    `- User: ${line(context.user.displayName)}`,
    `- Roles: ${roles}`,
    `- Current date-time (UTC): ${isoMinute(context.now)}`,
    `- User time zone: ${context.timeZone ? line(context.timeZone, 64) : 'unknown (use UTC)'}`,
    `- Tool registry version: ${line(context.registryVersion, 32)}`,
    '',
  ].join('\n');
  return { version: template.version, text, templateSha256: template.sha256 };
}

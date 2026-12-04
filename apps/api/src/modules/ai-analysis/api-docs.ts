import { ApiParam } from '@nestjs/swagger';
import { ASSISTANT_OWN_ORGANIZATION_ONLY } from '../../auth-contracts/assistant-origin';
import { ApiCodedError } from '../../http/coded-exception';
import { AI_ANALYSIS_ERROR_CODES as C } from './ai-analysis.errors';

/** OpenAPI helpers of the AI-assisted analysis routes (step ATP-8 A10, contracts §48). */

/** Every route is `@UserOnly()`: API keys answer `403 user_required`. */
export const ANALYSIS_USER_ONLY_RULE =
  ' Users only (API keys `403 user_required`); the organization always comes from your session.';

/** The advisory rule of every analysis answer. */
export const ADVISORY_RULE =
  ' The answer is advisory and returned once (`Cache-Control: no-store`; not stored): ' +
  '`generatedBy` `ai` (validated model output: every sentence cites evidence ids of the ' +
  'answer, URLs and markup removed, a contradicting benign recommendation dropped) or ' +
  '`template` (deterministic, no AI) with `fallbackReason` (`platform_override`, ' +
  '`ai_disabled`, `no_permission`, `not_authorized`, `authorization_expired`, ' +
  '`provider_not_authorized`, `provider_unavailable`, `budget_exhausted`, `provider_error`, ' +
  '`output_rejected`, `template_requested`). A failing AI gate is never an error. ' +
  'Recommendations are advice to a human (`manual: true`): nothing is executed. The model ' +
  'gets codes, levels, counts and verdicts only (with the `message_metadata` category also the ' +
  'From display name and address and domains, wrapped as untrusted text) — never a body, ' +
  'attachment content, URL path or query, recipient, note or record id. AI needs ' +
  '`ai_analysis:use` and an active, unexpired authorization of the feature for the platform ' +
  'provider and region that answers; per user AI_ANALYSIS_PER_USER_PER_MINUTE AI calls ' +
  '(`429 ai_analysis_rate_limited`), the assistant’s concurrency (`503 assistant_busy`) and ' +
  'daily token budgets apply. Each model call is audited `ai_analysis.generated` (hashes and ' +
  'counts, never text). Rate class `expensive`.';

export const ApiAnalysisForbidden = (
  extra: readonly string[] = [],
  description = '',
): MethodDecorator =>
  ApiCodedError(
    403,
    'Missing permission (`forbidden`), API key on a user-only route (`user_required`), MFA ' +
      'enrollment pending (`mfa_enrollment_required`)' +
      (description ? `, ${description}` : ''),
    ['forbidden', 'user_required', 'mfa_enrollment_required', ...extra],
  );

/** The 403 of an authorization write (MFA session, never under a platform override). */
export const ApiAuthorizationWriteForbidden = (): MethodDecorator =>
  ApiAnalysisForbidden(
    ['mfa_required', C.mfaRequired, C.userRequired, ASSISTANT_OWN_ORGANIZATION_ONLY],
    'an MFA session is needed (`mfa_required`), or you act under a platform override ' +
      '(`assistant_own_organization_only`)',
  );

export const ApiAnalysisUnavailable = (): MethodDecorator =>
  ApiCodedError(
    503,
    'The database returned an inconsistent read (`inconsistent_read`), a dependency is down ' +
      '(`service_unavailable`) or the assistant is at its concurrency limit (`assistant_busy`)',
    ['inconsistent_read', 'service_unavailable', 'assistant_busy'],
  );

export const ApiAuthorizationIdParam = (): MethodDecorator =>
  ApiParam({
    name: 'authorizationId',
    description: 'Authorization public id (UUID)',
    format: 'uuid',
  });

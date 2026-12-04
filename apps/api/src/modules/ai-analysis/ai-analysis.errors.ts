import { HttpStatus } from '@nestjs/common';
import { CodedHttpException } from '../../http/coded-exception';
import { RetryableCodedException } from '../assistant/assistant.errors';

/**
 * Stable error codes of the AI-assisted analysis (step ATP-8 A3, A4, A10; contracts §48).
 * Messages are fixed texts; details carry codes and ids only (never the reference text, a
 * reason or any analysis content). A failing AI gate is never an error: the response is the
 * template with a `fallbackReason` (HTTP 200).
 */
export const AI_ANALYSIS_ERROR_CODES = {
  rateLimited: 'ai_analysis_rate_limited',
  targetNotSupported: 'ai_analysis_target_not_supported',
  authorizationExists: 'ai_authorization_exists',
  authorizationNotActive: 'ai_authorization_not_active',
  authorizationNotFound: 'ai_authorization_not_found',
  providerNotOffered: 'ai_provider_not_offered',
  dataCategoryNotAllowed: 'ai_data_category_not_allowed',
  attestationRequired: 'ai_authorization_attestation_required',
  reviewDateInvalid: 'ai_authorization_review_date_invalid',
  userRequired: 'ai_analysis_user_required',
  mfaRequired: 'ai_analysis_mfa_required',
} as const;

const C = AI_ANALYSIS_ERROR_CODES;

const err = (
  status: HttpStatus,
  code: string,
  message: string,
  details: ConstructorParameters<typeof CodedHttpException>[3] = {},
): CodedHttpException => new CodedHttpException(status, code, message, details);

/** `429 ai_analysis_rate_limited` (AI_ANALYSIS_PER_USER_PER_MINUTE), with Retry-After. */
export const aiAnalysisRateLimited = (retryAfterSeconds: number): CodedHttpException =>
  new RetryableCodedException(
    HttpStatus.TOO_MANY_REQUESTS,
    C.rateLimited,
    'Too many AI analyses; retry in a moment',
    {},
    retryAfterSeconds,
  );

/** `422`: only `email_threat` incidents can be analysed in this step. */
export const aiAnalysisTargetNotSupported = (): CodedHttpException =>
  err(
    HttpStatus.UNPROCESSABLE_ENTITY,
    C.targetNotSupported,
    'This target cannot be analysed (only email threat incidents)',
  );

export const aiAuthorizationExists = (feature: string): CodedHttpException =>
  err(
    HttpStatus.CONFLICT,
    C.authorizationExists,
    'An active authorization exists for this feature; revoke it first',
    { feature },
  );

export const aiAuthorizationNotActive = (): CodedHttpException =>
  err(HttpStatus.CONFLICT, C.authorizationNotActive, 'The authorization is not active');

export const aiAuthorizationNotFound = (): CodedHttpException =>
  err(HttpStatus.NOT_FOUND, C.authorizationNotFound, 'Authorization not found');

export const aiProviderNotOffered = (): CodedHttpException =>
  err(
    HttpStatus.UNPROCESSABLE_ENTITY,
    C.providerNotOffered,
    'The platform does not offer this provider and region',
  );

export const aiDataCategoryNotAllowed = (): CodedHttpException =>
  err(
    HttpStatus.UNPROCESSABLE_ENTITY,
    C.dataCategoryNotAllowed,
    'The data categories must include security_facts and be allowed by the platform',
  );

export const aiAttestationRequired = (): CodedHttpException =>
  err(HttpStatus.UNPROCESSABLE_ENTITY, C.attestationRequired, 'The attestation must be given');

export const aiReviewDateInvalid = (maxDays: number): CodedHttpException =>
  err(
    HttpStatus.UNPROCESSABLE_ENTITY,
    C.reviewDateInvalid,
    'The review date must be in the future and within the maximum review period',
    { maxDays },
  );

/** Authorizations are user actions (never an API key). */
export const aiAnalysisUserRequired = (): CodedHttpException =>
  err(HttpStatus.FORBIDDEN, C.userRequired, 'This action requires a user session');

/** Service-level guard behind the controller's MFA decorator. */
export const aiAnalysisMfaRequired = (): CodedHttpException =>
  err(HttpStatus.FORBIDDEN, C.mfaRequired, 'This action requires an MFA-authenticated session');

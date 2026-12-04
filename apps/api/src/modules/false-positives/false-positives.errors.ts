import { HttpStatus } from '@nestjs/common';
import { CodedHttpException } from '../../http/coded-exception';

/**
 * Stable error codes of the false-positive review routes (step ATP-9 M5,
 * docs/plan/steps/48-atp-monitoring-acceptance.md). A source event of another organization, an
 * unknown one and one that is not a false-positive signal (a click with another decision, a
 * release of a non-policy entry, a false-negative feedback) all answer the same
 * `404 false_positive_not_found` (never 403).
 */
export const FALSE_POSITIVE_ERROR_CODES = {
  notFound: 'false_positive_not_found',
} as const;

export const falsePositiveNotFound = (): CodedHttpException =>
  new CodedHttpException(
    HttpStatus.NOT_FOUND,
    FALSE_POSITIVE_ERROR_CODES.notFound,
    'False-positive signal not found',
  );

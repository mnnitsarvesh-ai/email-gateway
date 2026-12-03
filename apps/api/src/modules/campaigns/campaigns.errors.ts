import { HttpStatus } from '@nestjs/common';
import { CodedHttpException } from '../../http/coded-exception';

/**
 * Stable error codes of the campaign routes (step ATP-5 C11). A campaign of another organization
 * answers the same `404 campaign_not_found` as an unknown id (never 403).
 */
export const CAMPAIGN_ERROR_CODES = {
  notFound: 'campaign_not_found',
} as const;

export const campaignNotFound = (): CodedHttpException =>
  new CodedHttpException(HttpStatus.NOT_FOUND, CAMPAIGN_ERROR_CODES.notFound, 'Campaign not found');

import { HttpStatus } from '@nestjs/common';
import { CodedHttpException } from '../../../http/coded-exception';

/** Stable error codes of the tenant threat indicators (step ATP-1 §6.2). */
export const TENANT_INDICATOR_ERRORS = {
  notFound: 'threat_indicator_not_found',
  exists: 'indicator_exists',
  conflict: 'ti_indicator_conflict',
  valueInvalid: 'ti_value_invalid',
  valueProtected: 'ti_value_protected',
  typeNotAllowed: 'ti_type_not_allowed',
  limit: 'ti_tenant_limit',
  bulkTooLarge: 'ti_bulk_too_large',
} as const;
const C = TENANT_INDICATOR_ERRORS;

/** Unknown id, another organization's indicator or a platform row: one answer (TI-I3). */
export const tenantIndicatorNotFound = (): CodedHttpException =>
  new CodedHttpException(HttpStatus.NOT_FOUND, C.notFound, 'No threat indicator with that id');

export const tenantIndicatorExists = (id: string | null): CodedHttpException =>
  new CodedHttpException(
    HttpStatus.CONFLICT,
    C.exists,
    'The normalized value is already one of your indicators',
    id === null ? {} : { id },
  );

export const tenantIndicatorConflict = (currentVersion: number): CodedHttpException =>
  new CodedHttpException(
    HttpStatus.CONFLICT,
    C.conflict,
    'The indicator changed since the version read; read it again and retry',
    { currentVersion },
  );

export const valueInvalid = (reason: string, message: string): CodedHttpException =>
  new CodedHttpException(HttpStatus.UNPROCESSABLE_ENTITY, C.valueInvalid, message, { reason });

export const valueProtected = (): CodedHttpException =>
  new CodedHttpException(
    HttpStatus.UNPROCESSABLE_ENTITY,
    C.valueProtected,
    'The value is one of the platform’s protected domains (or under or above one)',
  );

export const typeNotAllowed = (): CodedHttpException =>
  new CodedHttpException(
    HttpStatus.UNPROCESSABLE_ENTITY,
    C.typeNotAllowed,
    'Organizations can add url, domain, ip and cidr indicators only',
  );

export const tenantLimit = (limit: number): CodedHttpException =>
  new CodedHttpException(
    HttpStatus.CONFLICT,
    C.limit,
    'The organization has reached its threat indicator limit',
    { limit },
  );

export const bulkTooLarge = (max: number): CodedHttpException =>
  new CodedHttpException(
    HttpStatus.UNPROCESSABLE_ENTITY,
    C.bulkTooLarge,
    'Too many entries in one bulk request',
    { max },
  );

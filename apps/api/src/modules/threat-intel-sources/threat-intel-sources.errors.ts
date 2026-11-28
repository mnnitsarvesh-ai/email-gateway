import { HttpStatus } from '@nestjs/common';
import { CodedHttpException } from '../../http/coded-exception';

/** Stable error codes of the platform threat-intelligence source routes (step ATP-1 §6.2). */
export const TI_SOURCE_ERROR_CODES = {
  notFound: 'ti_source_not_found',
  exists: 'ti_source_exists',
  conflict: 'ti_source_conflict',
  licenceChanged: 'ti_source_licence_changed',
  licenceUnconfirmed: 'ti_source_licence_unconfirmed',
  licenceMissing: 'ti_source_licence_missing',
  configInvalid: 'ti_source_config_invalid',
  urlInvalid: 'ti_source_url_invalid',
  authInvalid: 'ti_source_auth_invalid',
  credentialMissing: 'ti_source_credential_missing',
  disabled: 'ti_source_disabled',
  enabled: 'ti_source_enabled',
  deleting: 'ti_source_deleting',
  runNotFound: 'ti_sync_run_not_found',
} as const;
const C = TI_SOURCE_ERROR_CODES;

export const sourceNotFound = (): CodedHttpException =>
  new CodedHttpException(HttpStatus.NOT_FOUND, C.notFound, 'Threat-intelligence source not found');

export const syncRunNotFound = (): CodedHttpException =>
  new CodedHttpException(HttpStatus.NOT_FOUND, C.runNotFound, 'Sync run not found');

export const sourceExists = (): CodedHttpException =>
  new CodedHttpException(HttpStatus.CONFLICT, C.exists, 'A source with this sourceKey exists');

/** `version` is not the current version; `currentVersion` is the version now. */
export const sourceConflict = (currentVersion: number): CodedHttpException =>
  new CodedHttpException(
    HttpStatus.CONFLICT,
    C.conflict,
    'The source changed since the version read; read it again and retry',
    { currentVersion },
  );

export const licenceChanged = (): CodedHttpException =>
  new CodedHttpException(
    HttpStatus.CONFLICT,
    C.licenceChanged,
    'The licence fields changed since they were read; review them and confirm again',
  );

export const licenceUnconfirmed = (): CodedHttpException =>
  new CodedHttpException(
    HttpStatus.CONFLICT,
    C.licenceUnconfirmed,
    'Enabling needs a recorded licence confirmation of the current licence fields',
  );

export const licenceMissing = (): CodedHttpException =>
  new CodedHttpException(
    HttpStatus.UNPROCESSABLE_ENTITY,
    C.licenceMissing,
    'Record the licence name or the terms note before confirming the licence',
  );

/** The config document does not validate for the source's format; `issues` name paths only. */
export const configInvalid = (issues: readonly string[]): CodedHttpException =>
  new CodedHttpException(
    HttpStatus.UNPROCESSABLE_ENTITY,
    C.configInvalid,
    'The source configuration is not valid for its format',
    { issues: issues.slice(0, 20).map((issue) => ({ issue })) },
  );

export const urlInvalid = (reason: string): CodedHttpException =>
  new CodedHttpException(HttpStatus.UNPROCESSABLE_ENTITY, C.urlInvalid, reason);

export const authInvalid = (field: string, reason: string): CodedHttpException =>
  new CodedHttpException(HttpStatus.UNPROCESSABLE_ENTITY, C.authInvalid, reason, { field });

export const credentialMissing = (): CodedHttpException =>
  new CodedHttpException(
    HttpStatus.UNPROCESSABLE_ENTITY,
    C.credentialMissing,
    'The source authenticates but has no credential; set it first',
  );

export const sourceDisabled = (): CodedHttpException =>
  new CodedHttpException(HttpStatus.CONFLICT, C.disabled, 'The source is disabled');

export const sourceEnabled = (): CodedHttpException =>
  new CodedHttpException(HttpStatus.CONFLICT, C.enabled, 'Disable the source before deleting it');

export const sourceDeleting = (): CodedHttpException =>
  new CodedHttpException(
    HttpStatus.CONFLICT,
    C.deleting,
    'The source is being deleted (its rows are purged by the intel-worker)',
  );

import { z } from 'zod';
import type { RequestBody } from '@/lib/api/types';
import { enumOf, futureDay, futureDayProblem, lineList, text } from './fields';
import {
  TRUSTED_KINDS,
  dayOf,
  endOfDayIso,
  listOf,
  sameList,
  textOf,
  type ProtectedBrand,
  type TrustedRelationship,
} from './model';

/**
 * Forms of the step ATP-7 G12 editors (docs/plan/steps/46-atp-bec-impersonation-ato.md):
 * protected brands and trusted relationships. Strict zod schemas mirror the OpenAPI request
 * bodies; update bodies carry `version` and only the changed fields. The API normalizes names,
 * addresses and domains and decides every rule (one-word names ≥ 4 characters, free-mail
 * domains, tenant recipients, the 365-day expiry bound).
 */

// ---------------------------------------------------------------------------------------------
// Protected brands (POST /bec/protected-brands, PATCH /bec/protected-brands/{id})
// ---------------------------------------------------------------------------------------------

export const brandSchema = z
  .object({
    name: text(2, 128, 'Enter the brand name'),
    aliases: lineList({ max: 10, itemMin: 2, itemMax: 128, noun: 'aliases' }),
    domains: lineList({ max: 20, itemMax: 253, check: 'domain', noun: 'domains', one: 'domain' }),
    enabled: z.boolean(),
  })
  .strict();
export type BrandInput = z.infer<typeof brandSchema>;

export function brandDefaults(brand?: ProtectedBrand): BrandInput {
  return {
    name: brand?.name ?? '',
    aliases: textOf(brand?.aliases),
    domains: textOf(brand?.domains),
    enabled: brand?.enabled ?? true,
  };
}

export function brandCreateBody(
  values: BrandInput,
): RequestBody<'BecProtectedBrandsController_create_v1'> {
  return {
    name: values.name,
    aliases: listOf(values.aliases),
    domains: listOf(values.domains),
    enabled: values.enabled,
  };
}

export function brandUpdateBody(
  brand: ProtectedBrand,
  values: BrandInput,
): RequestBody<'BecProtectedBrandsController_update_v1'> {
  const aliases = listOf(values.aliases);
  const domains = listOf(values.domains);
  return {
    version: brand.version,
    ...(values.name !== brand.name ? { name: values.name } : {}),
    ...(!sameList(aliases, brand.aliases) ? { aliases } : {}),
    ...(!sameList(domains, brand.domains) ? { domains } : {}),
    ...(values.enabled !== brand.enabled ? { enabled: values.enabled } : {}),
  };
}

// ---------------------------------------------------------------------------------------------
// Trusted relationships (POST /bec/trusted-relationships, PATCH /bec/trusted-relationships/{id})
// ---------------------------------------------------------------------------------------------

const ADDRESS = /^[^\s@]+@[^\s@]+$/;

export const relationshipSchema = z
  .object({
    senderKind: enumOf(TRUSTED_KINDS),
    senderValue: text(3, 320, 'Enter an address or a domain'),
    recipientAddress: text(3, 320, 'Enter the recipient address'),
    reason: text(1, 512, 'Enter a reason'),
    expiresOn: futureDay({ required: 'Choose when the relationship ends' }),
  })
  .strict()
  .superRefine((values, ctx) => {
    if (values.senderKind === 'address' && !ADDRESS.test(values.senderValue)) {
      ctx.addIssue({
        code: 'custom',
        path: ['senderValue'],
        message: 'Enter an address such as name@example.com',
      });
    }
    if (
      values.senderKind === 'domain' &&
      (values.senderValue.includes('@') || /\s/.test(values.senderValue))
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['senderValue'],
        message: 'Enter a domain such as example.com',
      });
    }
    if (!ADDRESS.test(values.recipientAddress)) {
      ctx.addIssue({
        code: 'custom',
        path: ['recipientAddress'],
        message: 'Enter an address such as finance@your-domain.com',
      });
    }
  });
export type RelationshipInput = z.infer<typeof relationshipSchema>;

export const RELATIONSHIP_DEFAULTS: RelationshipInput = {
  senderKind: 'domain',
  senderValue: '',
  recipientAddress: '',
  reason: '',
  expiresOn: '',
};

export function relationshipCreateBody(
  values: RelationshipInput,
): RequestBody<'BecTrustedRelationshipsController_create_v1'> {
  return {
    senderKind: values.senderKind,
    senderValue: values.senderValue,
    recipientAddress: values.recipientAddress,
    reason: values.reason,
    expiresAt: endOfDayIso(values.expiresOn),
  };
}

/** Reason and expiry only: sender and recipient are fixed (delete and add instead). */
export function relationshipEditSchema(relationship: Pick<TrustedRelationship, 'expiresAt'>) {
  const original = dayOf(relationship.expiresAt);
  return z
    .object({ reason: text(1, 512, 'Enter a reason'), expiresOn: z.string() })
    .strict()
    .superRefine((values, ctx) => {
      if (values.expiresOn === original) return;
      const problem = futureDayProblem(values.expiresOn, false, 'Choose when it ends');
      if (problem) ctx.addIssue({ code: 'custom', path: ['expiresOn'], message: problem });
    });
}
export type RelationshipEditInput = z.infer<ReturnType<typeof relationshipEditSchema>>;

export function relationshipEditDefaults(relationship: TrustedRelationship): RelationshipEditInput {
  return { reason: relationship.reason, expiresOn: dayOf(relationship.expiresAt) };
}

export function relationshipUpdateBody(
  relationship: TrustedRelationship,
  values: RelationshipEditInput,
): RequestBody<'BecTrustedRelationshipsController_update_v1'> {
  return {
    version: relationship.version,
    ...(values.reason !== relationship.reason ? { reason: values.reason } : {}),
    ...(values.expiresOn !== dayOf(relationship.expiresAt)
      ? { expiresAt: endOfDayIso(values.expiresOn) }
      : {}),
  };
}

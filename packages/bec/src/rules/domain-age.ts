import { computeAlignment } from '../identity/alignment';
import { isFreemailDomain, normalizeExtraDomains } from '../identity/freemail';
import { parseEnvelopeAddress, parseMailboxList } from '../identity/mailbox';
import { registrableDomainOf } from '@email-gateway/url-security';
import type { BecStaticData } from '../static-data';
import { findTrustedRelationship, findTrustedSender } from './trust';
import type { BecAuthInput, BecEnvelope, BecHeaders, BecTenantData } from './types';

/**
 * Sender-domain age eligibility (step ATP-7 G3): the From registrable domain an inbound message
 * should be looked up for (one RDAP lookup per message), or null when it is skipped — not
 * inbound, no From domain, a tenant, vendor, free-mail or platform-brand official domain, or the
 * message already has an authenticated trusted sender (T1) or relationship (T3). Pure.
 */
export function senderDomainAgeTarget(
  input: {
    headers: BecHeaders;
    envelope: Pick<BecEnvelope, 'direction' | 'envelopeFrom' | 'recipients'>;
    auth: BecAuthInput;
    tenant: BecTenantData;
  },
  data: Pick<BecStaticData, 'brands' | 'freemail'>,
  now: Date,
): string | null {
  if (input.envelope.direction !== 'inbound') return null;
  let fromValue: string | null = null;
  for (const [name, values] of Object.entries(input.headers)) {
    if (name.toLowerCase() === 'from') {
      fromValue = values[0] ?? null;
      break;
    }
  }
  const from = parseMailboxList(fromValue).mailboxes.find((m) => m.address !== null) ?? null;
  if (!from?.domain) return null;
  const fromReg = registrableDomainOf(from.domain);
  if (!fromReg) return null;
  if (normalizeExtraDomains(input.tenant.tenantDomains).has(fromReg)) return null;
  if (input.tenant.vendors.some((v) => normalizeExtraDomains(v.domains).has(fromReg))) return null;
  if (
    isFreemailDomain(
      fromReg,
      data.freemail,
      normalizeExtraDomains(input.tenant.freemailExtraDomains),
    )
  ) {
    return null;
  }
  if (data.brands.some((b) => b.officialDomains.includes(fromReg))) return null;
  const authRow = input.auth.state === 'available' ? input.auth.row : null;
  const authenticated = computeAlignment(
    authRow,
    from.domain,
    parseEnvelopeAddress(input.envelope.envelopeFrom)?.domain ?? null,
  ).authenticatedAsFrom;
  if (authenticated) {
    const context = { fromAddress: from.address!.toLowerCase(), fromReg, now };
    if (findTrustedSender(input.tenant.trustedSenders, context)) return null;
    if (
      findTrustedRelationship(
        input.tenant.trustedRelationships ?? [],
        input.envelope.recipients,
        context,
      )
    ) {
      return null;
    }
  }
  return fromReg;
}

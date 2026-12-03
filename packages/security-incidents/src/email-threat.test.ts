import { describe, expect, it } from 'vitest';
import {
  emailThreatIncidentHandler,
  emailThreatTitleCode,
  escalationSeverity,
  incidentReasonCodesOf,
} from './email-threat';
import { IncidentCategoryRegistry } from './registry';

describe('emailThreatIncidentHandler (step ATP-4 A6)', () => {
  it('declares category email_threat, subject message and the threat_incidents permissions', () => {
    const handler = emailThreatIncidentHandler();
    expect(handler.category).toBe('email_threat');
    // Step ATP-5 C7: campaign subjects.
    expect(handler.subjectTypes).toEqual(['message', 'campaign']);
    expect(handler.permissions).toEqual({
      read: 'threat_incidents:read',
      manage: 'threat_incidents:manage',
    });
    expect(handler.feedbackSchema).toBeNull();
    expect(handler.onTransition).toBeUndefined();
    const registry = new IncidentCategoryRegistry([handler]);
    expect(registry.categoriesReadableBy(['ato:read'])).toEqual([]);
    expect(registry.categoriesReadableBy(['threat_incidents:read'])).toEqual(['email_threat']);
  });

  it('refuses a malformed or foreign subject reference without a query', async () => {
    const handler = emailThreatIncidentHandler();
    const tx = {} as never;
    expect(await handler.resolveSubject(tx, 1n, { type: 'ato_account', publicId: 'x' })).toBeNull();
    expect(await handler.resolveSubject(tx, 1n, { type: 'message', publicId: 'nope' })).toBeNull();
  });
});

describe('ESCALATE helpers (A5)', () => {
  it('severity: explicit, else the ATP severity, else medium', () => {
    expect(escalationSeverity('critical', 'low')).toBe('critical');
    expect(escalationSeverity(null, 'high')).toBe('high');
    expect(escalationSeverity(null, null)).toBe('medium');
  });

  it('keeps at most 16 well-formed reason codes and builds the title code', () => {
    const codes = Array.from({ length: 20 }, (_, i) => `risk.signal.s${i}`);
    expect(incidentReasonCodesOf([...codes, 'Bad Code', 'risk.signal.s0'])).toEqual(
      codes.slice(0, 16),
    );
    expect(emailThreatTitleCode('phishing')).toBe('atp.phishing');
    expect(emailThreatTitleCode('dlp_violation')).toBe('atp.dlp_violation');
    expect(emailThreatTitleCode(null)).toBe('atp.escalated');
  });
});

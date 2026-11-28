import { randomBytes } from 'node:crypto';
import { generateExportSigningKeyPair } from '@email-gateway/archive';

/**
 * Step 6.1 D8: global API limits high enough that no existing e2e suite reaches them. Suites that
 * test the limiter pass their own lower values after spreading these.
 */
export const TEST_GENEROUS_RATE_LIMITS: Readonly<Record<string, string>> = Object.freeze({
  API_RATE_PRINCIPAL_PER_MINUTE: '10000',
  API_RATE_TENANT_DEFAULT_PER_MINUTE: '100000',
  API_RATE_TENANT_MIN_PER_MINUTE: '100000',
  API_RATE_TENANT_MAX_PER_MINUTE: '1000000',
  API_RATE_SENSITIVE_PER_MINUTE: '600',
  API_RATE_EXPENSIVE_PER_MINUTE: '600',
});

/**
 * Keys without a default that every test building a full `ApiConfig` spreads into its env
 * object. Domain onboarding keys (design D16 of step 2.1) that every test building a full `ApiConfig`
 * spreads into its env object. `GATEWAY_MX_HOSTS` and `GATEWAY_SPF_INCLUDE` have no default, and
 * background domain jobs are off so no test checks DNS on a timer. `.test` names only: no test
 * resolves a public DNS name.
 */
export const TEST_DOMAIN_ENV: Record<string, string> = {
  GATEWAY_MX_HOSTS: '10:mx1.mail-gateway.test,20:mx2.mail-gateway.test',
  GATEWAY_SPF_INCLUDE: '_spf.mail-gateway.test',
  DOMAIN_BACKGROUND_JOBS_ENABLED: 'false',
  // Step 4.5 D16: the evidence key-encryption key is required (a fresh key per test process).
  DLP_EVIDENCE_KEY: randomBytes(32).toString('hex'),
  // Step 5.3 Q12: the download-token HMAC key is required (a fresh key per test process).
  QUARANTINE_DOWNLOAD_TOKEN_KEY: randomBytes(32).toString('hex'),
  // Step 6.1 D3: the v1 cursor HMAC key is required (a fresh key per test process).
  API_CURSOR_KEY: randomBytes(32).toString('hex'),
  // Step 6.2 W7: the webhook secret encryption key is required (a fresh key per test process).
  WEBHOOK_SECRET_ENCRYPTION_KEY: randomBytes(32).toString('hex'),
  // Step 8.1 §4.8: the archive root key, the download-token HMAC key and the export signing
  // public key are required (fresh per test process; generated, never committed).
  ARCHIVE_ROOT_KEY: randomBytes(32).toString('hex'),
  ARCHIVE_DOWNLOAD_TOKEN_KEY: randomBytes(32).toString('hex'),
  ARCHIVE_EXPORT_SIGNING_PUBLIC_KEY: generateExportSigningKeyPair().publicKey,
  // Step 8.2 §4.4: the provider credential, impact-token and route-token keys are required (fresh
  // per test process) and the setup-guide gateway values have no default (documentation values).
  PROVIDER_CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString('hex'),
  PROVIDER_IMPACT_TOKEN_KEY: randomBytes(32).toString('hex'),
  PROVIDER_ROUTE_TOKEN_KEY: randomBytes(32).toString('hex'),
  GATEWAY_EGRESS_NETWORKS: '192.0.2.10/32,2001:db8::10/128',
  GATEWAY_RELAY_HOSTS: 'out1.mail-gateway.test,out2.mail-gateway.test',
  GATEWAY_RELAY_TLS_NAME: 'out.mail-gateway.test',
  // Step 8.6 §4.4: journal intake on (a `.test` intake domain, a fresh address secret).
  JOURNAL_INTAKE_DOMAIN: 'journal.gateway.test',
  JOURNAL_INTAKE_ADDRESS_SECRET: randomBytes(32).toString('hex'),
  // Step ATP-1 TI11: the source credential encryption key is required (fresh per test process);
  // the protected domains are the documentation gateway hosts.
  THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY: randomBytes(32).toString('hex'),
  TI_PROTECTED_DOMAINS: 'mail-gateway.test,journal.gateway.test',
  ...TEST_GENEROUS_RATE_LIMITS,
};

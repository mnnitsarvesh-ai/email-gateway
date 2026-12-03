/**
 * @email-gateway/url-security (docs/plan/steps/11-url-protection.md, ADR-0029..0032): URL
 * extraction, normalization, lookalike detection, the SSRF guard / restricted resolver / guarded
 * fetcher / egress proxy, reputation providers with the authenticated cache, landing features,
 * the verdict map url-map/3 (step ATP-1 TI6, step ATP-3 SA12), the suspicious-TLD list and the
 * path/query heuristics (step ATP-3 SA7, SA8), click tokens and the streaming URL rewriter, CIDR
 * indicators (TI2) and the guarded GET client of feed syncs (TI10). No Nest, no Prisma: database
 * access is injected.
 */
export * from './extract';
export * from './heuristics';
export * from './landing';
export * from './lookalike';
export * from './net';
export * from './normalize';
export * from './qr';
export * from './reputation';
export * from './rewrite';
export * from './tld';
export * from './token';
export * from './verdict';

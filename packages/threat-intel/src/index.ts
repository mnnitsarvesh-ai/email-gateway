/**
 * @email-gateway/threat-intel (docs/plan/steps/39-atp-threat-intelligence.md TI1–TI5, TI9–TI12;
 * ADR-0108 … ADR-0110): the feed framework (`FeedProvider`, `ti-source-config/1`, adapters for
 * plain lists, CSV, JSON, STIX 2.1 / TAXII 2.1 and MISP feeds over the guarded GET client),
 * normalization and the diff planner of the intel-worker, the source credential cipher, and the
 * lookup path shared by every consumer: the echo-checked `IntelRepository`, the cache
 * generations, the HMAC-authenticated `CachedIntelQuery` and sightings. No Nest; Prisma and Redis
 * are injected.
 */
export * from './adapters';
export * from './cache';
export * from './cipher';
export * from './config';
export * from './consumer-config';
export * from './diff';
export * from './generations';
export * from './normalize';
export * from './repository';
export * from './sightings';
export * from './types';

import type { TiSourceFormat } from '@email-gateway/security-contracts';
import type { FeedProvider } from '../types';
import { CsvAdapter } from './csv';
import { JsonAdapter } from './json';
import { MispFeedAdapter } from './misp';
import { PlainListAdapter } from './plain-list';
import { StixTaxiiAdapter } from './stix';

export * from './csv';
export * from './csv-parser';
export * from './fields';
export * from './json';
export * from './misp';
export * from './plain-list';
export * from './stix';
export * from './stix-pattern';
export * from './stream';

/** One adapter per format (TI1, TI10). */
export function createFeedProviders(): Readonly<Record<TiSourceFormat, FeedProvider>> {
  return Object.freeze({
    plain_list: new PlainListAdapter(),
    csv: new CsvAdapter(),
    json: new JsonAdapter(),
    stix_taxii: new StixTaxiiAdapter(),
    misp_feed: new MispFeedAdapter(),
  });
}

/** The adapter of a format. */
export function feedProviderFor(format: TiSourceFormat): FeedProvider {
  return createFeedProviders()[format];
}

/**
 * Regenerates integration/fixtures/assistant-report.html.fixture: a real assistant report (all sections, synthetic
 * `.test` data) rendered by `renderReportHtml(buildReportModel(...))` of @email-gateway/assistant,
 * with the package's own test fixtures. Run after a template change:
 *
 *   pnpm --filter @email-gateway/report-renderer run fixture:report
 *
 * (not .html, so the repository formatter leaves the bytes alone; runs this file with the assistant package's tsx; the fixture is committed so the renderer's
 * integration suite does not depend on the assistant package being built).
 */
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  FIXTURE_GENERATED_AT,
  FIXTURE_ORGANIZATION,
  okResults,
  WINDOW_7D,
} from '../../../packages/assistant/src/reports/fixtures.test-support';
import { renderReportHtml } from '../../../packages/assistant/src/reports/html';
import { buildReportModel } from '../../../packages/assistant/src/reports/model';
import { REPORT_SECTIONS } from '../../../packages/assistant/src/reports/types';

const html = renderReportHtml(
  buildReportModel(okResults(), {
    window: WINDOW_7D,
    generatedAt: FIXTURE_GENERATED_AT,
    organizationName: FIXTURE_ORGANIZATION,
    sections: REPORT_SECTIONS,
  }),
);
const target = join(__dirname, '..', 'integration', 'fixtures', 'assistant-report.html.fixture');
writeFileSync(target, html, 'utf8');
console.log(`wrote ${target} (${Buffer.byteLength(html)} bytes)`);

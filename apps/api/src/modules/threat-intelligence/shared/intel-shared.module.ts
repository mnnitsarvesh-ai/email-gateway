import { Module } from '@nestjs/common';
import { IntelGate, IntelGenerationWriter } from './intel-gate.service';

/**
 * Step ATP-1 (docs/plan/steps/39-atp-threat-intelligence.md TI5, TI9): the gate thresholds and the
 * cache-generation writer shared by the platform catalog (scans module), the platform sources and
 * the tenant indicators.
 */
@Module({
  providers: [IntelGate, IntelGenerationWriter],
  exports: [IntelGate, IntelGenerationWriter],
})
export class IntelSharedModule {}

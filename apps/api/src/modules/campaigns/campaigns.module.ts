import { Module } from '@nestjs/common';
import { MessagesModule } from '../messages/messages.module';
import { CampaignsController } from './controllers/campaigns.controller';
import { CampaignsReadRepository } from './repositories/campaigns-read.repository';
import { CampaignsService } from './services/campaigns.service';

/**
 * Tenant threat campaigns, api side (step ATP-5 C11, docs/plan/steps/45-atp-campaign-correlation.md;
 * ADR-0117): read-only replica routes over the campaigns the policy-engine `campaigns` role
 * correlates (list, detail, member messages in the Email Explorer summary shape, indicators,
 * timeline). The member messages are read through the messages module's repository.
 */
@Module({
  imports: [MessagesModule],
  controllers: [CampaignsController],
  providers: [CampaignsReadRepository, CampaignsService],
  // Step ATP-8 (A1): the AI-assisted analysis's campaign facts.
  exports: [CampaignsService],
})
export class CampaignsModule {}

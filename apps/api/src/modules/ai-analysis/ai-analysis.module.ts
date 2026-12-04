import { Module } from '@nestjs/common';
import { AssistantModule } from '../assistant/assistant.module';
import { CampaignsModule } from '../campaigns/campaigns.module';
import { IncidentsModule } from '../incidents/incidents.module';
import { MessagesModule } from '../messages/messages.module';
import { AiAnalysisController } from './controllers/ai-analysis.controller';
import { AiAuthorizationsController } from './controllers/ai-authorizations.controller';
import { CampaignFactsSource } from './domain/campaign-facts';
import { IncidentFactsSource } from './domain/incident-facts';
import { MessageFactsSource } from './domain/message-facts';
import { AiAuthorizationsRepository } from './repositories/ai-authorizations.repository';
import { AiAnalysisMetrics } from './services/ai-analysis-metrics';
import { AiAnalysisService } from './services/ai-analysis.service';
import { AiAuthorizationService } from './services/ai-authorization.service';

/**
 * AI-assisted analysis (step ATP-8, docs/plan/steps/47-atp-ai-assisted-analysis.md; ADR-0119):
 * advisory, evidence-cited summaries of messages, incidents and campaigns through the AI
 * assistant's provider layer (`AssistantModule` exports the router, limits, usage and settings;
 * no third LLM client), gated per feature by an MFA-recorded, audited authorization
 * (`ai_feature_authorizations`), with a deterministic template whenever AI is off, not
 * authorized or fails. The facts come from the messages, incidents and campaigns read services
 * with the caller's principal (their checks stay the authority). Synchronous and on demand: no
 * queue, no worker, no stored outputs. Routes (contracts §48, tag `ai-analysis`, users only):
 * status, the three analyses and the authorization list, grant and revoke.
 */
@Module({
  imports: [AssistantModule, MessagesModule, IncidentsModule, CampaignsModule],
  controllers: [AiAnalysisController, AiAuthorizationsController],
  providers: [
    AiAuthorizationsRepository,
    AiAuthorizationService,
    AiAnalysisMetrics,
    MessageFactsSource,
    IncidentFactsSource,
    CampaignFactsSource,
    AiAnalysisService,
  ],
  exports: [AiAnalysisService, AiAuthorizationService],
})
export class AiAnalysisModule {}

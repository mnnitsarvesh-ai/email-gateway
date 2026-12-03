import { CampaignPageView } from '@/features/campaigns';

/** One threat campaign with its tabs (step ATP-5 C12). */
export default async function CampaignRoute({
  params,
}: {
  params: Promise<{ campaignId: string }>;
}) {
  const { campaignId } = await params;
  return <CampaignPageView campaignId={campaignId} />;
}

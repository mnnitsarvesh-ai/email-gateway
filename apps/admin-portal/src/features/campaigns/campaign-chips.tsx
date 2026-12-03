'use client';

import Link from 'next/link';
import { useApiQuery } from '@/lib/api/hooks';
import { useCan } from '@/lib/auth/me';
import { campaignHref } from '@/features/messages/links';
import { kindLabel } from './model';

/**
 * Email Details: the threat campaigns the message belongs to (step ATP-5 C12) as chips linking
 * to the campaign pages, from `GET /campaigns?messageId=` (at most 5). Nothing without
 * `threat_campaigns:read`.
 */
export function CampaignChips({ messageId }: { messageId: string }) {
  const can = useCan('CampaignsController_list_v1');
  const query = useApiQuery(
    'CampaignsController_list_v1',
    { query: { messageId, limit: '5', sort: '-lastSeenAt' } },
    { enabled: can },
  );
  if (!can) return null;
  if (query.isLoading) return <span className="text-xs text-muted-foreground">Loading …</span>;
  if (query.error) return <span className="text-xs text-muted-foreground">Unavailable</span>;
  const campaigns = query.data?.data ?? [];
  if (campaigns.length === 0) return <span className="text-muted-foreground">None</span>;
  return (
    <ul className="flex flex-wrap gap-1" aria-label="Campaigns of this message">
      {campaigns.map((c) => (
        <li key={c.id}>
          <Link
            href={campaignHref(c.id)}
            className="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs text-primary underline-offset-2 hover:underline"
          >
            {kindLabel(c.seedKind)} · {c.severity}
            <span className="sr-only">{`, campaign ${c.id}`}</span>
          </Link>
        </li>
      ))}
    </ul>
  );
}

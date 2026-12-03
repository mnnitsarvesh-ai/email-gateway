/** Internal routes of the mail pages (design §3.1; linked from notification e-mails). */
export function messageHref(messageId: string): string {
  return `/messages/${encodeURIComponent(messageId)}`;
}

export function scansHref(messageId: string): string {
  return `${messageHref(messageId)}/scans`;
}

/** A section of the email details (step 7.2 §3.6: `?section=` and, for scan sections, `round`). */
export function detailSectionHref(messageId: string, section: string, round?: number): string {
  const params = new URLSearchParams();
  if (section !== 'summary') params.set('section', section);
  if (round !== undefined) params.set('round', String(round));
  const query = params.toString();
  return query ? `${messageHref(messageId)}?${query}` : messageHref(messageId);
}

/** Attachment analysis search by hash (WP3 page `/attachments?sha256=`). */
export function attachmentSearchHref(sha256: string): string {
  return `/attachments?sha256=${encodeURIComponent(sha256)}`;
}

/** Step ATP-5 C12: a threat campaign's page (`/campaigns/<id>`, optional tab). */
export function campaignHref(campaignId: string, tab?: string): string {
  const base = `/campaigns/${encodeURIComponent(campaignId)}`;
  return tab && tab !== 'overview' ? `${base}?tab=${encodeURIComponent(tab)}` : base;
}

/** Step ATP-5 C12: the Email Explorer filtered to a campaign’s member messages (30 days). */
export function campaignMessagesHref(campaignId: string): string {
  return `/messages?campaign=${encodeURIComponent(campaignId)}&range=30d`;
}

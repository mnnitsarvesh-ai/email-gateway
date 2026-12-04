'use client';

import Link from 'next/link';
import { useEffect, useId, useState } from 'react';
import { DateTime } from '@/components/domain';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group';
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { Textarea } from '@/components/ui/textarea';
import { useApiMutation } from '@/lib/api/hooks';
import { humanize } from '@/lib/format';
import { CodeList, DetailList } from '@/features/messages/controls';
import { messageHref } from '@/features/messages/links';
import {
  type FalsePositiveCandidate,
  FP_NOTE_MAX,
  FP_VERDICTS,
  type FpVerdict,
  SOURCE_LABELS,
  tuningLinks,
  VERDICT_DESCRIPTIONS,
  VERDICT_LABELS,
} from './model';

/**
 * The review drawer of one candidate (step ATP-9 M8): the content-free facts, links to Email
 * Details and to the tuning pages, and the decision form (verdict radio, optional note, save).
 * Rendered only for holders of `false_positives:review`; the API decides
 * (`PUT /false-positives/{source}/{sourceId}/review`, idempotent).
 */
export function ReviewDrawer({
  candidate,
  onOpenChange,
}: {
  candidate: FalsePositiveCandidate | null;
  onOpenChange: (open: boolean) => void;
}) {
  return (
    <Sheet open={candidate !== null} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        className="w-full max-w-none gap-0 overflow-y-auto p-0 sm:w-[min(36rem,92vw)] sm:max-w-none"
      >
        <SheetHeader className="border-b pr-12">
          <SheetTitle>Review false-positive signal</SheetTitle>
          <SheetDescription>
            Record whether the detection was wrong. The decision is audited and never changes the
            message, the quarantine entry or a policy.
          </SheetDescription>
        </SheetHeader>
        {candidate ? (
          <ReviewForm key={candidate.id} candidate={candidate} onDone={() => onOpenChange(false)} />
        ) : null}
      </SheetContent>
    </Sheet>
  );
}

function ReviewForm({
  candidate,
  onDone,
}: {
  candidate: FalsePositiveCandidate;
  onDone: () => void;
}) {
  const noteId = useId();
  const verdictLabelId = useId();
  const [verdict, setVerdict] = useState<FpVerdict | ''>(candidate.review?.verdict ?? '');
  const [note, setNote] = useState(candidate.review?.note ?? '');
  const [message, setMessage] = useState<string | null>(null);
  useEffect(() => setMessage(null), [verdict, note]);
  const mutation = useApiMutation('FalsePositivesController_review_v1', {
    successMessage: 'Review saved.',
    invalidates: ['FalsePositivesController_list_v1', 'ReportsController_falsePositives_v1'],
  });
  const save = async () => {
    if (verdict === '') {
      setMessage('Choose a verdict.');
      return;
    }
    const trimmed = note.trim();
    const outcome = await mutation.submit({
      path: { source: candidate.source, sourceId: candidate.sourceId },
      body: { verdict, note: trimmed === '' ? null : trimmed },
    });
    if (outcome.ok) onDone();
    else setMessage(outcome.error.message);
  };
  const links = tuningLinks(candidate);
  return (
    <div className="grid min-w-0 gap-5 p-4">
      <DetailList
        items={[
          { label: 'Signal', value: SOURCE_LABELS[candidate.source] },
          { label: 'Detector', value: humanize(candidate.detector) },
          { label: 'Occurred', value: <DateTime value={candidate.occurredAt} /> },
          {
            label: 'Reason codes',
            value: <CodeList codes={candidate.reasonCodes} emptyLabel="No codes" />,
          },
          {
            label: 'Release',
            hidden: !candidate.detail.releaseMode,
            value: `${humanize(candidate.detail.releaseMode ?? '')} · ${humanize(candidate.detail.releaseStatus ?? '')}`,
          },
          {
            label: 'Click verdict',
            hidden: candidate.source !== 'url_warn_continue',
            value: candidate.detail.clickVerdict ? humanize(candidate.detail.clickVerdict) : '—',
          },
          {
            label: 'Current review',
            hidden: !candidate.review,
            value: candidate.review ? (
              <span>
                {VERDICT_LABELS[candidate.review.verdict]}
                {candidate.review.reviewedBy ? ` by ${candidate.review.reviewedBy.name}` : ''},{' '}
                <DateTime value={candidate.review.reviewedAt} />
              </span>
            ) : null,
          },
        ]}
      />
      <nav aria-label="Related pages" className="grid gap-1 text-sm">
        {candidate.message ? (
          <Link
            href={messageHref(candidate.message.id)}
            className="text-primary underline-offset-2 hover:underline"
          >
            Open Email Details
          </Link>
        ) : null}
        {links.map((link) => (
          <Link
            key={link.href}
            href={link.href}
            className="text-primary underline-offset-2 hover:underline"
          >
            Tune in {link.label}
          </Link>
        ))}
      </nav>
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          void save();
        }}
      >
        <fieldset className="grid gap-2">
          <legend id={verdictLabelId} className="text-sm font-medium">
            Verdict
          </legend>
          <RadioGroup
            aria-labelledby={verdictLabelId}
            value={verdict}
            onValueChange={(value) => setVerdict(value as FpVerdict)}
          >
            {FP_VERDICTS.map((v) => (
              <div key={v} className="flex items-start gap-2">
                <RadioGroupItem value={v} id={`${verdictLabelId}-${v}`} className="mt-0.5" />
                <Label htmlFor={`${verdictLabelId}-${v}`} className="grid gap-0.5 font-normal">
                  <span className="font-medium">{VERDICT_LABELS[v]}</span>
                  <span className="text-xs text-muted-foreground">{VERDICT_DESCRIPTIONS[v]}</span>
                </Label>
              </div>
            ))}
          </RadioGroup>
        </fieldset>
        <div className="grid gap-1">
          <Label htmlFor={noteId}>Note (optional)</Label>
          <Textarea
            id={noteId}
            value={note}
            maxLength={FP_NOTE_MAX}
            onChange={(event) => setNote(event.target.value)}
            aria-describedby={`${noteId}-hint`}
          />
          <span id={`${noteId}-hint`} className="text-xs text-muted-foreground">
            At most {FP_NOTE_MAX} characters. Never put addresses or message content here.
          </span>
        </div>
        {message ? (
          <p role="alert" className="text-sm text-destructive">
            {message}
          </p>
        ) : null}
        <div className="flex gap-2">
          <Button type="submit" disabled={mutation.isPending}>
            {mutation.isPending ? 'Saving …' : 'Save review'}
          </Button>
          <Button type="button" variant="outline" onClick={onDone}>
            Cancel
          </Button>
        </div>
      </form>
    </div>
  );
}

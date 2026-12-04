import { fireEvent, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import {
  apiErrorJson,
  expectNoAxeViolations,
  expectRequestMatchesContract,
  mockApi,
  noContentResponse,
  okJson,
  renderWithProviders,
} from '@/test';
import { BecTab } from '../dlp-bec';
import type { ProtectedBrand, TrustedRelationship } from './model';
import { dayAhead, page } from './test-data';

/** Step ATP-7 G12: the Protected brands and Trusted relationships sections of the BEC tab. */

const BRAND_ID = '01933c3a-1b2c-7d4e-8f00-0000000be301';
const REL_ID = '01933c3a-1b2c-7d4e-8f00-0000000be401';
const T = '2026-12-04T09:30:00.000Z';

const brand = (overrides: Partial<ProtectedBrand> = {}): ProtectedBrand => ({
  id: BRAND_ID,
  name: 'Acme Pay',
  normalizedName: 'acme pay',
  aliases: [],
  domains: ['acmepay.example.test'],
  enabled: true,
  policyKey: `tenant.${BRAND_ID.replace(/-/g, '')}`,
  updatedByUserId: null,
  version: 1,
  createdByUserId: null,
  createdAt: T,
  updatedAt: T,
  ...overrides,
});

const relationship = (overrides: Partial<TrustedRelationship> = {}): TrustedRelationship => ({
  id: REL_ID,
  senderKind: 'domain',
  senderValue: 'partner.example.test',
  recipientAddress: 'finance@corp.example.test',
  reason: 'Payroll partner',
  expiresAt: '2027-02-01T23:59:59.000Z',
  expired: false,
  version: 1,
  createdByUserId: null,
  createdAt: T,
  updatedAt: T,
  ...overrides,
});

describe('BEC protected brands (step ATP-7 G12)', () => {
  it('lists brands with their policy key; creates (422 free-mail on the line), edits and deletes', async () => {
    const created: unknown[] = [];
    const updated: unknown[] = [];
    mockApi({
      BecProtectedBrandsController_list_v1: () => okJson(page([brand()])),
      BecProtectedBrandsController_create_v1: ({ body }) => {
        created.push(body);
        return created.length === 1
          ? apiErrorJson(422, 'brand_domain_freemail', 'Free-mail', { extra: { index: 1 } })
          : okJson(brand({ id: '01933c3a-1b2c-7d4e-8f00-0000000be302', name: 'Globex' }), 201);
      },
      BecProtectedBrandsController_update_v1: ({ body }) => (
        updated.push(body),
        okJson(brand({ version: 2, enabled: false }))
      ),
      BecProtectedBrandsController_remove_v1: () => noContentResponse(),
    });
    const { user } = renderWithProviders(<BecTab />, {
      role: 'security_analyst',
      route: '/policies?tab=bec&section=brands',
    });
    expect(await screen.findByText('Acme Pay')).toBeInTheDocument();
    expect(screen.getAllByText(`tenant.${BRAND_ID.replace(/-/g, '')}`).length).toBeGreaterThan(0);
    await user.click(screen.getByRole('button', { name: 'New protected brand' }));
    const sheet = await screen.findByRole('dialog', { name: 'New protected brand' });
    await expectNoAxeViolations(document.body);
    await user.type(within(sheet).getByLabelText(/^Brand name/), 'Globex');
    await user.type(
      within(sheet).getByLabelText(/^Official domains/),
      'globex.example.test\nwebmail.example.test',
    );
    await user.click(within(sheet).getByRole('button', { name: 'Add brand' }));
    expect(
      await within(sheet).findByText(
        /Line 2: a free-mail domain cannot be an official brand domain/,
      ),
    ).toBeInTheDocument();
    expect(created[0]).toEqual({
      name: 'Globex',
      aliases: [],
      domains: ['globex.example.test', 'webmail.example.test'],
      enabled: true,
    });
    expectRequestMatchesContract('BecProtectedBrandsController_create_v1', created[0]);
    await user.click(within(sheet).getByRole('button', { name: 'Add brand' }));
    expect(await screen.findByText('Protected brand added.')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Actions for Acme Pay' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Edit' }));
    const edit = await screen.findByRole('dialog', { name: 'Edit Acme Pay' });
    await user.click(within(edit).getByRole('switch', { name: 'Enabled' }));
    await user.click(within(edit).getByRole('button', { name: 'Save brand' }));
    expect(await screen.findByText('Protected brand saved.')).toBeInTheDocument();
    expect(updated[0]).toEqual({ version: 1, enabled: false });
    expectRequestMatchesContract('BecProtectedBrandsController_update_v1', updated[0]);

    await user.click(screen.getByRole('button', { name: 'Actions for Acme Pay' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Delete' }));
    await user.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Remove brand' }),
    );
    expect(await screen.findByText('Protected brand removed.')).toBeInTheDocument();
  });

  it('read-only users see the brands without editing controls', async () => {
    mockApi({ BecProtectedBrandsController_list_v1: () => okJson(page([brand()])) });
    renderWithProviders(<BecTab />, {
      role: 'read_only_user',
      route: '/policies?tab=bec&section=brands',
    });
    expect(await screen.findByText('Acme Pay')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'New protected brand' })).not.toBeInTheDocument();
  });
});

describe('BEC trusted relationships (step ATP-7 G12)', () => {
  it('adds a relationship (required expiry; 422 recipient_not_tenant on the recipient), edits and deletes', async () => {
    const created: unknown[] = [];
    const updated: unknown[] = [];
    mockApi({
      BecTrustedRelationshipsController_list_v1: () => okJson(page([relationship()])),
      BecTrustedRelationshipsController_create_v1: ({ body }) => {
        created.push(body);
        return created.length === 1
          ? apiErrorJson(422, 'recipient_not_tenant', 'Not a tenant address')
          : okJson(relationship({ id: '01933c3a-1b2c-7d4e-8f00-0000000be402' }), 201);
      },
      BecTrustedRelationshipsController_update_v1: ({ body }) => (
        updated.push(body),
        okJson(relationship({ version: 2 }))
      ),
      BecTrustedRelationshipsController_remove_v1: () => noContentResponse(),
    });
    const { user } = renderWithProviders(<BecTab />, {
      role: 'security_analyst',
      route: '/policies?tab=bec&section=relationships',
    });
    expect(await screen.findByText('partner.example.test')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'New trusted relationship' }));
    const sheet = await screen.findByRole('dialog', { name: 'New trusted relationship' });
    await expectNoAxeViolations(document.body);
    await user.type(within(sheet).getByLabelText(/^Sender domain/), 'vendor.example.test');
    await user.type(within(sheet).getByLabelText(/^Recipient address/), 'ap@other.example.test');
    await user.type(within(sheet).getByLabelText(/^Reason/), 'Accounts payable');
    await user.click(within(sheet).getByRole('button', { name: 'Add trusted relationship' }));
    expect(await within(sheet).findByText('Choose when the relationship ends')).toBeInTheDocument();
    expect(created).toHaveLength(0);
    const expiry = dayAhead(90);
    fireEvent.change(within(sheet).getByLabelText(/^Expires/), { target: { value: expiry } });
    await user.click(within(sheet).getByRole('button', { name: 'Add trusted relationship' }));
    expect(
      await within(sheet).findByText(
        'The recipient must be an address on one of your active domains.',
      ),
    ).toBeInTheDocument();
    expect(created[0]).toEqual({
      senderKind: 'domain',
      senderValue: 'vendor.example.test',
      recipientAddress: 'ap@other.example.test',
      reason: 'Accounts payable',
      expiresAt: `${expiry}T23:59:59.000Z`,
    });
    expectRequestMatchesContract('BecTrustedRelationshipsController_create_v1', created[0]);
    await user.click(within(sheet).getByRole('button', { name: 'Add trusted relationship' }));
    expect(await screen.findByText('Trusted relationship added.')).toBeInTheDocument();

    await user.click(
      screen.getByRole('button', {
        name: 'Actions for partner.example.test to finance@corp.example.test',
      }),
    );
    await user.click(await screen.findByRole('menuitem', { name: 'Edit' }));
    const edit = await screen.findByRole('dialog', { name: 'Edit trusted relationship' });
    const reason = within(edit).getByLabelText(/^Reason/);
    await user.clear(reason);
    await user.type(reason, 'Renewed');
    await user.click(within(edit).getByRole('button', { name: 'Save trusted relationship' }));
    expect(await screen.findByText('Trusted relationship saved.')).toBeInTheDocument();
    expect(updated[0]).toEqual({ version: 1, reason: 'Renewed' });
    expectRequestMatchesContract('BecTrustedRelationshipsController_update_v1', updated[0]);

    await user.click(
      screen.getByRole('button', {
        name: 'Actions for partner.example.test to finance@corp.example.test',
      }),
    );
    await user.click(await screen.findByRole('menuitem', { name: 'Delete' }));
    await user.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', {
        name: 'Remove trusted relationship',
      }),
    );
    expect(await screen.findByText('Trusted relationship removed.')).toBeInTheDocument();
  });
});

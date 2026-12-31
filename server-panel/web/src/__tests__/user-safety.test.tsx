import { fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ShareModal } from '~/components/ShareModal';
import { UserModal } from '~/components/UserModal';
import { copyToClipboard } from '~/utils/clipboard';
import { deleteUser, inspectConfig, LastInboundUserError, upsertUser } from '~/yaml/document';

const YAML = `version: 2
users:
  - name: alice
    id: '007'
    uuid: '11111111-2222-4333-8444-555555555555'
    password: 'alice-pw'
  - name: bob
    password: 'bob-pw'
inbounds:
  - name: socks
    type: socks5
    listen: '0.0.0.0:1080'
    users:
      - user: alice
  - name: local
    type: mixed
    listen: '127.0.0.1:7000'
  - name: shadow
    type: ss
    listen: '0.0.0.0:8388'
    cipher: aes-128-gcm
    password: 'node-pw'
`;

afterEach(() => vi.unstubAllGlobals());

describe('user edits never weaken or break an inbound', () => {
  it('refuses to remove the last user of an inbound that would become an open proxy', () => {
    expect(() => deleteUser(YAML, 'alice')).toThrow(LastInboundUserError);
    const alice = inspectConfig(YAML).users[0];
    expect(() => upsertUser(YAML, 'alice', alice, [])).toThrow(LastInboundUserError);
    // bob is not on any inbound, and `local` was open before.
    expect(inspectConfig(deleteUser(YAML, 'bob')).users.map((u) => u.name)).toEqual(['alice']);
  });

  it('keeps a string id with leading zeros', () => {
    const alice = inspectConfig(YAML).users[0];
    const next = upsertUser(YAML, 'alice', { ...alice, password: 'new-pw' }, ['socks']);
    expect(inspectConfig(next).users[0].id).toBe('007');
  });

  it('does not add a new user to an open local proxy by default', () => {
    const onReviewDiff = vi.fn();
    render(
      <UserModal
        rawConfigYaml={YAML}
        existing={null}
        inbounds={inspectConfig(YAML).inbounds}
        onReviewDiff={onReviewDiff}
        onClose={() => {}}
      />,
    );
    fireEvent.change(screen.getByLabelText('User name'), { target: { value: 'carol' } });
    fireEvent.click(screen.getByRole('button', { name: /diff/i }));
    const byName = new Map(
      inspectConfig(onReviewDiff.mock.calls[0][0]).inbounds.map((i) => [i.name, i]),
    );
    expect(byName.get('socks')?.boundUsers).toEqual(['alice', 'carol']);
    expect(byName.get('local')?.boundUsers).toEqual([]);
  });

  it('shares the node password, not one of an unrelated user', () => {
    const { users, inbounds } = inspectConfig(YAML);
    render(
      <ShareModal
        inbounds={inbounds}
        users={users}
        initialInboundName="shadow"
        onClose={() => {}}
      />,
    );
    const dialog = screen.getByRole('dialog');
    expect(dialog.textContent).toContain('node-pw');
    expect(dialog.textContent).not.toContain('alice-pw');
  });

  it('copies on plain HTTP, where navigator.clipboard is missing', async () => {
    vi.stubGlobal('navigator', {});
    let copied = '';
    document.execCommand = vi.fn(() => {
      copied = (document.activeElement as HTMLTextAreaElement).value;
      return true;
    });
    expect(await copyToClipboard('secret text')).toBe(true);
    expect(copied).toBe('secret text');
    expect(document.querySelector('textarea')).toBeNull();
  });
});

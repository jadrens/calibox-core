import { render } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import { Proxy } from '~/components/proxies/Proxy';
import { ProxyMenu } from '~/components/proxies/ProxyMenu';
import type { ProxyItem } from '~/store/types';

function node(name: string, type: string, extra: Partial<ProxyItem> = {}): ProxyItem {
  return { name, type, udp: true, tfo: false, history: [], ...extra };
}

function cardText(proxy: ProxyItem) {
  const { container, unmount } = render(
    <Proxy name={proxy.name} proxy={proxy} httpsLatencyTest={false} onTestLatency={vi.fn()} />,
  );
  const text = container.textContent;
  unmount();
  return text;
}

describe('node labels', () => {
  it('shows protocol, transport and layer on a card', () => {
    for (const [type, transport, layer, expected] of [
      ['VLESS', 'adtp-ftcp-tls', 'l4ut', ['VLESS AFtls', 'L4UT']],
      ['LFP', 'adtp-udp-quic', 'l3', ['LFP Aquic', 'L3']],
      ['Http', 'tls', 'l4t', ['HTTP tls', 'L4T']],
      ['Hysteria2', undefined, 'l4ut', ['Hysteria2', 'L4UT']],
      // An older core
      ['VLESS', undefined, undefined, ['VLESS', 'UDP']],
    ] as const) {
      const text = cardText(node('n', type, { transport, layer }));
      for (const part of expected) expect(text).toContain(part);
    }
  });

  it('gives groups no layer', () => {
    const text = cardText(node('pool', 'Selector', { all: ['a'] }));
    expect(text).not.toMatch(/UDP|L3|L4/);
  });

  it('keeps the type of a folded node when a relay variant is selected', () => {
    const extra = { transport: 'adtp-udp', layer: 'l4ut' };
    const proxies = {
      a: node('a', 'VLESS', extra),
      'a{hop}': node('a{hop}', 'VLESS', { ...extra, 'dialer-proxy': 'relay' }),
    };
    const menu = (now?: string) => {
      const { container, unmount } = render(
        <ProxyMenu
          name="a"
          variants={['a{hop}']}
          proxies={proxies}
          delay={{}}
          httpsLatencyTest={false}
          onTestLatency={vi.fn()}
          now={now}
          getProxy={(name) => proxies[name as keyof typeof proxies]}
        />,
      );
      const text = container.textContent;
      unmount();
      return text;
    };
    expect(menu()).toBe('aL4UT+1VLESS Audp');
    expect(menu('a{hop}')).toContain('aL4UT{hop}VLESS Audp → relay');
  });
});

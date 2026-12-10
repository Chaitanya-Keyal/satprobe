import { describe, expect, test } from 'bun:test';
import { checkLnaddr } from '../src/core/checks/lnaddr.js';
import { checkNostr } from '../src/core/checks/nostr.js';
import type { Check } from '../src/core/report.js';

// A valid x-only key (BIP 340 test vector 0 public key).
const PUB = 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9';

type Route = { status?: number; body?: unknown; headers?: Record<string, string>; url?: string };

/** A fetch that answers from a table of URLs; unknown URLs fail like a network error. */
function fakeFetch(routes: Record<string, Route>): typeof fetch {
  return (async (input: string | URL | Request) => {
    const url = String(input);
    const r = routes[url];
    if (!r) throw new TypeError('fetch failed');
    const res = new Response(typeof r.body === 'string' ? r.body : JSON.stringify(r.body ?? {}), {
      status: r.status ?? 200,
      headers: { 'content-type': 'application/json', ...r.headers }
    });
    Object.defineProperty(res, 'url', { value: r.url ?? url });
    return res;
  }) as typeof fetch;
}

const byId = (checks: Check[]) => Object.fromEntries(checks.map((c) => [c.id, c]));
const LNURL = 'https://example.com/.well-known/lnurlp/alice';
const NOSTR = 'https://example.com/.well-known/nostr.json?name=alice';
const CORS = { 'access-control-allow-origin': '*' };

const goodPay = {
  tag: 'payRequest',
  callback: 'https://example.com/lnurlp/alice/callback',
  minSendable: 1000,
  maxSendable: 100_000_000,
  metadata: JSON.stringify([
    ['text/plain', 'Pay alice'],
    ['text/identifier', 'alice@example.com']
  ]),
  commentAllowed: 140,
  allowsNostr: true,
  nostrPubkey: PUB
};

describe('checkLnaddr', () => {
  test('a correct address passes every check and returns the payRequest', async () => {
    const r = await checkLnaddr('alice', 'example.com', {
      fetch: fakeFetch({ [LNURL]: { body: goodPay, headers: CORS } })
    });
    const c = byId(r.checks);
    expect(r.exists).toBe(true);
    for (const id of ['reachable', 'cors', 'shape', 'identifier', 'zaps'])
      expect(c[`lnaddr.${id}`]?.level).toBe('pass');
    expect(r.payRequest).toMatchObject({
      minSendable: 1000n,
      maxSendable: 100_000_000n,
      commentAllowed: 140
    });
    expect(r.payRequest?.nostrPubkey).toBe(PUB);
  });

  test('404 means no Lightning Address', async () => {
    const r = await checkLnaddr('alice', 'example.com', {
      fetch: fakeFetch({ [LNURL]: { status: 404 } })
    });
    expect(r.exists).toBe(false);
    expect(byId(r.checks)['lnaddr.reachable']?.level).toBe('info');
  });

  test('in a browser, a network error may be CORS, so it is not called a failure', async () => {
    const r = await checkLnaddr('alice', 'example.com', { fetch: fakeFetch({}), inBrowser: true });
    const c = byId(r.checks)['lnaddr.reachable'];
    expect(r.exists).toBe(false);
    expect(c?.level).toBe('info');
    expect(c?.message).toContain("doesn't allow requests from web pages");
    expect(c?.details?.some((d) => d.value === 'npx satprobe alice@example.com')).toBe(true);
    expect(byId(r.checks)['lnaddr.cors']).toBeUndefined();
  });

  test('missing CORS header fails in the CLI', async () => {
    const r = await checkLnaddr('alice', 'example.com', {
      fetch: fakeFetch({ [LNURL]: { body: goodPay } })
    });
    expect(byId(r.checks)['lnaddr.cors']?.level).toBe('fail');
  });

  test('broken fields are reported, and no payRequest is returned', async () => {
    const bad = {
      ...goodPay,
      callback: 'http://example.com/cb',
      minSendable: 5000,
      maxSendable: 1000
    };
    const r = await checkLnaddr('alice', 'example.com', {
      fetch: fakeFetch({ [LNURL]: { body: bad, headers: CORS } })
    });
    const shape = byId(r.checks)['lnaddr.shape'];
    expect(shape?.level).toBe('fail');
    expect(shape?.message).toContain('not an https URL');
    expect(shape?.details?.some((d) => d.value.includes('is above'))).toBe(true);
    expect(r.payRequest).toBeUndefined();
  });

  test('a description naming another address warns with the exact fix', async () => {
    const other = {
      ...goodPay,
      metadata: JSON.stringify([
        ['text/plain', 'x'],
        ['text/identifier', 'bob@example.com']
      ])
    };
    const r = await checkLnaddr('alice', 'example.com', {
      fetch: fakeFetch({ [LNURL]: { body: other, headers: CORS } })
    });
    const c = byId(r.checks)['lnaddr.identifier'];
    expect(c?.level).toBe('warn');
    expect(c?.fix).toContain('"alice@example.com"');
  });

  test('an LNURL error answer is shown with its reason', async () => {
    const r = await checkLnaddr('alice', 'example.com', {
      fetch: fakeFetch({
        [LNURL]: { body: { status: 'ERROR', reason: 'Unknown user' }, headers: CORS }
      })
    });
    expect(byId(r.checks)['lnaddr.shape']?.details?.[0]?.value).toBe('Unknown user');
  });

  test('zaps enabled with an invalid key fails', async () => {
    const r = await checkLnaddr('alice', 'example.com', {
      fetch: fakeFetch({
        [LNURL]: { body: { ...goodPay, nostrPubkey: 'npub1xyz' }, headers: CORS }
      })
    });
    expect(byId(r.checks)['lnaddr.zaps']?.level).toBe('fail');
  });

  test('http redirect is refused', async () => {
    const r = await checkLnaddr('alice', 'example.com', {
      fetch: fakeFetch({ [LNURL]: { body: goodPay, url: 'http://example.com/x' } })
    });
    expect(byId(r.checks)['lnaddr.reachable']?.message).toContain('not https');
  });

  test('oversized answers are cut off', async () => {
    const r = await checkLnaddr('alice', 'example.com', {
      fetch: fakeFetch({ [LNURL]: { body: 'x'.repeat(70 * 1024) } })
    });
    expect(byId(r.checks)['lnaddr.reachable']?.message).toContain('larger than 64 KB');
  });
});

describe('checkNostr', () => {
  test('a correct entry passes and shows the npub', async () => {
    const r = await checkNostr('alice', 'example.com', {
      fetch: fakeFetch({
        [NOSTR]: {
          body: { names: { alice: PUB }, relays: { [PUB]: ['wss://relay.example'] } },
          headers: CORS
        }
      })
    });
    const c = byId(r.checks);
    expect(c['nostr.shape']?.level).toBe('pass');
    expect(c['nostr.shape']?.details?.[0]?.value).toStartWith('npub1');
    expect(c['nostr.relays']?.message).toBe('Lists 1 relay for this key.');
    expect(r.pubkey).toBe(PUB);
  });

  test('name not listed means not set up, and lists what is there', async () => {
    const r = await checkNostr('alice', 'example.com', {
      fetch: fakeFetch({ [NOSTR]: { body: { names: { bob: PUB } }, headers: CORS } })
    });
    expect(r.exists).toBe(false);
    expect(byId(r.checks)['nostr.shape']?.details?.[0]?.value).toBe('bob');
  });

  test('an npub instead of hex fails with the fix', async () => {
    const r = await checkNostr('alice', 'example.com', {
      fetch: fakeFetch({ [NOSTR]: { body: { names: { alice: 'npub1abc' } }, headers: CORS } })
    });
    expect(byId(r.checks)['nostr.shape']?.fix).toContain('hex');
  });

  test('a redirect warns, because NIP-05 clients ignore redirects', async () => {
    const r = await checkNostr('alice', 'example.com', {
      fetch: fakeFetch({
        [NOSTR]: {
          body: { names: { alice: PUB } },
          url: 'https://www.example.com/x',
          headers: CORS
        }
      })
    });
    expect(byId(r.checks)['nostr.reachable']?.level).toBe('warn');
  });
});

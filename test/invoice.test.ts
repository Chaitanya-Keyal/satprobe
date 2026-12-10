import { describe, expect, test } from 'bun:test';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { encode, convertBits } from '../src/core/encoding/bech32.js';
import { fromHex, toHex, utf8 } from '../src/core/encoding/bytes.js';
import type { PayRequest } from '../src/core/checks/lnaddr.js';
import { callbackUrl, fetchInvoice } from '../src/core/web/invoice.js';
import type { Check } from '../src/core/report.js';

// The BOLT #11 examples' key; its node id is PAYEE.
const KEY = fromHex('e126f68f7eafcc8b74f54d269fe206be715000f94dac067d1c04a8ca3b2db734');
const PAYEE = '03e7156ae33b0a208d0744199163177e909e80176e55d97a2f221ede0f934dd9ad';
const PAYMENT_HASH = '0001020304050607080900010203040506070809000102030405060708090102';
const NOW = new Date('2026-12-10T12:00:00Z');
const TS = Math.floor(NOW.getTime() / 1000);

const field = (tag: number, words: number[]): number[] => [
  tag,
  words.length >> 5,
  words.length & 31,
  ...words
];
const bytesField = (tag: number, bytes: Uint8Array): number[] =>
  field(tag, convertBits(bytes, 8, 5, true));

function intWords(n: number, min = 1): number[] {
  const out: number[] = [];
  let v = BigInt(n);
  while (v > 0n || out.length < min) {
    out.unshift(Number(v & 31n));
    v >>= 5n;
  }
  return out;
}

/** A BOLT11 invoice signed with KEY: tags p, s, then h or d, then x when given. */
function makeInvoice(o: {
  hrp: string;
  timestamp?: number;
  descriptionHash?: Uint8Array;
  description?: string;
  expiry?: number;
}): string {
  const words = [
    ...intWords(o.timestamp ?? TS, 7),
    ...bytesField(1, fromHex(PAYMENT_HASH)),
    ...bytesField(16, new Uint8Array(32).fill(0x11)),
    ...(o.descriptionHash
      ? bytesField(23, o.descriptionHash)
      : bytesField(13, utf8(o.description ?? ''))),
    ...(o.expiry === undefined ? [] : field(6, intWords(o.expiry)))
  ];
  const msg = sha256(Uint8Array.from([...utf8(o.hrp), ...convertBits(words, 5, 8, true)]));
  const rec = secp256k1.sign(msg, KEY, { prehash: false, format: 'recovered' });
  const sig = Uint8Array.from([...rec.slice(1), rec[0]!]);
  return encode(o.hrp, [...words, ...convertBits(sig, 8, 5, true)], 'bech32');
}

type Answer = { status?: number; body?: unknown };

/** A fetch that answers every request with `handler(url)` and records the URLs. */
function fakeFetch(handler: (url: string) => Answer): { fetch: typeof fetch; urls: string[] } {
  const urls: string[] = [];
  const f = (async (input: string | URL | Request) => {
    const url = String(input);
    urls.push(url);
    const a = handler(url);
    const res = new Response(JSON.stringify(a.body ?? {}), {
      status: a.status ?? 200,
      headers: { 'content-type': 'application/json' }
    });
    Object.defineProperty(res, 'url', { value: url });
    return res;
  }) as typeof fetch;
  return { fetch: f, urls };
}

const byId = (checks: Check[]) => Object.fromEntries(checks.map((c) => [c.id, c]));
const detail = (c: Check | undefined, label: string) =>
  c?.details?.find((d) => d.label === label)?.value;

const METADATA = JSON.stringify([
  ['text/plain', 'Pay alice'],
  ['text/identifier', 'alice@example.com']
]);
const METADATA_HASH = sha256(utf8(METADATA));

const pay: PayRequest = {
  callback: 'https://example.com/lnurlp/alice/callback',
  minSendable: 1000n,
  maxSendable: 100_000_000n,
  metadata: METADATA,
  commentAllowed: 0,
  allowsNostr: false
};

const lnbc = (msat: bigint): string => `lnbc${msat / 100n}n`; // whole multiples of 100 msat

async function run(
  pr: string | (() => Answer),
  amount = 21_000n,
  p: PayRequest = pay
): Promise<{
  checks: Record<string, Check>;
  urls: string[];
  result: Awaited<ReturnType<typeof fetchInvoice>>;
}> {
  const { fetch, urls } = fakeFetch(() =>
    typeof pr === 'string' ? { body: { pr, routes: [] } } : pr()
  );
  const result = await fetchInvoice(p, amount, { fetch, now: NOW });
  return { checks: byId(result.checks), urls, result };
}

describe('fetchInvoice', () => {
  test('a correct invoice passes, with every decoded field shown', async () => {
    const pr = makeInvoice({ hrp: lnbc(21_000n), descriptionHash: METADATA_HASH, expiry: 600 });
    const { checks, urls, result } = await run(pr);
    expect(urls).toEqual(['https://example.com/lnurlp/alice/callback?amount=21000']);
    expect(checks['invoice.fetch']?.level).toBe('pass');
    expect(checks['invoice.amount']?.level).toBe('pass');
    expect(checks['invoice.description-hash']?.level).toBe('pass');
    expect(checks['invoice.network']?.level).toBe('pass');
    expect(checks['invoice.expiry']?.level).toBe('info');
    expect(checks['invoice.expiry']?.message).toBe('The invoice can be paid for 10 minutes.');
    const decode = checks['invoice.decode'];
    expect(decode?.level).toBe('info');
    expect(detail(decode, 'Network')).toBe('mainnet');
    expect(detail(decode, 'Amount')).toBe('21 sats');
    expect(detail(decode, 'Created')).toBe('2026-12-10T12:00:00.000Z');
    expect(detail(decode, 'Expires')).toBe('2026-12-10T12:10:00.000Z');
    expect(detail(decode, 'Payment hash')).toBe(PAYMENT_HASH);
    expect(detail(decode, 'Payee node id')).toBe(PAYEE);
    expect(result.pr).toBe(pr);
    expect(toHex(result.invoice!.descriptionHash!)).toBe(toHex(METADATA_HASH));
    for (const c of result.checks) expect(c.scheme).toBe('lnaddr');
  });

  test('a description hash of something else warns and shows both hashes', async () => {
    const other = sha256(utf8(METADATA + ' '));
    const { checks } = await run(makeInvoice({ hrp: lnbc(21_000n), descriptionHash: other }));
    const c = checks['invoice.description-hash'];
    expect(c?.level).toBe('warn');
    expect(c?.message).toContain('does not match the Lightning Address metadata');
    expect(detail(c, 'Invoice hash')).toBe(toHex(other));
    expect(detail(c, 'sha256(metadata)')).toBe(toHex(METADATA_HASH));
    expect(c?.fix).toContain('byte for byte');
  });

  test('a plain description (d) instead of a hash warns', async () => {
    const { checks } = await run(makeInvoice({ hrp: lnbc(21_000n), description: 'Pay alice' }));
    const c = checks['invoice.description-hash'];
    expect(c?.level).toBe('warn');
    expect(c?.message).toContain('plain description');
    expect(detail(c, 'Description')).toBe('Pay alice');
    expect(detail(c, 'Expected hash')).toBe(toHex(METADATA_HASH));
  });

  test('an invoice for another amount fails', async () => {
    const { checks } = await run(
      makeInvoice({ hrp: lnbc(5_000n), descriptionHash: METADATA_HASH })
    );
    const c = checks['invoice.amount'];
    expect(c?.level).toBe('fail');
    expect(c?.message).toBe(
      'The invoice is for 5 sats, but 21 sats was asked for. Wallets refuse to pay it.'
    );
  });

  test('an invoice without an amount fails', async () => {
    const { checks } = await run(makeInvoice({ hrp: 'lnbc', descriptionHash: METADATA_HASH }));
    expect(checks['invoice.amount']?.level).toBe('fail');
    expect(checks['invoice.amount']?.message).toContain('has no amount');
  });

  test('a testnet invoice fails the network check', async () => {
    const { checks } = await run(makeInvoice({ hrp: 'lntb210n', descriptionHash: METADATA_HASH }));
    expect(checks['invoice.network']?.level).toBe('fail');
    expect(checks['invoice.network']?.message).toContain('testnet');
    expect(detail(checks['invoice.decode'], 'Network')).toBe('testnet');
  });

  test('an LNURL error answer fails the fetch and shows the reason', async () => {
    const { checks, result } = await run(() => ({
      body: { status: 'ERROR', reason: 'Amount too small' }
    }));
    const c = checks['invoice.fetch'];
    expect(c?.level).toBe('fail');
    expect(c?.message).toBe('The callback answered with an error instead of an invoice.');
    expect(detail(c, 'Reason')).toBe('Amount too small');
    expect(result.invoice).toBeUndefined();
    expect(checks['invoice.decode']).toBeUndefined();
  });

  test('an HTTP error fails the fetch', async () => {
    const { checks } = await run(() => ({ status: 500 }));
    expect(checks['invoice.fetch']?.message).toBe('example.com answered with HTTP 500.');
  });

  test('an answer without "pr" fails the fetch', async () => {
    const { checks } = await run(() => ({ body: { routes: [] } }));
    expect(checks['invoice.fetch']?.message).toContain('no invoice ("pr")');
  });

  test.each([
    [999n, '999 msat is outside the range this address accepts: 1 sat to 100,000 sats.'],
    [100_000_001n, '100000001 msat is outside the range'],
    [0n, 'at least 1 millisatoshi']
  ])('amount %p is refused before any request', async (amount, message) => {
    const { checks, urls } = await run('unused', amount);
    expect(urls).toEqual([]);
    expect(checks['invoice.fetch']?.level).toBe('fail');
    expect(checks['invoice.fetch']?.message).toContain(message);
  });

  test('a callback with a query string keeps it and appends amount', async () => {
    const pr = makeInvoice({ hrp: lnbc(1000n), descriptionHash: METADATA_HASH });
    const { urls, checks } = await run(pr, 1000n, {
      ...pay,
      callback: 'https://example.com/cb?user=alice&k1=a%20b'
    });
    expect(urls).toEqual(['https://example.com/cb?user=alice&k1=a%20b&amount=1000']);
    expect(checks['invoice.amount']?.level).toBe('pass');
  });

  test('an invoice that does not decode fails the decode check', async () => {
    const { checks } = await run('lnbc1notaninvoice');
    expect(checks['invoice.fetch']?.level).toBe('pass');
    expect(checks['invoice.decode']?.level).toBe('fail');
    expect(checks['invoice.decode']?.message).toStartWith('The invoice does not decode:');
    expect(checks['invoice.amount']).toBeUndefined();
  });

  test('an invoice expiring within a minute warns', async () => {
    const { checks } = await run(
      makeInvoice({ hrp: lnbc(21_000n), descriptionHash: METADATA_HASH, expiry: 30 })
    );
    expect(checks['invoice.expiry']?.level).toBe('warn');
    expect(checks['invoice.expiry']?.message).toContain('30 seconds');
  });

  test('an invoice that has already expired warns', async () => {
    const { checks } = await run(
      makeInvoice({
        hrp: lnbc(21_000n),
        descriptionHash: METADATA_HASH,
        timestamp: TS - 7200
      })
    );
    expect(checks['invoice.expiry']?.level).toBe('warn');
    expect(checks['invoice.expiry']?.message).toContain('already expired');
  });
});

describe('callbackUrl', () => {
  test('replaces a parameter that is already there and percent-encodes values', () => {
    expect(
      callbackUrl('https://example.com/cb?amount=1&x=1', [
        ['amount', '5'],
        ['nostr', '{"a":"b c+"}']
      ])
    ).toBe('https://example.com/cb?x=1&amount=5&nostr=%7B%22a%22%3A%22b%20c%2B%22%7D');
  });
});

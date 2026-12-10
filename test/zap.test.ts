import { describe, expect, test } from 'bun:test';
import { secp256k1, schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { encode, convertBits } from '../src/core/encoding/bech32.js';
import { fromHex, toHex, utf8 } from '../src/core/encoding/bytes.js';
import { decodeLnurl } from '../src/core/encoding/lnurl.js';
import type { PayRequest } from '../src/core/checks/lnaddr.js';
import type { Check } from '../src/core/report.js';
import {
  DEFAULT_ZAP_RELAYS,
  encodeLnurl,
  eventId,
  fetchZapInvoice,
  serializeEvent,
  signEvent,
  verifyEvent,
  type NostrEvent
} from '../src/core/web/zap.js';

// The BOLT #11 examples' key, used to sign the fake server's invoices.
const NODE_KEY = fromHex('e126f68f7eafcc8b74f54d269fe206be715000f94dac067d1c04a8ca3b2db734');
const NOW = new Date('2026-12-10T12:00:00Z');
const TS = Math.floor(NOW.getTime() / 1000);
// BIP 340 test vector 0 public key, and a second valid x-only key (vector 1).
const SERVER_PUB = 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9';
const RECIPIENT = 'dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659';
const LNURL_PAY = 'https://example.com/.well-known/lnurlp/alice';

const field = (tag: number, words: number[]): number[] => [
  tag,
  words.length >> 5,
  words.length & 31,
  ...words
];
const bytesField = (tag: number, bytes: Uint8Array): number[] =>
  field(tag, convertBits(bytes, 8, 5, true));

function intWords(n: number, min: number): number[] {
  const out: number[] = [];
  let v = BigInt(n);
  while (v > 0n || out.length < min) {
    out.unshift(Number(v & 31n));
    v >>= 5n;
  }
  return out;
}

/** A BOLT11 invoice signed with NODE_KEY committing to `descriptionHash` (or a plain `d`). */
function makeInvoice(hrp: string, h: Uint8Array | string): string {
  const words = [
    ...intWords(TS, 7),
    ...bytesField(1, new Uint8Array(32).fill(0x01)),
    ...bytesField(16, new Uint8Array(32).fill(0x11)),
    ...(typeof h === 'string' ? bytesField(13, utf8(h)) : bytesField(23, h))
  ];
  const msg = sha256(Uint8Array.from([...utf8(hrp), ...convertBits(words, 5, 8, true)]));
  const rec = secp256k1.sign(msg, NODE_KEY, { prehash: false, format: 'recovered' });
  const sig = Uint8Array.from([...rec.slice(1), rec[0]!]);
  return encode(hrp, [...words, ...convertBits(sig, 8, 5, true)], 'bech32');
}

const METADATA = JSON.stringify([
  ['text/plain', 'Pay alice'],
  ['text/identifier', 'alice@example.com']
]);

const pay: PayRequest = {
  callback: 'https://example.com/lnurlp/alice/callback?tenant=7',
  minSendable: 1000n,
  maxSendable: 100_000_000n,
  metadata: METADATA,
  commentAllowed: 0,
  allowsNostr: true,
  nostrPubkey: SERVER_PUB
};

/** A server that answers with an invoice whose `h` is `hashOf(nostr param, metadata)`. */
function zapServer(
  hashOf: (nostr: string, event: NostrEvent) => Uint8Array | string,
  hrp = 'lnbc210n'
) {
  const seen: Array<{ url: string; nostr: string; amount: string | null; lnurl: string | null }> =
    [];
  const fetch: typeof globalThis.fetch = (async (input: string | URL | Request) => {
    const url = String(input);
    const q = new URL(url).searchParams;
    const nostr = q.get('nostr') ?? '';
    seen.push({ url, nostr, amount: q.get('amount'), lnurl: q.get('lnurl') });
    const pr = makeInvoice(hrp, hashOf(nostr, JSON.parse(nostr) as NostrEvent));
    const res = new Response(JSON.stringify({ pr, routes: [] }), {
      headers: { 'content-type': 'application/json' }
    });
    Object.defineProperty(res, 'url', { value: url });
    return res;
  }) as typeof globalThis.fetch;
  return { fetch, seen };
}

const byId = (checks: Check[]) => Object.fromEntries(checks.map((c) => [c.id, c]));
const hashOfRequest = (nostr: string) => sha256(utf8(nostr));

describe('fetchZapInvoice', () => {
  test('an invoice committing to the zap request passes', async () => {
    const { fetch, seen } = zapServer(hashOfRequest);
    const r = await fetchZapInvoice(pay, 21_000n, RECIPIENT, { fetch, now: NOW, lnurl: LNURL_PAY });
    const c = byId(r.checks);
    expect(c['zap.fetch']?.level).toBe('pass');
    expect(c['zap.decode']?.level).toBe('info');
    expect(c['zap.description-hash']?.level).toBe('pass');
    expect(c['zap.description-hash']?.message).toBe(
      'The invoice commits to the zap request, as NIP-57 requires.'
    );
    expect(c['zap.amount']?.level).toBe('pass');
    for (const check of r.checks) expect(check.scheme).toBe('lnaddr');

    // What was sent: the callback's own query, then amount, nostr and lnurl (NIP-57 Appendix B).
    expect(seen).toHaveLength(1);
    const sent = seen[0]!;
    expect(sent.url).toStartWith(
      'https://example.com/lnurlp/alice/callback?tenant=7&amount=21000&nostr=%7B%22id%22'
    );
    expect(sent.amount).toBe('21000');
    expect(sent.nostr).toBe(r.zapRequestJson!);
    expect(sent.lnurl).toBe(encodeLnurl(LNURL_PAY));

    // The zap request itself (NIP-57 Appendix A).
    const event = JSON.parse(sent.nostr) as NostrEvent;
    expect(verifyEvent(event)).toBe(true);
    expect(event).toEqual(r.zapRequest!);
    expect(event.kind).toBe(9734);
    expect(event.content).toBe('');
    expect(event.created_at).toBe(TS);
    expect(event.tags).toEqual([
      ['relays', ...DEFAULT_ZAP_RELAYS],
      ['amount', '21000'],
      ['lnurl', encodeLnurl(LNURL_PAY)],
      ['p', RECIPIENT]
    ]);
    expect(decodeLnurl(event.tags[2]![1]!).url).toBe(LNURL_PAY);
    expect(event.pubkey).not.toBe(RECIPIENT);
    expect(event.pubkey).not.toBe(SERVER_PUB);
  });

  test('each call signs with a new throwaway key', async () => {
    const { fetch } = zapServer(hashOfRequest);
    const opts = { fetch, now: NOW, lnurl: LNURL_PAY };
    const a = await fetchZapInvoice(pay, 21_000n, RECIPIENT, opts);
    const b = await fetchZapInvoice(pay, 21_000n, RECIPIENT, opts);
    expect(a.zapRequest!.pubkey).not.toBe(b.zapRequest!.pubkey);
    // The result carries no key material, only the public zap request.
    expect(Object.keys(a).sort()).toEqual([
      'checks',
      'invoice',
      'pr',
      'url',
      'zapRequest',
      'zapRequestJson'
    ]);
  });

  test('the relays given are used', async () => {
    const { fetch } = zapServer(hashOfRequest);
    const relays = ['wss://relay.one.example', 'wss://relay.two.example'];
    const r = await fetchZapInvoice(pay, 21_000n, RECIPIENT, {
      fetch,
      now: NOW,
      lnurl: LNURL_PAY,
      relays
    });
    expect(r.zapRequest!.tags[0]).toEqual(['relays', ...relays]);
  });

  test('an invoice committing to the LNURL metadata fails and says zaps are ignored', async () => {
    const { fetch } = zapServer(() => sha256(utf8(METADATA)));
    const r = await fetchZapInvoice(pay, 21_000n, RECIPIENT, { fetch, now: NOW, lnurl: LNURL_PAY });
    const c = byId(r.checks)['zap.description-hash'];
    expect(c?.level).toBe('fail');
    expect(c?.message).toStartWith(
      'The invoice commits to the Lightning Address metadata, not the zap request.'
    );
    expect(c?.details?.map((d) => d.label)).toEqual([
      'Invoice hash',
      'sha256(zap request)',
      'sha256(metadata)'
    ]);
    expect(c?.fix).toContain('exactly as received');
    // The rest of the invoice is fine.
    expect(byId(r.checks)['zap.amount']?.level).toBe('pass');
  });

  test('an invoice committing to a re-encoded zap request warns', async () => {
    const { fetch } = zapServer((_, e) => {
      const sorted = Object.fromEntries(Object.entries(e).sort(([a], [b]) => a.localeCompare(b)));
      return sha256(utf8(JSON.stringify(sorted)));
    });
    const r = await fetchZapInvoice(pay, 21_000n, RECIPIENT, { fetch, now: NOW, lnurl: LNURL_PAY });
    const c = byId(r.checks)['zap.description-hash'];
    expect(c?.level).toBe('warn');
    expect(c?.message).toContain('re-encoded');
  });

  test('an invoice committing to something else fails', async () => {
    const { fetch } = zapServer(() => new Uint8Array(32).fill(7));
    const r = await fetchZapInvoice(pay, 21_000n, RECIPIENT, { fetch, now: NOW, lnurl: LNURL_PAY });
    const c = byId(r.checks)['zap.description-hash'];
    expect(c?.level).toBe('fail');
    expect(c?.message).toContain(
      'matches neither the zap request nor the Lightning Address metadata'
    );
    expect(c?.details?.[0]?.value).toBe('07'.repeat(32));
  });

  test('a plain description fails', async () => {
    const { fetch } = zapServer(() => 'Pay alice');
    const r = await fetchZapInvoice(pay, 21_000n, RECIPIENT, { fetch, now: NOW, lnurl: LNURL_PAY });
    expect(byId(r.checks)['zap.description-hash']?.level).toBe('fail');
    expect(byId(r.checks)['zap.description-hash']?.message).toContain('plain description');
  });

  test('an invoice for another amount fails', async () => {
    const { fetch } = zapServer(hashOfRequest, 'lnbc10n');
    const r = await fetchZapInvoice(pay, 21_000n, RECIPIENT, { fetch, now: NOW, lnurl: LNURL_PAY });
    expect(byId(r.checks)['zap.amount']?.level).toBe('fail');
    expect(byId(r.checks)['zap.description-hash']?.level).toBe('pass');
  });

  test('allowsNostr false is skipped without any request', async () => {
    const { fetch, seen } = zapServer(hashOfRequest);
    const r = await fetchZapInvoice({ ...pay, allowsNostr: false }, 21_000n, RECIPIENT, {
      fetch,
      lnurl: LNURL_PAY
    });
    expect(seen).toHaveLength(0);
    expect(r.checks).toHaveLength(1);
    expect(r.checks[0]).toMatchObject({ id: 'zap.fetch', level: 'skip' });
    expect(r.zapRequest).toBeUndefined();
  });

  test('a missing or invalid nostrPubkey is skipped', async () => {
    const { fetch, seen } = zapServer(hashOfRequest);
    const noKey: PayRequest = { ...pay };
    delete noKey.nostrPubkey;
    for (const p of [noKey, { ...pay, nostrPubkey: '00'.repeat(32) }]) {
      const r = await fetchZapInvoice(p, 21_000n, RECIPIENT, { fetch, lnurl: LNURL_PAY });
      expect(r.checks[0]).toMatchObject({ id: 'zap.fetch', level: 'skip' });
    }
    expect(seen).toHaveLength(0);
  });

  test('an amount outside the range fails before any request', async () => {
    const { fetch, seen } = zapServer(hashOfRequest);
    const r = await fetchZapInvoice(pay, 500n, RECIPIENT, { fetch, lnurl: LNURL_PAY });
    expect(seen).toHaveLength(0);
    expect(r.checks[0]).toMatchObject({ id: 'zap.fetch', level: 'fail' });
  });
});

describe('NIP-01 events', () => {
  const SK = fromHex('0000000000000000000000000000000000000000000000000000000000000003');
  const PK = toHex(schnorr.getPublicKey(SK));

  test('serialization is [0,pubkey,created_at,kind,tags,content] with NIP-01 escaping', () => {
    const s = serializeEvent({
      pubkey: PK,
      created_at: 1700000000,
      kind: 1,
      tags: [
        ['t', 'a"b'],
        ['x', 'tab\there', 'é ✓']
      ],
      content: 'line\nquote" back\\ cr\r bs\b ff\f ctl\u0001 ✓'
    });
    expect(s).toBe(
      `[0,"${PK}",1700000000,1,[["t","a\\"b"],["x","tab\\there","é ✓"]],"line\\nquote\\" back\\\\ cr\\r bs\\b ff\\f ctl\u0001 ✓"]`
    );
  });

  test('sign then verify round trip, and any change breaks it', () => {
    const e = signEvent({ kind: 1, created_at: 1700000000, tags: [['p', PK]], content: 'hi' }, SK);
    expect(e.pubkey).toBe(PK);
    expect(e.id).toBe(eventId(e));
    expect(e.id).toBe(toHex(sha256(utf8(serializeEvent(e)))));
    expect(verifyEvent(e)).toBe(true);
    expect(verifyEvent({ ...e, content: 'ho' })).toBe(false);
    expect(verifyEvent({ ...e, tags: [] })).toBe(false);
    expect(verifyEvent({ ...e, sig: e.sig.replace(/^./, e.sig[0] === '0' ? '1' : '0') })).toBe(
      false
    );
    expect(verifyEvent({ ...e, id: e.id.toUpperCase() })).toBe(false);
    expect(verifyEvent(null)).toBe(false);
    expect(verifyEvent({ ...e, created_at: '1700000000' })).toBe(false);
  });

  // The examples in NIP-57 (Appendix A, and the zap request inside the Appendix E receipt) do
  // not verify: their ids don't match their fields. So these are two kind 1 events captured
  // from a public relay (nos.lol, 2026-12-10). Both verify, and between them they cover
  // escaped line breaks and quotes and verbatim emoji and accented letters.
  const REAL: NostrEvent[] = [
    {
      content:
        '📰 Israël : Eisenkot promet de "guérir" une société divisée\n\n#actualites #france24 #nostrfr\n\nhttps://www.france24.com/fr/vid%C3%A9o/20261210-isra%C3%ABl-eisenkot-promet-de-gu%C3%A9rir-une-soci%C3%A9t%C3%A9-divis%C3%A9e',
      created_at: 1796922010,
      id: '1dae52706c99ab4a29cd9cdf326e199852b2eaf0b161b7cdc2a3078ebf55e7bb',
      kind: 1,
      pubkey: '996e2d2136127b48a9f7b1aea6e7c275c070a692246c9e312580ea009dfdc652',
      sig: '805608472795d9df54c2ef195623dcbbf6541149bf5b08def4dc32cf84e2b4c66761591c9d1ea2b150c7f189a888344d89eac053f8d9ad3061c9af3d8dfb21fd',
      tags: [
        [
          'r',
          'https://www.france24.com/fr/vid%C3%A9o/20261210-isra%C3%ABl-eisenkot-promet-de-gu%C3%A9rir-une-soci%C3%A9t%C3%A9-divis%C3%A9e'
        ],
        ['t', 'actualites'],
        ['t', 'france24'],
        ['t', 'nostrfr']
      ]
    },
    {
      content: 'Who is going to start the first Scruple podcast ? \n\n#scruple #40hpw',
      created_at: 1796922505,
      id: '000000e6b3fb52c79eb4a7396b1cf05f59962f0928726ab251c0b7f7a035b57b',
      kind: 1,
      pubkey: '659a74f6cfbc7c252c58d93452b9d9575e36c464aa6544c6375227c9166a6ed9',
      sig: '8e86d646aac238ada2eb70db98b7f77abbb1ac62091bd182c28d33b93330760e83c9907564651167b420b70e30fbf96ccb56a135e95039a1e8187899f0393958',
      tags: [
        ['t', 'scruple'],
        ['t', '40hpw'],
        ['client', 'Amethyst'],
        ['nonce', '302JIh', '24']
      ]
    }
  ];

  test.each(REAL.map((e) => [e.id, e] as const))('captured event %s verifies', (_, e) => {
    expect(eventId(e)).toBe(e.id);
    expect(verifyEvent(e)).toBe(true);
  });

  test('lnurl tag encoding matches the NIP-57 Appendix A example', () => {
    expect(encodeLnurl('https://stacker.news/.well-known/lnurlp/odell')).toBe(
      'lnurl1dp68gurn8ghj7um5v93kketj9ehx2amn9uh8wetvdskkkmn0wahz7mrww4excup0dajx2mrv92x9xp'
    );
  });

  test('long pay URLs are encoded past the 90-character bech32 limit', () => {
    const url = `https://example.com/.well-known/lnurlp/${'a'.repeat(80)}`;
    const l = encodeLnurl(url);
    expect(l.length).toBeGreaterThan(90);
    expect(decodeLnurl(l).url).toBe(url);
  });
});

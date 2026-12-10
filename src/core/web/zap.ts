/**
 * Fetches (never pays) a zap invoice, per NIP-57 (nostr-protocol/nips, 57.md): builds a
 * kind 9734 zap request signed with a throwaway key made for this one call, sends it to the
 * Lightning Address callback, and checks that the invoice commits to that zap request.
 * The key is never stored or returned, and nothing is published to relays.
 */
import { schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import type { Check, Detail } from '../report.js';
import type { Fetch } from '../dns/doh.js';
import type { PayRequest } from '../checks/lnaddr.js';
import type { Invoice } from '../encoding/bolt11.js';
import { encode, bytesToWords } from '../encoding/bech32.js';
import { equal, fromHex, toHex, utf8 } from '../encoding/bytes.js';
import { isXOnlyPubkey } from '../encoding/xonly.js';
import {
  amountCheck,
  amountProblem,
  callbackUrl,
  check,
  decodePr,
  invoiceDetails,
  requestInvoice
} from './invoice.js';

/** A signed Nostr event (NIP-01). */
export interface NostrEvent {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
}

export type EventTemplate = Pick<NostrEvent, 'created_at' | 'kind' | 'tags' | 'content'>;

export interface ZapOptions {
  /** The Lightning Address's pay URL in plain https form; it goes into the `lnurl` tag as bech32. */
  lnurl: string;
  fetch?: Fetch;
  now?: Date;
  /** Where the receipt would be published. Defaults to one public relay. */
  relays?: string[];
}

export interface ZapInvoiceResult {
  checks: Check[];
  url?: string;
  /** The signed zap request that was sent (public data; the key that signed it is gone). */
  zapRequest?: NostrEvent;
  /** The exact JSON sent as the `nostr` parameter; the invoice must commit to sha256 of it. */
  zapRequestJson?: string;
  pr?: string;
  invoice?: Invoice;
}

export const DEFAULT_ZAP_RELAYS: readonly string[] = ['wss://relay.damus.io'];

/**
 * NIP-01 string escaping: only line break, double quote, backslash, carriage return, tab,
 * backspace and form feed are escaped; every other character is kept verbatim.
 */
function nip01String(s: string): string {
  let out = '"';
  for (const ch of s) {
    switch (ch) {
      case '\n':
        out += '\\n';
        break;
      case '"':
        out += '\\"';
        break;
      case '\\':
        out += '\\\\';
        break;
      case '\r':
        out += '\\r';
        break;
      case '\t':
        out += '\\t';
        break;
      case '\b':
        out += '\\b';
        break;
      case '\f':
        out += '\\f';
        break;
      default:
        out += ch;
    }
  }
  return out + '"';
}

/** The NIP-01 serialization `[0,pubkey,created_at,kind,tags,content]` the event id hashes. */
export function serializeEvent(event: EventTemplate & { pubkey: string }): string {
  const tags = event.tags.map((t) => `[${t.map(nip01String).join(',')}]`).join(',');
  return `[0,${nip01String(event.pubkey)},${event.created_at},${event.kind},[${tags}],${nip01String(event.content)}]`;
}

/** sha256 of the NIP-01 serialization, as lowercase hex. */
export function eventId(event: EventTemplate & { pubkey: string }): string {
  return toHex(sha256(utf8(serializeEvent(event))));
}

/** Signs an event template with a 32-byte secret key (BIP 340 Schnorr over the event id). */
export function signEvent(template: EventTemplate, secretKey: Uint8Array): NostrEvent {
  const pubkey = toHex(schnorr.getPublicKey(secretKey));
  const unsigned = {
    pubkey,
    created_at: template.created_at,
    kind: template.kind,
    tags: template.tags.map((t) => [...t]),
    content: template.content
  };
  const id = eventId(unsigned);
  const sig = toHex(schnorr.sign(fromHex(id), secretKey));
  return { id, ...unsigned, sig };
}

const HEX64 = /^[0-9a-f]{64}$/;

/** True when `event` is shaped like a NIP-01 event, its id matches its content, and its signature verifies. */
export function verifyEvent(event: unknown): boolean {
  if (typeof event !== 'object' || event === null) return false;
  const e = event as Record<string, unknown>;
  if (typeof e.id !== 'string' || !HEX64.test(e.id)) return false;
  if (typeof e.pubkey !== 'string' || !HEX64.test(e.pubkey)) return false;
  if (typeof e.sig !== 'string' || !/^[0-9a-f]{128}$/.test(e.sig)) return false;
  if (typeof e.content !== 'string') return false;
  if (!Number.isSafeInteger(e.created_at) || !Number.isSafeInteger(e.kind)) return false;
  if (
    !Array.isArray(e.tags) ||
    !e.tags.every((t) => Array.isArray(t) && t.every((v) => typeof v === 'string'))
  )
    return false;
  const id = eventId({
    pubkey: e.pubkey,
    created_at: e.created_at as number,
    kind: e.kind as number,
    tags: e.tags as string[][],
    content: e.content
  });
  if (id !== e.id) return false;
  try {
    return schnorr.verify(fromHex(e.sig), fromHex(e.id), fromHex(e.pubkey));
  } catch {
    return false;
  }
}

/** bech32 `lnurl1…` form of an https URL (LUD-01), without the 90-character limit. */
export function encodeLnurl(url: string): string {
  return encode('lnurl', bytesToWords(utf8(url)), 'bech32');
}

/**
 * Builds the kind 9734 zap request (NIP-57 Appendix A) with empty content and signs it with
 * the given key. Exported for tests; `fetchZapInvoice` makes a fresh key for every call.
 */
export function buildZapRequest(
  secretKey: Uint8Array,
  params: {
    recipientPubkey: string;
    amountMsat: bigint;
    lnurl: string;
    relays: readonly string[];
    createdAt: number;
  }
): NostrEvent {
  return signEvent(
    {
      kind: 9734,
      created_at: params.createdAt,
      content: '',
      tags: [
        ['relays', ...params.relays],
        ['amount', params.amountMsat.toString()],
        ['lnurl', encodeLnurl(params.lnurl)],
        ['p', params.recipientPubkey.toLowerCase()]
      ]
    },
    secretKey
  );
}

/** Other encodings of the same event a server might hash after parsing and re-serializing it. */
function reencodings(event: NostrEvent): string[] {
  const keys = Object.keys(event) as Array<keyof NostrEvent>;
  const sorted = [...keys].sort();
  const enc = (order: Array<keyof NostrEvent>, spaced: boolean): string => {
    const [comma, colon] = spaced ? [', ', ': '] : [',', ':'];
    const value = (v: unknown): string =>
      Array.isArray(v) ? `[${v.map(value).join(comma)}]` : JSON.stringify(v);
    return `{${order.map((k) => `${JSON.stringify(k)}${colon}${value(event[k])}`).join(comma)}}`;
  };
  return [enc(keys, true), enc(sorted, false), enc(sorted, true)];
}

function descriptionHashCheck(
  invoice: Invoice,
  zapRequest: NostrEvent,
  sent: string,
  metadata: string
): Check {
  const id = 'zap.description-hash';
  const expected = sha256(utf8(sent));
  const fix =
    'When the callback gets a `nostr` parameter, create the invoice with a description hash of sha256 of that parameter exactly as received, and nothing else (NIP-57).';
  if (!invoice.descriptionHash) {
    return check(
      id,
      'fail',
      'The invoice has a plain description instead of a hash of the zap request, so it does not commit to it as NIP-57 requires.',
      {
        details: [
          { label: 'Description', value: (invoice.description ?? '').slice(0, 300) },
          { label: 'sha256(zap request)', value: toHex(expected), mono: true }
        ],
        fix
      }
    );
  }
  const got = invoice.descriptionHash;
  const details: Detail[] = [
    { label: 'Invoice hash', value: toHex(got), mono: true },
    { label: 'sha256(zap request)', value: toHex(expected), mono: true }
  ];
  if (equal(got, expected)) {
    return check(id, 'pass', 'The invoice commits to the zap request, as NIP-57 requires.', {
      details: details.slice(0, 1)
    });
  }
  const metadataHash = sha256(utf8(metadata));
  const metadataDetail: Detail = {
    label: 'sha256(metadata)',
    value: toHex(metadataHash),
    mono: true
  };
  if (equal(got, metadataHash)) {
    return check(
      id,
      'fail',
      'The invoice commits to the Lightning Address metadata, not the zap request. The server ignores zap requests, so zaps to this address do not work in practice.',
      { details: [...details, metadataDetail], fix }
    );
  }
  if (reencodings(zapRequest).some((s) => equal(got, sha256(utf8(s))))) {
    return check(
      id,
      'warn',
      'The invoice commits to the zap request, but re-encoded with different spacing or key order rather than exactly as sent.',
      {
        details,
        fix: 'Hash the `nostr` parameter exactly as received, and put that same string in the receipt\'s "description" tag (NIP-57).'
      }
    );
  }
  return check(
    id,
    'fail',
    "The invoice's description hash matches neither the zap request nor the Lightning Address metadata.",
    { details: [...details, metadataDetail], fix }
  );
}

/**
 * Sends a zap request for `amountMsat` to `recipientPubkey` through the address's callback and
 * checks the returned invoice. Nothing is paid or published; the signing key exists only
 * for the duration of this call.
 */
export async function fetchZapInvoice(
  pay: PayRequest,
  amountMsat: bigint,
  recipientPubkey: string,
  opts: ZapOptions
): Promise<ZapInvoiceResult> {
  const checks: Check[] = [];
  if (!pay.allowsNostr) {
    checks.push(
      check(
        'zap.fetch',
        'skip',
        'Zaps are not enabled for this address ("allowsNostr" is not true), so no zap invoice was requested.'
      )
    );
    return { checks };
  }
  if (pay.nostrPubkey === undefined || !isXOnlyPubkey(pay.nostrPubkey)) {
    checks.push(
      check(
        'zap.fetch',
        'skip',
        'The address has no valid "nostrPubkey" to sign zap receipts, so no zap invoice was requested.'
      )
    );
    return { checks };
  }
  if (!isXOnlyPubkey(recipientPubkey)) {
    checks.push(
      check(
        'zap.fetch',
        'skip',
        'There is no valid Nostr public key to zap, so no zap invoice was requested.'
      )
    );
    return { checks };
  }
  const problem = amountProblem(pay, amountMsat);
  if (problem) {
    checks.push(check('zap.fetch', 'fail', problem));
    return { checks };
  }

  const now = opts.now ?? new Date();
  const lnurl = encodeLnurl(opts.lnurl);
  const secretKey = schnorr.utils.randomSecretKey();
  let zapRequest: NostrEvent;
  try {
    zapRequest = buildZapRequest(secretKey, {
      recipientPubkey,
      amountMsat,
      lnurl: opts.lnurl,
      relays: opts.relays?.length ? opts.relays : DEFAULT_ZAP_RELAYS,
      createdAt: Math.floor(now.getTime() / 1000)
    });
  } finally {
    secretKey.fill(0);
  }
  const sent = JSON.stringify(zapRequest);
  const url = callbackUrl(pay.callback, [
    ['amount', amountMsat.toString()],
    ['nostr', sent],
    ['lnurl', lnurl]
  ]);
  const base = { url, zapRequest, zapRequestJson: sent };

  const answer = await requestInvoice(url, opts.fetch);
  if (!answer.ok) {
    checks.push(check('zap.fetch', 'fail', answer.message, { details: answer.details }));
    return { checks, ...base };
  }
  const { pr } = answer;
  checks.push(
    check('zap.fetch', 'pass', 'The server returned an invoice for the zap request.', {
      details: [{ label: 'Zap request id', value: zapRequest.id, mono: true }]
    })
  );

  const decoded = decodePr(pr, 'zap.decode');
  if ('failure' in decoded) {
    checks.push(decoded.failure);
    return { checks, ...base, pr };
  }
  const { invoice } = decoded;
  checks.push(
    check('zap.decode', 'info', 'The zap invoice decodes and its signature is valid.', {
      details: invoiceDetails(invoice)
    })
  );
  checks.push(descriptionHashCheck(invoice, zapRequest, sent, pay.metadata));
  checks.push(amountCheck('zap.amount', invoice, amountMsat));
  return { checks, ...base, pr, invoice };
}

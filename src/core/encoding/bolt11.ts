/**
 * BOLT11 Lightning invoices, decoded per BOLT #11 (lightning/bolts,
 * 11-payment-encoding.md) with the reader rules applied: required fields,
 * fixed field lengths, minimal integers, unknown even feature bits and the
 * signature (low-S when `n` is given, public-key recovery otherwise).
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { fail, DecodeError } from '../errors.js';
import { decode, convertBits } from './bech32.js';
import { equal, fromUtf8, utf8 } from './bytes.js';

export type Network = 'mainnet' | 'testnet' | 'signet' | 'regtest';

/** One hop of an `r` (route hint) field. */
export interface RouteHop {
  /** 33-byte node id at the start of the channel. */
  pubkey: Uint8Array;
  /** `block x tx x output`, e.g. `66051x263430x1800`. */
  shortChannelId: string;
  feeBaseMsat: number;
  feeProportionalMillionths: number;
  cltvExpiryDelta: number;
}

export type FallbackKind = 'p2pkh' | 'p2sh' | 'p2wpkh' | 'p2wsh' | 'p2tr' | 'witness';

/** An `f` (on-chain fallback) field. Unknown versions (19-31) are skipped. */
export interface Fallback {
  /** 0-16 witness version, 17 P2PKH, 18 P2SH. */
  version: number;
  kind: FallbackKind;
  /** Witness program, or the 20-byte hash for P2PKH and P2SH. */
  program: Uint8Array;
}

export interface Invoice {
  /** The human-readable part, lower case, e.g. `lnbc2500u`. */
  hrp: string;
  network: Network;
  /** Absent for any-amount invoices. */
  amountMsat?: bigint;
  /** Creation time, Unix seconds. */
  timestamp: number;
  /** `p`, 32 bytes. */
  paymentHash: Uint8Array;
  /** `s`, 32 bytes. */
  paymentSecret: Uint8Array;
  /** `d`; exactly one of `description` and `descriptionHash` is set. */
  description?: string;
  /** `h`, 32 bytes. */
  descriptionHash?: Uint8Array;
  /** 33-byte node id: from `n` when present, otherwise recovered from the signature. */
  payee: Uint8Array;
  /** True when `payee` came from an `n` field rather than key recovery. */
  payeeFromField: boolean;
  /** `x`, seconds; 3600 when absent. */
  expiry: number;
  /** `c`; 18 when absent. */
  minFinalCltvExpiryDelta: number;
  /** `f` fields in the writer's order of preference. */
  fallbacks: Fallback[];
  /** One entry per `r` field, each a list of hops. */
  routes: RouteHop[][];
  /** `9`: set feature bit numbers, ascending. */
  features: number[];
  /** `m`, payment metadata. */
  metadata?: Uint8Array;
  signature: {
    /** 64 bytes, r || s. */
    compact: Uint8Array;
    /** Recovery id, 0-3. */
    recovery: number;
  };
}

/** Feature bits BOLT 9 lists for the invoice (`9`) context, by even bit. */
export const INVOICE_FEATURES: Readonly<Record<number, string>> = {
  8: 'var_onion_optin',
  14: 'payment_secret',
  16: 'basic_mpp',
  24: 'option_route_blinding',
  36: 'option_attribution_data',
  48: 'option_payment_metadata'
};

const TAG = {
  p: 1,
  r: 3,
  features: 5,
  x: 6,
  f: 9,
  d: 13,
  s: 16,
  n: 19,
  h: 23,
  c: 24,
  m: 27
} as const;

// Longest first, so `lnbcrt` is not read as `lnbc` plus an amount.
const PREFIXES: readonly (readonly [string, Network])[] = [
  ['lnbcrt', 'regtest'],
  ['lntbs', 'signet'],
  ['lnbc', 'mainnet'],
  ['lntb', 'testnet']
];

// Millisatoshis per unit: 1 BTC = 10^11 msat.
const MSAT_PER: Record<string, bigint> = {
  '': 100_000_000_000n,
  m: 100_000_000n,
  u: 100_000n,
  n: 100n
};

const TIMESTAMP_WORDS = 7;
const SIGNATURE_WORDS = 104;
const HOP_BYTES = 51;

function parseHrp(hrp: string): { network: Network; amountMsat?: bigint } {
  if (!hrp.startsWith('ln'))
    fail(`Not a Lightning invoice: the prefix "${hrp}" does not start with "ln".`);
  const match = PREFIXES.find(
    ([p]) => hrp.startsWith(p) && /^(\d+[munp]?)?$/.test(hrp.slice(p.length))
  );
  if (!match) {
    const known = PREFIXES.find(([p]) => hrp.startsWith(p));
    if (known)
      fail(`The amount "${hrp.slice(known[0].length)}" is not a number followed by m, u, n or p.`);
    fail(`Unknown network prefix "${hrp}"; expected lnbc, lntb, lntbs or lnbcrt.`);
  }
  const [prefix, network] = match;
  const amount = hrp.slice(prefix.length);
  if (amount === '') return { network };
  const last = amount.at(-1)!;
  const multiplier = /\d/.test(last) ? '' : last;
  const digits = BigInt(multiplier ? amount.slice(0, -1) : amount);
  if (multiplier === 'p') {
    if (digits % 10n !== 0n) {
      fail(
        `The amount ${amount} is a fraction of a millisatoshi; pico-bitcoin amounts must end in 0.`
      );
    }
    return { network, amountMsat: digits / 10n };
  }
  return { network, amountMsat: digits * MSAT_PER[multiplier]! };
}

function wordsToInt(words: readonly number[]): bigint {
  let n = 0n;
  for (const w of words) n = (n << 5n) | BigInt(w);
  return n;
}

/** Integer field (`x`, `c`): must be minimal and fit in a JS number. */
function minimalInt(words: readonly number[], name: string): number {
  if (words[0] === 0)
    fail(`The ${name} field has leading zeros; it must use the shortest encoding.`);
  const n = wordsToInt(words);
  if (n > BigInt(Number.MAX_SAFE_INTEGER)) fail(`The ${name} field is too large.`);
  return Number(n);
}

// BOLT #1 "Unicode characters validation": readers reject Cc, Cf, Cs and Co
// characters and the line (U+2028) and paragraph (U+2029) separators.
const BANNED_CHAR = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\u2028\u2029]/u;

function checkText(text: string): void {
  const m = BANNED_CHAR.exec(text);
  if (m) {
    const code = m[0].codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0');
    fail(
      `The description (d) contains U+${code}, a control or format character invoices may not use.`
    );
  }
}

function fieldBytes(words: readonly number[], name: string): Uint8Array {
  try {
    return Uint8Array.from(convertBits(words, 5, 8, false));
  } catch (e) {
    if (e instanceof DecodeError) fail(`The ${name} field has padding bits that are not zero.`);
    throw e;
  }
}

function fixedBytes(words: readonly number[], length: number, name: string): Uint8Array {
  if (words.length !== length) {
    fail(`The ${name} field is ${words.length} characters long; it must be ${length}.`);
  }
  return fieldBytes(words, name);
}

function parseFeatures(words: readonly number[]): number[] {
  if (words[0] === 0)
    fail('The features (9) field has leading zeros; it must use the shortest encoding.');
  const bits: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[words.length - 1 - i]!;
    for (let b = 0; b < 5; b++) if ((w >> b) & 1) bits.push(i * 5 + b);
  }
  for (const bit of bits) {
    if (bit % 2 === 0 && !(bit in INVOICE_FEATURES)) {
      fail(`Requires feature bit ${bit}, which is unknown; wallets must refuse to pay it.`);
    }
  }
  const has = (even: number): boolean => bits.includes(even) || bits.includes(even + 1);
  if (has(16) && !has(14))
    fail('Sets basic_mpp (bit 16/17) without payment_secret (bit 14/15), which it depends on.');
  return bits;
}

function parseFallback(words: readonly number[]): Fallback | undefined {
  if (words.length === 0) fail('A fallback address (f) field is empty.');
  const version = words[0]!;
  if (version > 18) return undefined;
  const program = fieldBytes(words.slice(1), 'fallback address (f)');
  if (version === 17 || version === 18) {
    if (program.length !== 20)
      fail(`A ${version === 17 ? 'P2PKH' : 'P2SH'} fallback address is not 20 bytes.`);
    return { version, kind: version === 17 ? 'p2pkh' : 'p2sh', program };
  }
  if (program.length < 2 || program.length > 40) {
    fail(
      `A segwit fallback address has a ${program.length}-byte program; it must be 2 to 40 bytes.`
    );
  }
  let kind: FallbackKind = 'witness';
  if (version === 0) {
    if (program.length === 20) kind = 'p2wpkh';
    else if (program.length === 32) kind = 'p2wsh';
    else
      fail(
        `A version 0 fallback address has a ${program.length}-byte program; it must be 20 or 32 bytes.`
      );
  } else if (version === 1 && program.length === 32) {
    kind = 'p2tr';
  }
  return { version, kind, program };
}

function readBE(bytes: Uint8Array, start: number, length: number): number {
  let n = 0;
  for (let i = start; i < start + length; i++) n = n * 256 + bytes[i]!;
  return n;
}

function parseRoute(words: readonly number[]): RouteHop[] {
  const bytes = fieldBytes(words, 'route hint (r)');
  if (bytes.length === 0 || bytes.length % HOP_BYTES !== 0) {
    fail(`A route hint (r) field is ${bytes.length} bytes; each hop takes ${HOP_BYTES}.`);
  }
  const hops: RouteHop[] = [];
  for (let off = 0; off < bytes.length; off += HOP_BYTES) {
    hops.push({
      pubkey: bytes.slice(off, off + 33),
      shortChannelId: `${readBE(bytes, off + 33, 3)}x${readBE(bytes, off + 36, 3)}x${readBE(bytes, off + 39, 2)}`,
      feeBaseMsat: readBE(bytes, off + 41, 4),
      feeProportionalMillionths: readBE(bytes, off + 45, 4),
      cltvExpiryDelta: readBE(bytes, off + 49, 2)
    });
  }
  return hops;
}

/** Decodes and verifies a BOLT11 invoice. Throws a DecodeError when it is malformed or the signature fails. */
export function decodeInvoice(str: string): Invoice {
  const { hrp, words } = decode(str.trim(), false);
  const { network, amountMsat } = parseHrp(hrp);
  if (words.length < TIMESTAMP_WORDS + SIGNATURE_WORDS)
    fail('Too short to hold a timestamp and a signature.');

  const signed = words.slice(0, -SIGNATURE_WORDS);
  const sigBytes = Uint8Array.from(convertBits(words.slice(-SIGNATURE_WORDS), 5, 8, false));
  const timestamp = Number(wordsToInt(signed.slice(0, TIMESTAMP_WORDS)));

  let paymentHash: Uint8Array | undefined;
  let paymentSecret: Uint8Array | undefined;
  let description: string | undefined;
  let descriptionHash: Uint8Array | undefined;
  let nodeId: Uint8Array | undefined;
  let expiry: number | undefined;
  let cltv: number | undefined;
  let features: number[] | undefined;
  let metadata: Uint8Array | undefined;
  const fallbacks: Fallback[] = [];
  const routes: RouteHop[][] = [];

  let pos = TIMESTAMP_WORDS;
  while (pos < signed.length) {
    if (signed.length - pos < 3) fail('Ends with a cut-off tagged field.');
    const tag = signed[pos]!;
    const len = signed[pos + 1]! * 32 + signed[pos + 2]!;
    pos += 3;
    if (pos + len > signed.length) fail('A tagged field runs past the end of the invoice.');
    const data = signed.slice(pos, pos + len);
    pos += len;

    switch (tag) {
      case TAG.p:
        if (paymentHash) fail('Has more than one payment hash (p) field.');
        paymentHash = fixedBytes(data, 52, 'payment hash (p)');
        break;
      case TAG.s:
        if (paymentSecret) fail('Has more than one payment secret (s) field.');
        paymentSecret = fixedBytes(data, 52, 'payment secret (s)');
        break;
      case TAG.h: {
        const h = fixedBytes(data, 52, 'description hash (h)');
        descriptionHash ??= h;
        break;
      }
      case TAG.n: {
        const n = fixedBytes(data, 53, 'payee node id (n)');
        nodeId ??= n;
        break;
      }
      case TAG.d: {
        const d = fieldBytes(data, 'description (d)');
        let text: string;
        try {
          text = fromUtf8(d);
        } catch {
          fail('The description (d) field is not valid UTF-8.');
        }
        checkText(text);
        description ??= text;
        break;
      }
      case TAG.x: {
        const x = minimalInt(data, 'expiry (x)');
        expiry ??= x;
        break;
      }
      case TAG.c: {
        const c = minimalInt(data, 'min_final_cltv_expiry_delta (c)');
        cltv ??= c;
        break;
      }
      case TAG.features: {
        const bits = parseFeatures(data);
        features ??= bits;
        break;
      }
      case TAG.m: {
        const m = fieldBytes(data, 'metadata (m)');
        metadata ??= m;
        break;
      }
      case TAG.f: {
        const fb = parseFallback(data);
        if (fb) fallbacks.push(fb);
        break;
      }
      case TAG.r:
        routes.push(parseRoute(data));
        break;
      default:
        // Unknown fields are skipped, as the spec requires.
        break;
    }
  }

  if (!paymentHash) fail('Has no payment hash (p) field.');
  if (!paymentSecret) fail('Has no payment secret (s) field.');
  if (description === undefined && !descriptionHash)
    fail('Has neither a description (d) nor a description hash (h).');
  if (description !== undefined && descriptionHash)
    fail('Has both a description (d) and a description hash (h); it must have one.');

  const recovery = sigBytes[64]!;
  if (recovery > 3) fail(`The signature's recovery id is ${recovery}; it must be 0 to 3.`);
  const compact = sigBytes.slice(0, 64);
  const msgHash = sha256(Uint8Array.from([...utf8(hrp), ...convertBits(signed, 5, 8, true)]));

  let payee: Uint8Array;
  if (nodeId) {
    let ok: boolean;
    try {
      ok = secp256k1.verify(compact, msgHash, nodeId, { prehash: false, lowS: true });
    } catch {
      ok = false;
    }
    if (!ok) {
      const highS = isHighS(compact);
      fail(
        highS
          ? 'The signature uses a high S value, which is not allowed when the payee (n) field is set.'
          : 'The signature does not match the payee node id in the n field.'
      );
    }
    payee = nodeId;
  } else {
    try {
      const recovered = Uint8Array.from([recovery, ...compact]);
      payee = secp256k1.recoverPublicKey(recovered, msgHash, { prehash: false });
    } catch {
      fail('The signature is invalid: no public key can be recovered from it.');
    }
  }

  const invoice: Invoice = {
    hrp,
    network,
    timestamp,
    paymentHash,
    paymentSecret,
    payee,
    payeeFromField: nodeId !== undefined,
    expiry: expiry ?? 3600,
    minFinalCltvExpiryDelta: cltv ?? 18,
    fallbacks,
    routes,
    features: features ?? [],
    signature: { compact, recovery }
  };
  if (amountMsat !== undefined) invoice.amountMsat = amountMsat;
  if (description !== undefined) invoice.description = description;
  if (descriptionHash) invoice.descriptionHash = descriptionHash;
  if (metadata) invoice.metadata = metadata;
  return invoice;
}

function isHighS(compact: Uint8Array): boolean {
  try {
    return secp256k1.Signature.fromBytes(compact, 'compact').hasHighS();
  } catch {
    return false;
  }
}

/** When the invoice stops being payable, Unix seconds. */
export function expiresAt(invoice: Invoice): number {
  return invoice.timestamp + invoice.expiry;
}

/**
 * LUD-06: true when the invoice's `h` equals sha256 of the exact UTF-8
 * metadata string the LNURL-pay endpoint returned. False when there is no `h`.
 */
export function descriptionHashMatches(invoice: Invoice, metadata: string): boolean {
  if (!invoice.descriptionHash) return false;
  return equal(sha256(utf8(metadata)), invoice.descriptionHash);
}

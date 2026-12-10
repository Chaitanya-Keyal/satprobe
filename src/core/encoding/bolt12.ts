/**
 * BOLT12 offers (`lno1…`): decoding and the reader checks from the spec.
 * https://github.com/lightning/bolts/blob/master/12-offer-encoding.md
 *
 * `decodeOffer` throws a DecodeError only when the bytes cannot be read: bad
 * bech32, a broken TLV stream, or a known field with the wrong size or an
 * invalid public key. Everything else the spec tells readers to refuse
 * (missing description, unknown required fields, bad UTF-8, ...) comes back
 * from `offerProblems` as sentences, so a report can show the decoded offer
 * next to what is wrong with it.
 */
import { fail } from '../errors.js';
import { decodeNoChecksum, wordsToBytes } from './bech32.js';
import { fromUtf8, toHex } from './bytes.js';
import { ByteReader, isValidPoint, parseTlvStream, readTu64, type TlvRecord } from './tlv.js';

export const OFFER_PREFIX = 'lno';

const T = {
  chains: 2n,
  metadata: 4n,
  currency: 6n,
  amount: 8n,
  description: 10n,
  features: 12n,
  absoluteExpiry: 14n,
  paths: 16n,
  issuer: 18n,
  quantityMax: 20n,
  issuerId: 22n
} as const;
const KNOWN = new Set<bigint>(Object.values(T));

export type ChainName = 'mainnet' | 'testnet' | 'testnet4' | 'signet' | 'regtest' | 'liquidv1';

/**
 * Genesis block hashes as block explorers show them. `chain_hash` in BOLT
 * messages is the same hash in internal byte order, i.e. reversed.
 * Bitcoin values from Bitcoin Core's chainparams.cpp; liquidv1 from the
 * BOLT12 test vectors.
 */
const GENESIS: Record<ChainName, string> = {
  mainnet: '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f',
  testnet: '000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943',
  testnet4: '00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043',
  signet: '00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6',
  regtest: '0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206',
  liquidv1: '0360208a889692372c8d68b084a62efdf60ea1a359a04c94b20d223658276614'
};
const CHAIN_BY_HASH = new Map<string, ChainName>(
  Object.entries(GENESIS).map(([name, display]) => [reverseHex(display), name as ChainName])
);

export interface OfferChain {
  /** `chain_hash` as encoded (internal byte order). */
  hash: Uint8Array;
  /** Set when the hash is a chain we know. */
  name?: ChainName;
}

export type IntroductionNode =
  | { kind: 'node_id'; nodeId: Uint8Array }
  /** A channel end (`sciddir`): direction 0 is node_id_1 of the channel, 1 is node_id_2. */
  | { kind: 'sciddir'; shortChannelId: string; direction: 0 | 1 };

export interface BlindedHop {
  blindedNodeId: Uint8Array;
  /** Bytes of `encrypted_recipient_data` for this hop. */
  encryptedDataLength: number;
}

export interface BlindedPath {
  /** `first_node_id`: where the payer enters the path. */
  introduction: IntroductionNode;
  /** `first_path_key`. */
  pathKey: Uint8Array;
  /** `num_hops` is `hops.length`. Zero is decoded but is a problem. */
  hops: BlindedHop[];
}

export interface OfferFeatures {
  bytes: Uint8Array;
  /** Set bit numbers, lowest first; bit 0 is the last byte's lowest bit. */
  bits: number[];
}

export type OfferTextField = 'offer_currency' | 'offer_description' | 'offer_issuer';

export interface Offer {
  /** Every TLV record in order, including unknown ones. */
  records: TlvRecord[];
  /** `offer_chains`. Absent means bitcoin mainnet only; see `offerChainNames`. */
  chains?: OfferChain[];
  metadata?: Uint8Array;
  /** ISO 4217 code. When set, `amount` is in that currency's minor unit. */
  currency?: string;
  /** Millisatoshis without `currency`; otherwise minor units of `currency` (e.g. cents). */
  amount?: bigint;
  description?: string;
  features?: OfferFeatures;
  /** Seconds since 1970-01-01 UTC after which the offer must not be used. */
  absoluteExpiry?: bigint;
  paths?: BlindedPath[];
  issuer?: string;
  /** 0 means no limit; absent means one item per invoice. */
  quantityMax?: bigint;
  /** `offer_issuer_id`: the node to ask for an invoice when there are no paths. */
  issuerId?: Uint8Array;
  /** TLV types this decoder doesn't know, in order. Odd ones are allowed. */
  unknownTypes: bigint[];
  /** Text fields that are not valid UTF-8 (decoded with U+FFFD in their place). */
  invalidUtf8: OfferTextField[];
}

/** Decodes an `lno1…` offer. Throws a DecodeError when it cannot be read. */
export function decodeOffer(input: string): Offer {
  // A "+" must sit between two bech32 characters, so "++" is not a join.
  if (/\+\s*\+/.test(input)) fail('Has two "+" joins in a row.');
  const { hrp, words } = decodeNoChecksum(input);
  if (hrp !== OFFER_PREFIX) {
    fail(`Starts with "${hrp}1", but BOLT12 offers start with "${OFFER_PREFIX}1".`);
  }
  const stream = parseTlvStream(wordsToBytes(words), (t) => KNOWN.has(t));

  const offer: Offer = {
    records: stream.records,
    unknownTypes: stream.records.map((r) => r.type).filter((t) => !KNOWN.has(t)),
    invalidUtf8: []
  };
  const text = (value: Uint8Array, field: OfferTextField): string => {
    try {
      return fromUtf8(value);
    } catch {
      offer.invalidUtf8.push(field);
      return new TextDecoder().decode(value);
    }
  };

  for (const { type, value } of stream.records) {
    switch (type) {
      case T.chains:
        offer.chains = readChains(value);
        break;
      case T.metadata:
        offer.metadata = value;
        break;
      case T.currency:
        offer.currency = text(value, 'offer_currency');
        break;
      case T.amount:
        offer.amount = readTu64(value, 'the offer_amount');
        break;
      case T.description:
        offer.description = text(value, 'offer_description');
        break;
      case T.features:
        offer.features = { bytes: value, bits: featureBits(value) };
        break;
      case T.absoluteExpiry:
        offer.absoluteExpiry = readTu64(value, 'the offer_absolute_expiry');
        break;
      case T.paths:
        offer.paths = readPaths(value);
        break;
      case T.issuer:
        offer.issuer = text(value, 'offer_issuer');
        break;
      case T.quantityMax:
        offer.quantityMax = readTu64(value, 'the offer_quantity_max');
        break;
      case T.issuerId:
        if (value.length !== 33) {
          fail(`The offer_issuer_id is ${value.length} bytes long; a public key is 33.`);
        }
        if (!isValidPoint(value)) fail('The offer_issuer_id is not a valid public key.');
        offer.issuerId = value;
        break;
    }
  }
  return offer;
}

function readChains(value: Uint8Array): OfferChain[] {
  if (value.length % 32 !== 0) {
    fail(
      `The offer_chains value is ${value.length} bytes long; it must hold 32-byte chain hashes.`
    );
  }
  const chains: OfferChain[] = [];
  for (let i = 0; i < value.length; i += 32) {
    const hash = value.slice(i, i + 32);
    const name = CHAIN_BY_HASH.get(toHex(hash));
    chains.push(name === undefined ? { hash } : { hash, name });
  }
  return chains;
}

function readPaths(value: Uint8Array): BlindedPath[] {
  const r = new ByteReader(value, 'offer_paths');
  const paths: BlindedPath[] = [];
  while (r.remaining > 0) {
    const n = paths.length + 1;
    const first = r.peek();
    let introduction: IntroductionNode;
    if (first === 0 || first === 1) {
      const b = r.bytesOf(9, `the first node of path ${n}`);
      introduction = {
        kind: 'sciddir',
        shortChannelId: formatScid(b.subarray(1)),
        direction: first
      };
    } else if (first === 2 || first === 3) {
      introduction = { kind: 'node_id', nodeId: r.point(`the first node id of path ${n}`) };
    } else {
      fail(
        `In offer_paths, path ${n} starts with byte 0x${toHex(Uint8Array.of(first ?? 0))}, ` +
          'which is neither a public key nor a channel reference.'
      );
    }
    const pathKey = r.point(`the path key of path ${n}`);
    const numHops = r.u8(`the hop count of path ${n}`);
    const hops: BlindedHop[] = [];
    for (let h = 1; h <= numHops; h++) {
      const where = `hop ${h} of path ${n}`;
      const blindedNodeId = r.point(`the blinded node id of ${where}`);
      const encryptedDataLength = r.u16(`the encrypted data length of ${where}`);
      r.bytesOf(encryptedDataLength, `the encrypted data of ${where}`);
      hops.push({ blindedNodeId, encryptedDataLength });
    }
    paths.push({ introduction, pathKey, hops });
  }
  return paths;
}

/** BOLT #7 short_channel_id as block x transaction x output, e.g. "0x0x42". */
function formatScid(b: Uint8Array): string {
  const block = (b[0]! << 16) | (b[1]! << 8) | b[2]!;
  const tx = (b[3]! << 16) | (b[4]! << 8) | b[5]!;
  const output = (b[6]! << 8) | b[7]!;
  return `${block}x${tx}x${output}`;
}

function featureBits(bytes: Uint8Array): number[] {
  const bits: number[] = [];
  for (let i = bytes.length - 1; i >= 0; i--) {
    const byte = bytes[i]!;
    for (let k = 0; k < 8; k++) if ((byte >> k) & 1) bits.push((bytes.length - 1 - i) * 8 + k);
  }
  return bits;
}

/** The chains the offer is for; an offer without `offer_chains` is for bitcoin mainnet. */
export function offerChainNames(offer: Offer): string[] {
  if (offer.chains === undefined) return ['mainnet'];
  return offer.chains.map((c) => c.name ?? `unknown chain ${toHex(c.hash)}`);
}

/**
 * ISO 4217 minor-unit exponents that are not 2. Codes not listed here are
 * assumed to use 2 (cents).
 */
const EXPONENTS: Record<string, number> = {
  BIF: 0,
  CLP: 0,
  DJF: 0,
  GNF: 0,
  ISK: 0,
  JPY: 0,
  KMF: 0,
  KRW: 0,
  PYG: 0,
  RWF: 0,
  UGX: 0,
  UYI: 0,
  VND: 0,
  VUV: 0,
  XAF: 0,
  XOF: 0,
  XPF: 0,
  BHD: 3,
  IQD: 3,
  JOD: 3,
  KWD: 3,
  LYD: 3,
  OMR: 3,
  TND: 3,
  CLF: 4,
  UYW: 4
};

/** Digits after the decimal point for an ISO 4217 code (2 unless listed as different). */
export function currencyExponent(code: string): number {
  return EXPONENTS[code] ?? 2;
}

/** "any amount", "10000 msat (10 sat)" or "USD 100.00". */
export function formatOfferAmount(offer: Offer): string {
  const { amount, currency } = offer;
  if (amount === undefined) return 'any amount';
  if (currency !== undefined) {
    const exp = currencyExponent(currency);
    if (exp === 0) return `${currency} ${amount}`;
    const s = amount.toString().padStart(exp + 1, '0');
    return `${currency} ${s.slice(0, -exp)}.${s.slice(-exp)}`;
  }
  return amount % 1000n === 0n ? `${amount} msat (${amount / 1000n} sat)` : `${amount} msat`;
}

const MAX_MSAT = 0x1d24b2dfac520000n;
const EXPERIMENTAL_MIN = 1000000000n;
const EXPERIMENTAL_MAX = 1999999999n;
/** BOLT #1: readers reject text with these Unicode categories. */
const FORBIDDEN_TEXT = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Zl}\p{Zp}]/u;

export interface OfferProblemOptions {
  /** When given, an offer past its `offer_absolute_expiry` is a problem. */
  now?: Date;
}

/**
 * Applies the reader requirements of BOLT #12 (and BOLT #1 text rules) to a
 * decoded offer. Each entry is a sentence saying what is wrong; an empty list
 * means a wallet may request an invoice from this offer.
 */
export function offerProblems(offer: Offer, options: OfferProblemOptions = {}): string[] {
  const problems: string[] = [];

  for (const t of offer.unknownTypes) {
    const inRange = (t >= 1n && t <= 79n) || (t >= EXPERIMENTAL_MIN && t <= EXPERIMENTAL_MAX);
    if (!inRange) {
      problems.push(
        `Has field type ${t}, outside the ranges offers may use (1 to 79 and ` +
          `${EXPERIMENTAL_MIN} to ${EXPERIMENTAL_MAX}).`
      );
    } else if (t % 2n === 0n) {
      problems.push(`Has field type ${t}, which is unknown and even, so wallets must refuse it.`);
    }
  }

  if (offer.features !== undefined) {
    if (offer.features.bytes[0] === 0) {
      problems.push('offer_features starts with a zero byte; it must be minimally encoded.');
    }
    // BOLT #9 defines no offer features yet, so every even bit is an unknown required one.
    const even = offer.features.bits.filter((b) => b % 2 === 0);
    if (even.length > 0) {
      problems.push(
        `offer_features sets unknown required feature ${even.length > 1 ? 'bits' : 'bit'} ` +
          `${even.join(', ')}.`
      );
    }
  }

  if (offer.chains !== undefined && offer.chains.length === 0) {
    problems.push('offer_chains is present but lists no chains.');
  }

  const texts: [OfferTextField, string | undefined][] = [
    ['offer_currency', offer.currency],
    ['offer_description', offer.description],
    ['offer_issuer', offer.issuer]
  ];
  for (const [field, value] of texts) {
    if (value === undefined) continue;
    if (offer.invalidUtf8.includes(field)) problems.push(`${field} is not valid UTF-8.`);
    else if (FORBIDDEN_TEXT.test(value)) {
      problems.push(`${field} contains control or formatting characters, which BOLT #1 forbids.`);
    }
  }

  const { amount, currency } = offer;
  if (
    currency !== undefined &&
    !offer.invalidUtf8.includes('offer_currency') &&
    !/^[A-Z]{3}$/.test(currency)
  ) {
    problems.push(`offer_currency "${currency}" is not a three-letter ISO 4217 code.`);
  }
  if (amount !== undefined) {
    if (offer.description === undefined) {
      problems.push(
        'Has an amount but no description; an offer with an amount must say what it is for.'
      );
    }
    if (amount === 0n) problems.push('offer_amount is 0; it must be greater than zero.');
    if (currency === undefined && amount > MAX_MSAT) {
      problems.push(`offer_amount is ${amount} msat, more than 21 million bitcoin.`);
    }
  } else if (currency !== undefined) {
    problems.push(`Sets a currency (${currency}) but no amount.`);
  }

  const paths = offer.paths ?? [];
  if (offer.issuerId === undefined && paths.length === 0) {
    problems.push(
      'Has neither offer_issuer_id nor offer_paths, so there is no node to ask for an invoice.'
    );
  }
  paths.forEach((p, i) => {
    if (p.hops.length === 0) problems.push(`Blinded path ${i + 1} in offer_paths has no hops.`);
  });

  if (options.now !== undefined && offer.absoluteExpiry !== undefined) {
    const nowSeconds = BigInt(Math.floor(options.now.getTime() / 1000));
    if (nowSeconds > offer.absoluteExpiry) {
      const when = new Date(Number(offer.absoluteExpiry) * 1000).toISOString();
      problems.push(`Expired at ${when.replace('.000Z', 'Z')}.`);
    }
  }

  return problems;
}

function reverseHex(hex: string): string {
  return (hex.match(/../g) ?? []).reverse().join('');
}

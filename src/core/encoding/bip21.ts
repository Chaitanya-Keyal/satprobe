/**
 * `bitcoin:` URIs per BIP 21 as updated by BIP 321. Parsing is lenient: unknown
 * and repeated parameters are kept for the checks to judge; only URIs that can't
 * be split into an address and parameters are rejected.
 */
import { fail } from '../errors.js';
import { fromUtf8, utf8 } from './bytes.js';

/** Parameter keys defined by BIP 321, plus the payjoin keys from BIP 78/77. */
export const KNOWN_KEYS = {
  amount: 'Amount in BTC',
  label: 'Label for the recipient',
  message: 'Message describing the payment',
  pop: 'Proof of payment callback URI (BIP 321)',
  lightning: 'BOLT11 invoice',
  lno: 'BOLT12 offer',
  pay: 'BIP 351 private payment address',
  sp: 'Silent Payments address (BIP 352)',
  bc: 'Mainnet segwit address',
  tb: 'Testnet segwit address',
  bcrt: 'Regtest segwit address',
  pj: 'Payjoin endpoint (BIP 78/77)',
  pjos: 'Payjoin output substitution switch (BIP 78)'
} as const satisfies Record<string, string>;

export type KnownKey = keyof typeof KNOWN_KEYS;

/** Keys BIP 321 says must not appear more than once (`amount` per its examples). */
export const SINGLE_KEYS: readonly KnownKey[] = ['amount', 'label', 'message', 'pop'];

export interface UriParam {
  /** Lower-cased key as written, including any `req-` prefix. */
  key: string;
  /** `key` without the `req-` prefix. */
  name: string;
  /** True when the key starts with `req-`. */
  required: boolean;
  /** Percent-decoded value; empty when the parameter has no `=`. */
  value: string;
  /** The parameter exactly as it appeared in the URI. */
  raw: string;
}

export interface BitcoinUri {
  /** Percent-decoded address part; may be empty. */
  address: string;
  params: UriParam[];
}

const SCHEME = 'bitcoin:';

/** Parses a `bitcoin:` URI into its address part and ordered parameters. */
export function parseBitcoinUri(uri: string): BitcoinUri {
  if (uri.slice(0, SCHEME.length).toLowerCase() !== SCHEME) {
    fail('Does not start with "bitcoin:".');
  }
  for (let i = 0; i < uri.length; i++) {
    const c = uri.charCodeAt(i);
    if (c > 0x20 && c !== 0x7f) continue;
    const what = c === 0x20 ? 'a space' : 'a control character';
    fail(`Contains ${what} at position ${i + 1}; encode it as %XX.`);
  }
  const rest = uri.slice(SCHEME.length);
  const q = rest.indexOf('?');
  const address = percentDecode(q === -1 ? rest : rest.slice(0, q), 'The address');
  const params: UriParam[] = [];
  if (q !== -1) {
    for (const raw of rest.slice(q + 1).split('&')) {
      if (raw === '') continue;
      const eq = raw.indexOf('=');
      const rawKey = eq === -1 ? raw : raw.slice(0, eq);
      if (rawKey === '') fail(`Parameter "${raw}" has no name before "=".`);
      const key = percentDecode(rawKey, `Parameter name "${rawKey}"`).toLowerCase();
      const value = eq === -1 ? '' : percentDecode(raw.slice(eq + 1), `The value of "${key}"`);
      const required = key.startsWith('req-');
      params.push({ key, name: required ? key.slice(4) : key, required, value, raw });
    }
  }
  return { address, params };
}

/** Decodes %XX escapes as UTF-8; `+` stays a plus sign (RFC 3986). */
function percentDecode(s: string, what: string): string {
  if (!s.includes('%')) return s;
  const input = utf8(s);
  const out: number[] = [];
  for (let i = 0; i < input.length; i++) {
    if (input[i] !== 0x25) {
      out.push(input[i]!);
      continue;
    }
    const hex = String.fromCharCode(input[i + 1] ?? 0, input[i + 2] ?? 0);
    if (!/^[0-9a-fA-F]{2}$/.test(hex)) fail(`${what} has a "%" not followed by two hex digits.`);
    out.push(parseInt(hex, 16));
    i += 2;
  }
  try {
    return fromUtf8(Uint8Array.from(out));
  } catch {
    fail(`${what} has percent-escapes that are not valid UTF-8.`);
  }
}

/** All parameters with this name, with or without `req-`, in URI order. */
export function getParams(uri: BitcoinUri, name: string): UriParam[] {
  const n = name.toLowerCase();
  return uri.params.filter((p) => p.name === n);
}

/** The first parameter with this name, with or without `req-`. */
export function getParam(uri: BitcoinUri, name: string): UriParam | undefined {
  return getParams(uri, name)[0];
}

/** True when `name` is a key this parser knows. */
export function isKnownKey(name: string): name is KnownKey {
  return Object.hasOwn(KNOWN_KEYS, name);
}

/** `req-` parameters whose name is not known; a wallet must refuse the URI. */
export function unknownRequired(uri: BitcoinUri): UriParam[] {
  return uri.params.filter((p) => p.required && !isKnownKey(p.name));
}

/** Names from SINGLE_KEYS that appear more than once (`pop` and `req-pop` count together). */
export function repeatedSingleKeys(uri: BitcoinUri): KnownKey[] {
  return SINGLE_KEYS.filter((k) => getParams(uri, k).length > 1);
}

/** Parses a BIP 21 amount (decimal BTC, at most 8 decimals) into satoshis. */
export function parseAmount(value: string): bigint {
  const m = /^(\d*)(?:\.(\d*))?$/.exec(value);
  if (!m || value === '' || value === '.') {
    fail(`Amount "${value}" is not a decimal number of BTC like 0.0015.`);
  }
  const whole = m[1] ?? '';
  const frac = m[2] ?? '';
  if (frac.length > 8) fail(`Amount "${value}" has more than 8 decimal places.`);
  const sats = BigInt(whole || '0') * 100_000_000n + BigInt(frac.padEnd(8, '0'));
  if (sats > 2_100_000_000_000_000n) fail(`Amount "${value}" is more than 21 million BTC.`);
  return sats;
}

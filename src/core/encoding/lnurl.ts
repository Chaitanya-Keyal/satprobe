/**
 * LNURL strings: bech32 `lnurl1…` (LUD-01) and the LUD-17 schemes
 * (`lnurlp://`, `lnurlw://`, `lnurlc://`, `keyauth://`).
 */
import { fail } from '../errors.js';
import { decode as decodeBech32, wordsToBytes } from './bech32.js';
import { fromUtf8 } from './bytes.js';

export type LnurlKind = 'pay' | 'withdraw' | 'channel' | 'auth';

export interface Lnurl {
  /** The https URL (http for .onion hosts) a wallet would request. */
  url: string;
  form: 'bech32' | 'lud17';
  /** From the LUD-17 scheme, or the `tag` query parameter of a bech32 LNURL. */
  kind?: LnurlKind;
}

const SCHEMES: Record<string, LnurlKind> = {
  lnurlp: 'pay',
  lnurlw: 'withdraw',
  lnurlc: 'channel',
  keyauth: 'auth'
};

const TAGS: Record<string, LnurlKind> = {
  payRequest: 'pay',
  withdrawRequest: 'withdraw',
  channelRequest: 'channel',
  login: 'auth'
};

/** Decodes an LNURL (optionally prefixed with `lightning:`) to the URL it points to. */
export function decodeLnurl(input: string): Lnurl {
  let str = input.trim();
  if (str.toLowerCase().startsWith('lightning:')) str = str.slice('lightning:'.length);
  const scheme = /^([a-z]+):\/\//i.exec(str)?.[1]?.toLowerCase();
  if (scheme !== undefined && Object.hasOwn(SCHEMES, scheme)) {
    const rest = str.slice(scheme.length + 3);
    const url = parseUrl(`https://${rest}`);
    if (url.hostname.endsWith('.onion')) url.protocol = 'http:';
    return { url: url.href, form: 'lud17', kind: SCHEMES[scheme]! };
  }
  if (!str.toLowerCase().startsWith('lnurl1')) {
    fail('Does not start with "lnurl1" or an LNURL scheme such as "lnurlp://".');
  }
  const { hrp, words, variant } = decodeBech32(str, false);
  if (hrp !== 'lnurl') fail(`Prefix is "${hrp}", expected "lnurl".`);
  if (variant !== 'bech32') fail('Uses a bech32m checksum; LNURL uses bech32.');
  const text = fromUtf8(wordsToBytes(words));
  const url = parseUrl(text);
  const onion = url.hostname.endsWith('.onion');
  if (url.protocol !== 'https:' && !(onion && url.protocol === 'http:')) {
    fail(`Decodes to "${text}"; an LNURL must use https, or http for a .onion host.`);
  }
  const out: Lnurl = { url: text, form: 'bech32' };
  const tag = url.searchParams.get('tag');
  if (tag !== null && Object.hasOwn(TAGS, tag)) out.kind = TAGS[tag]!;
  return out;
}

function parseUrl(text: string): URL {
  try {
    return new URL(text);
  } catch {
    fail(`Decodes to "${text}", which is not a valid URL.`);
  }
}

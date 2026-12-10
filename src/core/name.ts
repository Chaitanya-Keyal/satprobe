/**
 * Parses `₿user@domain` / `user@domain` into the DNS names satprobe looks up, and
 * describes any non-English characters so lookalike names can't hide.
 */
import { fail } from './errors.js';

/** Scripts we name explicitly; anything else is reported as "another script". */
const SCRIPTS = [
  'Latin',
  'Cyrillic',
  'Greek',
  'Armenian',
  'Georgian',
  'Hebrew',
  'Arabic',
  'Devanagari',
  'Bengali',
  'Tamil',
  'Telugu',
  'Thai',
  'Han',
  'Hiragana',
  'Katakana',
  'Hangul',
  'Cherokee'
] as const;

const SCRIPT_RE = SCRIPTS.map((s) => [s, new RegExp(`^\\p{Script=${s}}$`, 'u')] as const);

export function scriptOf(ch: string): string {
  for (const [name, re] of SCRIPT_RE) if (re.test(ch)) return name;
  return /^\p{L}$/u.test(ch) ? 'another script' : 'a symbol';
}

export interface ForeignChar {
  char: string;
  /** e.g. `U+0430` */
  codePoint: string;
  script: string;
  /** Which part of the name it is in. */
  part: 'user' | 'domain';
}

export interface ParsedName {
  /** Input after trimming and dropping a leading ₿. */
  input: string;
  /** User part as DNS uses it (lowercase, punycode). */
  user: string;
  /** Domain as DNS uses it (lowercase, punycode, no trailing dot). */
  domain: string;
  /** Unicode forms, set only when they differ from the DNS forms. */
  userUnicode?: string;
  domainUnicode?: string;
  /** `user.user._bitcoin-payment.domain.` */
  recordName: string;
  /** Non-ASCII characters, in order. Empty for plain English names. */
  foreign: ForeignChar[];
  /** Labels that mix more than one script, e.g. Latin and Cyrillic. */
  mixedScriptLabels: string[];
  /** True if the input had upper-case letters (DNS ignores case; Lightning Address does not). */
  hadUpperCase: boolean;
}

const LABEL_MAX = 63;
const NAME_MAX = 253;

/** Converts one label to its DNS form (punycode) using the URL parser's IDNA rules. */
function toAsciiLabel(label: string, part: string): string {
  if (/^[\x21-\x7e]*$/.test(label)) return label.toLowerCase();
  let host: string;
  try {
    host = new URL(`http://${label}.invalid`).hostname;
  } catch {
    fail(`The ${part} part "${label}" can't be written as a DNS name.`);
  }
  return host.slice(0, -'.invalid'.length);
}

/** Converts a punycode label back to Unicode for display, using the same parser. */
function toUnicodeDomain(domain: string): string {
  // URL keeps hosts in ASCII; decode xn-- labels ourselves.
  return domain
    .split('.')
    .map((l) => (l.startsWith('xn--') ? (punycodeDecode(l.slice(4)) ?? l) : l))
    .join('.');
}

export function parseName(raw: string): ParsedName {
  const input = raw.trim().replace(/^₿/, '').trim();
  if (input === '') fail('Enter a name like alice@example.com.');
  const parts = input.split('@');
  if (parts.length !== 2) fail('A name has exactly one "@", like alice@example.com.');
  const [userIn, domainIn] = parts as [string, string];
  if (userIn === '') fail('The part before "@" is empty.');
  if (domainIn === '') fail('The part after "@" is empty.');
  if (/\s/.test(input)) fail('The name contains a space.');

  const domainTrimmed = domainIn.replace(/\.$/, '');
  if (!domainTrimmed.includes('.')) fail(`"${domainTrimmed}" is not a full domain name.`);

  const user = userIn
    .split('.')
    .map((l) => toAsciiLabel(l, 'user'))
    .join('.');
  const domain = domainTrimmed
    .split('.')
    .map((l) => toAsciiLabel(l, 'domain'))
    .join('.');

  for (const label of [...user.split('.'), ...domain.split('.')]) {
    if (label === '') fail('The name has two dots in a row, or starts with a dot.');
    if (label.length > LABEL_MAX) fail(`"${label}" is longer than the 63 characters DNS allows.`);
  }
  const recordName = `${user}.user._bitcoin-payment.${domain}.`;
  if (recordName.length - 1 > NAME_MAX) fail('The name is longer than DNS allows.');

  const foreign: ForeignChar[] = [];
  const mixedScriptLabels: string[] = [];
  const domainUnicode = toUnicodeDomain(domain);
  const userUnicode = toUnicodeDomain(user);
  for (const [part, text] of [
    ['user', userUnicode],
    ['domain', domainUnicode]
  ] as const) {
    for (const label of text.split('.')) {
      const scripts = new Set<string>();
      for (const ch of label) {
        if (/^\p{L}$/u.test(ch)) scripts.add(scriptOf(ch));
        if (ch.codePointAt(0)! > 0x7e) {
          foreign.push({
            char: ch,
            codePoint: `U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`,
            script: scriptOf(ch),
            part
          });
        }
      }
      if (scripts.size > 1) mixedScriptLabels.push(label);
    }
  }

  const parsed: ParsedName = {
    input,
    user,
    domain,
    recordName,
    foreign,
    mixedScriptLabels,
    hadUpperCase: input !== input.toLowerCase()
  };
  if (userUnicode !== user) parsed.userUnicode = userUnicode;
  if (domainUnicode !== domain) parsed.domainUnicode = domainUnicode;
  return parsed;
}

/** Lightning Address (LUD-16) allows only these characters in the user part. */
export function isLightningAddressUser(user: string): boolean {
  return /^[a-z0-9\-_.+]+$/.test(user);
}

// RFC 3492 punycode decoder, for display only. Returns undefined on malformed input.
function punycodeDecode(input: string): string | undefined {
  const base = 36;
  const tMin = 1;
  const tMax = 26;
  const skew = 38;
  const damp = 700;
  let n = 128;
  let i = 0;
  let bias = 72;
  const output: number[] = [];
  const delim = input.lastIndexOf('-');
  for (let j = 0; j < Math.max(0, delim); j++) {
    const c = input.charCodeAt(j);
    if (c >= 0x80) return undefined;
    output.push(c);
  }
  const digit = (c: number): number =>
    c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : base;
  for (let idx = delim > 0 ? delim + 1 : 0; idx < input.length;) {
    const oldi = i;
    let w = 1;
    for (let k = base; ; k += base) {
      if (idx >= input.length) return undefined;
      const d = digit(input.charCodeAt(idx++));
      if (d >= base) return undefined;
      i += d * w;
      if (i > 0x10ffff * 64) return undefined;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (d < t) break;
      w *= base - t;
    }
    const len = output.length + 1;
    let delta = oldi === 0 ? Math.floor((i - oldi) / damp) : (i - oldi) >> 1;
    delta += Math.floor(delta / len);
    let k = 0;
    for (; delta > ((base - tMin) * tMax) >> 1; k += base)
      delta = Math.floor(delta / (base - tMin));
    bias = k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
    n += Math.floor(i / len);
    i %= len;
    if (n > 0x10ffff) return undefined;
    output.splice(i++, 0, n);
  }
  return String.fromCodePoint(...output);
}

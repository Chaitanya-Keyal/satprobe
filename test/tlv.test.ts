/**
 * BigSize and TLV stream tests against the official vectors in BOLT #1,
 * Appendix A (BigSize) and Appendix B (TLV).
 * Source: https://github.com/lightning/bolts/blob/191462825ae341f0a27098765c075f01ca9bc6c2/01-messaging.md
 * saved unchanged as test/vectors/bolt-01-messaging.md and read here as text.
 */
import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { DecodeError } from '../src/core/errors.js';
import { fromHex, toHex } from '../src/core/encoding/bytes.js';
import {
  ByteReader,
  encodeBigSize,
  isValidPoint,
  parseTlvStream,
  readBigSize,
  readTu16,
  readTu32,
  readTu64
} from '../src/core/encoding/tlv.js';

const spec = readFileSync(new URL('./vectors/bolt-01-messaging.md', import.meta.url), 'utf8');

function section(start: string, end: string): string {
  const from = spec.indexOf(start);
  const to = spec.indexOf(end, from);
  if (from < 0 || to < 0) throw new Error(`Section "${start}" not found in the vector file.`);
  return spec.slice(from, to);
}

interface BigSizeVector {
  name: string;
  value: string;
  bytes: string;
  exp_error?: string;
}

/** The JSON block in a section. Values go past 2^53, so they are read as strings. */
function bigSizeVectors(text: string): BigSizeVector[] {
  const m = /```json\n([\s\S]*?)```/.exec(text);
  if (!m) throw new Error('No JSON block found.');
  return JSON.parse(m[1]!.replace(/"value": (\d+)/g, '"value": "$1"')) as BigSizeVector[];
}

describe('BigSize (BOLT #1 Appendix A)', () => {
  const decoding = bigSizeVectors(
    section('### BigSize Decoding Tests', '### BigSize Encoding Tests')
  );
  const encoding = bigSizeVectors(section('### BigSize Encoding Tests', '## Appendix B'));

  test('vector counts', () => {
    expect(decoding.length).toBe(18);
    expect(encoding.length).toBe(8);
  });

  for (const v of decoding) {
    test(`decode: ${v.name}`, () => {
      const bytes = fromHex(v.bytes);
      if (v.exp_error !== undefined) {
        expect(() => readBigSize(bytes)).toThrow(DecodeError);
      } else {
        const r = readBigSize(bytes);
        expect(r.value).toBe(BigInt(v.value));
        expect(r.next).toBe(bytes.length);
      }
    });
  }

  for (const v of encoding) {
    test(`encode: ${v.name}`, () => {
      expect(toHex(encodeBigSize(BigInt(v.value)))).toBe(v.bytes);
    });
  }

  test('error messages say what was wrong', () => {
    expect(() => readBigSize(fromHex('fd00fc'), 0, 'a TLV type')).toThrow(
      'A TLV type is not minimally encoded.'
    );
    expect(() => readBigSize(fromHex('fd00'), 0, 'a TLV type')).toThrow(
      'The data ends partway through a TLV type.'
    );
  });
});

// --- Appendix B: the n1 and n2 namespaces, decoded with the tlv.ts primitives. ---

type Namespace = 'n1' | 'n2';
const KNOWN: Record<Namespace, bigint[]> = { n1: [1n, 2n, 3n, 254n], n2: [0n, 11n] };

function exact(value: Uint8Array, n: number): void {
  if (value.length !== n) throw new DecodeError(`Expected ${n} bytes, got ${value.length}.`);
}

/** Decodes a stream the way Appendix B defines n1 and n2; returns field values as strings. */
function decodeNamespace(ns: Namespace, bytes: Uint8Array): Record<string, string> {
  const stream = parseTlvStream(bytes, (t) => KNOWN[ns].includes(t));
  if (stream.unknownEven.length > 0) throw new DecodeError('Unknown even type.');
  const out: Record<string, string> = {};
  for (const { type, value } of stream.records) {
    if (ns === 'n1' && type === 1n) out.amount_msat = readTu64(value).toString();
    if (ns === 'n1' && type === 2n) {
      exact(value, 8);
      const n = (from: number, to: number) => Number(BigInt('0x' + toHex(value.slice(from, to))));
      out.scid = `${n(0, 3)}x${n(3, 6)}x${n(6, 8)}`;
    }
    if (ns === 'n1' && type === 3n) {
      exact(value, 49);
      const r = new ByteReader(value, 'tlv3');
      out.node_id = toHex(r.point('node_id'));
      out.amount_msat_1 = r.u64('amount_msat_1').toString();
      out.amount_msat_2 = r.u64('amount_msat_2').toString();
    }
    if (ns === 'n1' && type === 254n) {
      exact(value, 2);
      out.cltv_delta = new ByteReader(value, 'tlv4').u16('cltv_delta').toString();
    }
    if (ns === 'n2' && type === 0n) out.amount_msat = readTu64(value).toString();
    if (ns === 'n2' && type === 11n) out.cltv_expiry = readTu32(value).toString();
  }
  return out;
}

interface StreamVector {
  valid: boolean;
  hex: string;
  /** Second line: the reason, explanation or expected values. */
  note: string;
  namespaces: Namespace[];
  /** The "### ..." heading it sits under. */
  heading: string;
}

/** Reads every "1. (In)valid stream: 0x…" item in Appendix B with its scope. */
function streamVectors(): StreamVector[] {
  const text = section('## Appendix B', '## Appendix C');
  const out: StreamVector[] = [];
  let namespaces: Namespace[] = ['n1', 'n2'];
  let heading = '';
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.startsWith('### ')) heading = line.slice(4);
    if (/^(The following|In addition, the following) TLV stream/.test(line)) {
      const scope = line + ' ' + (lines[i + 1] ?? '');
      namespaces = scope.includes('`n1`') ? ['n1'] : scope.includes('`n2`') ? ['n2'] : ['n1', 'n2'];
    }
    const m = /^1\. (Valid|Invalid) stream: 0x([0-9a-f ]*)$/.exec(line);
    if (m) {
      const note = (lines[i + 1] ?? '').replace(/^2\. \w+: /, '');
      out.push({
        valid: m[1] === 'Valid',
        hex: m[2]!.replace(/ /g, ''),
        note,
        namespaces,
        heading
      });
    }
  }
  return out;
}

describe('TLV streams (BOLT #1 Appendix B)', () => {
  const vectors = streamVectors();

  test('vector counts', () => {
    expect(vectors.filter((v) => !v.valid).length).toBe(38);
    expect(vectors.filter((v) => v.valid).length).toBe(19);
  });

  for (const v of vectors) {
    for (const ns of v.namespaces) {
      const label = `${v.valid ? 'valid' : 'invalid'} in ${ns}: 0x${v.hex} (${v.note})`;
      test(label, () => {
        const bytes = fromHex(v.hex);
        if (!v.valid) {
          expect(() => decodeNamespace(ns, bytes)).toThrow(DecodeError);
          return;
        }
        const values = decodeNamespace(ns, bytes);
        const expected: Record<string, string> = {};
        for (const [, key, val] of v.note.matchAll(/`(\w+)`=(\S+)/g)) expected[key!] = val!;
        expect(values).toEqual(expected);
      });
    }
  }

  const n1Valid = vectors.filter((v) => v.valid && v.namespaces.includes('n1'));
  const anyInvalid = vectors.filter(
    (v) => !v.valid && v.heading === 'TLV Decoding Failures' && v.namespaces.length === 2
  );

  test('appending an invalid stream to a valid one fails', () => {
    for (const good of n1Valid) {
      for (const bad of anyInvalid) {
        expect(() => decodeNamespace('n1', fromHex(good.hex + bad.hex))).toThrow(DecodeError);
      }
    }
  });

  test('appending a higher-numbered valid stream to a lower-numbered one decodes', () => {
    const typesOf = (hex: string) => parseTlvStream(fromHex(hex)).records.map((r) => r.type);
    let pairs = 0;
    for (const a of n1Valid) {
      for (const b of n1Valid) {
        const ta = typesOf(a.hex);
        const tb = typesOf(b.hex);
        if (ta.length === 0 || tb.length === 0 || ta[ta.length - 1]! >= tb[0]!) continue;
        pairs++;
        expect(() => decodeNamespace('n1', fromHex(a.hex + b.hex))).not.toThrow();
      }
    }
    expect(pairs).toBeGreaterThan(0);
  });

  test('unknown types are split into even and odd', () => {
    const s = parseTlvStream(fromHex('0100' + '0200' + '2100' + 'fd0102' + '00'), (t) => t === 1n);
    expect(s.records.map((r) => r.type)).toEqual([1n, 2n, 33n, 258n]);
    expect(s.unknownEven).toEqual([2n, 258n]);
    expect(s.unknownOdd).toEqual([33n]);
  });

  test('error messages name the problem', () => {
    expect(() => parseTlvStream(fromHex('0201000100'))).toThrow(
      'TLV type 1 comes after type 2; types must be in increasing order.'
    );
    expect(() => parseTlvStream(fromHex('01000100'))).toThrow('TLV type 1 appears twice.');
    expect(() => parseTlvStream(fromHex('0f03aa'))).toThrow(
      'TLV type 15 says it holds 3 bytes, but only 1 are left.'
    );
  });
});

describe('truncated integers', () => {
  test('tu64, tu32 and tu16 accept minimal encodings', () => {
    expect(readTu64(new Uint8Array())).toBe(0n);
    expect(readTu64(fromHex('ffffffffffffffff'))).toBe((1n << 64n) - 1n);
    expect(readTu32(fromHex('ffffffff'))).toBe(0xffffffff);
    expect(readTu16(fromHex('0100'))).toBe(256);
  });

  test('a leading zero or too many bytes fails', () => {
    expect(() => readTu64(fromHex('00'))).toThrow(DecodeError);
    expect(() => readTu64(fromHex('010000000000000000'))).toThrow(DecodeError);
    expect(() => readTu32(fromHex('0100000000'))).toThrow(DecodeError);
    expect(() => readTu32(fromHex('00ff'))).toThrow(DecodeError);
    expect(() => readTu16(fromHex('010000'))).toThrow(DecodeError);
    expect(() => readTu64(fromHex('0001'), 'the offer_amount')).toThrow(
      'The offer_amount is not minimally encoded (it has a leading zero).'
    );
  });
});

describe('points', () => {
  test('prefix and curve are checked', () => {
    const good = fromHex('023da092f6980e58d2c037173180e9a465476026ee50f96695963e8efe436f54eb');
    expect(isValidPoint(good)).toBe(true);
    expect(isValidPoint(fromHex('04' + toHex(good).slice(2)))).toBe(false);
    expect(isValidPoint(good.slice(0, 32))).toBe(false);
  });
});

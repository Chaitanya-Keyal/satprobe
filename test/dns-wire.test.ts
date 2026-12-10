import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { concat, fromHex, toHex, utf8 } from '../src/core/encoding/bytes.js';
import { DecodeError } from '../src/core/errors.js';
import {
  absoluteName,
  buildQuery,
  canonicalName,
  canonicalRdata,
  compareNames,
  edeName,
  formatIPv6,
  isSubdomain,
  labelCount,
  nameEquals,
  nameToWire,
  parentName,
  parseMessage,
  rcodeName,
  toBase32Hex,
  TYPE,
  typeName,
  typeNumber,
  type Message,
  type RData,
  type ResourceRecord
} from '../src/core/dns/wire.js';

/** Reads a recorded answer: a `# query …` comment line, then hex. */
function fixture(name: string): Uint8Array {
  const text = readFileSync(new URL(`./vectors/dns/${name}.hex`, import.meta.url), 'utf8');
  const hex = text
    .split('\n')
    .filter((l) => !l.startsWith('#'))
    .join('')
    .trim();
  return fromHex(hex);
}

function u16(n: number): Uint8Array {
  return Uint8Array.of(n >> 8, n & 0xff);
}
function u32(n: number): Uint8Array {
  return Uint8Array.of(n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
}

/** One resource record in wire form (owner uncompressed unless `owner` is raw bytes). */
function rr(
  owner: string | Uint8Array,
  type: number,
  rdata: Uint8Array,
  { ttl = 300, klass = 1 } = {}
): Uint8Array {
  const name = typeof owner === 'string' ? nameToWire(owner) : owner;
  return concat(name, u16(type), u16(klass), u32(ttl), u16(rdata.length), rdata);
}

/** A response with one question (`example.com. A` at offset 12) and the given sections. */
function message({
  an = [] as Uint8Array[],
  ns = [] as Uint8Array[],
  ar = [] as Uint8Array[],
  flags = 0x8180,
  question = concat(nameToWire('example.com.'), u16(1), u16(1))
} = {}): Uint8Array {
  return concat(
    u16(0x1234),
    u16(flags),
    u16(1),
    u16(an.length),
    u16(ns.length),
    u16(ar.length),
    question,
    ...an,
    ...ns,
    ...ar
  );
}

/** Pointer to the question name (`example.com.` at offset 12). */
const PTR_QNAME = Uint8Array.of(0xc0, 0x0c);

function data<T extends RData['type']>(r: ResourceRecord, type: T): Extract<RData, { type: T }> {
  expect(r.data.type).toBe(type);
  return r.data as Extract<RData, { type: T }>;
}

function decodeError(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(DecodeError);
    return (e as Error).message;
  }
  throw new Error('expected a DecodeError');
}

describe('buildQuery', () => {
  test('example.com A with DO and CD', () => {
    expect(toHex(buildQuery('example.com.', 'A'))).toBe(
      '0000' + // id
        '0110' + // RD, CD
        '0001000000000001' + // QD=1, AN=0, NS=0, AR=1
        '076578616d706c6503636f6d00' +
        '00010001' + // A IN
        '00' + // OPT owner: root
        '0029' + // TYPE 41
        '04d0' + // UDP size 1232
        '00008000' + // ext-rcode 0, version 0, DO
        '0000' // no options
    );
  });

  test('flags off, custom id, numeric type, relative name', () => {
    const q = buildQuery('example.com', 16, {
      dnssecOk: false,
      checkingDisabled: false,
      id: 0xbeef
    });
    expect(toHex(q.subarray(0, 4))).toBe('beef0100');
    expect(toHex(q.subarray(q.length - 6, q.length - 2))).toBe('00000000');
    expect(q).toEqual(
      buildQuery('example.com.', 'txt', { dnssecOk: false, checkingDisabled: false, id: 0xbeef })
    );
  });

  test('parses back', () => {
    const m = parseMessage(buildQuery('matt.user._bitcoin-payment.mattcorallo.com', 'TXT'));
    expect(m.header.qr).toBe(false);
    expect(m.header.rd).toBe(true);
    expect(m.header.cd).toBe(true);
    expect(m.questions).toEqual([
      {
        name: 'matt.user._bitcoin-payment.mattcorallo.com.',
        type: 16,
        typeName: 'TXT',
        class: 1
      }
    ]);
    expect(m.edns).toEqual({
      udpSize: 1232,
      version: 0,
      dnssecOk: true,
      flags: 0x8000,
      options: [],
      extendedErrors: []
    });
  });

  test('root', () => {
    const q = buildQuery('.', 'DNSKEY');
    expect(toHex(q.subarray(12, 17))).toBe('0000300001');
  });

  test('rejects bad names, types and ids', () => {
    expect(decodeError(() => buildQuery('a'.repeat(64) + '.com', 'A'))).toContain('63 bytes');
    const long = Array.from({ length: 5 }, () => 'a'.repeat(63)).join('.');
    expect(decodeError(() => buildQuery(long, 'A'))).toContain('255 bytes');
    expect(decodeError(() => buildQuery('münchen.de', 'A'))).toContain('punycode');
    expect(decodeError(() => buildQuery('a..com', 'A'))).toContain('empty label');
    expect(decodeError(() => buildQuery('', 'A'))).toContain('empty');
    expect(decodeError(() => buildQuery('a b.com', 'A'))).toContain('space');
    expect(decodeError(() => buildQuery('example.com', 'NOPE'))).toContain('record type');
    expect(decodeError(() => buildQuery('example.com', 70000))).toContain('record type');
    expect(decodeError(() => buildQuery('example.com', 'A', { id: 65536 }))).toContain('16 bits');
  });

  test('a 253-character name fits; 254 does not', () => {
    const ok = ['a'.repeat(63), 'b'.repeat(63), 'c'.repeat(63), 'd'.repeat(61)].join('.');
    expect(ok.length).toBe(253);
    expect(buildQuery(ok, 'A').length).toBe(12 + 255 + 4 + 11);
    expect(() => buildQuery(ok + 'd', 'A')).toThrow(DecodeError);
  });
});

describe('names', () => {
  test('escapes round-trip', () => {
    const wire = Uint8Array.of(3, 0x61, 0x2e, 0x62, 2, 0x00, 0x5c, 3, 0x63, 0x6f, 0x6d, 0);
    const m = parseMessage(message({ question: concat(wire, u16(1), u16(1)) }));
    expect(m.questions[0]!.name).toBe('a\\.b.\\000\\\\.com.');
    expect(nameToWire(m.questions[0]!.name)).toEqual(wire);
  });

  test('helpers', () => {
    expect(absoluteName('Example.COM')).toBe('Example.COM.');
    expect(canonicalName('Example.COM')).toBe('example.com.');
    expect(nameEquals('EXAMPLE.com', 'example.COM.')).toBe(true);
    expect(labelCount('.')).toBe(0);
    expect(labelCount('*.a.example.')).toBe(3);
    expect(parentName('a.example.com.')).toBe('example.com.');
    expect(parentName('com.')).toBe('.');
    expect(parentName('.')).toBeUndefined();
    expect(isSubdomain('A.Example.com', 'example.com.')).toBe(true);
    expect(isSubdomain('example.com', 'example.com')).toBe(true);
    expect(isSubdomain('anything.', '.')).toBe(true);
    expect(isSubdomain('badexample.com', 'example.com')).toBe(false);
    expect(isSubdomain('com', 'example.com')).toBe(false);
    expect(nameToWire('ExAmple.', { canonical: true })).toEqual(nameToWire('example.'));
  });

  test('canonical order, RFC 4034 §6.1 example', () => {
    const sorted = [
      'example',
      'a.example',
      'yljkjljk.a.example',
      'Z.a.example',
      'zABC.a.EXAMPLE',
      'z.example',
      '\\001.z.example',
      '*.z.example',
      '\\200.z.example'
    ];
    const shuffled = [...sorted].reverse();
    shuffled.push(shuffled.shift()!);
    expect(shuffled.sort(compareNames)).toEqual(sorted);
    expect(compareNames('EXAMPLE.', 'example')).toBe(0);
  });

  test('type and code tables', () => {
    expect(typeName(16)).toBe('TXT');
    expect(typeName(1234)).toBe('TYPE1234');
    expect(typeNumber('nsec3param')).toBe(51);
    expect(typeNumber('TYPE1234')).toBe(1234);
    expect(typeNumber('TYPE99999')).toBeUndefined();
    expect(rcodeName(3)).toBe('NXDOMAIN');
    expect(rcodeName(16)).toBe('BADVERS');
    expect(rcodeName(99)).toBe('RCODE99');
    expect(edeName(6)).toBe('DNSSEC Bogus');
    expect(edeName(9)).toBe('DNSKEY Missing');
    expect(edeName(500)).toBe('Unknown error 500');
  });

  test('base32hex and IPv6', () => {
    // RFC 4648 §10 test vectors, lowercase and unpadded.
    expect(toBase32Hex(utf8(''))).toBe('');
    expect(toBase32Hex(utf8('f'))).toBe('co');
    expect(toBase32Hex(utf8('fo'))).toBe('cpng');
    expect(toBase32Hex(utf8('foo'))).toBe('cpnmu');
    expect(toBase32Hex(utf8('foob'))).toBe('cpnmuog');
    expect(toBase32Hex(utf8('fooba'))).toBe('cpnmuoj1');
    expect(toBase32Hex(utf8('foobar'))).toBe('cpnmuoj1e8');
    // RFC 5952 §4.
    expect(formatIPv6(fromHex('20010db8000000000000000000000001'))).toBe('2001:db8::1');
    expect(formatIPv6(fromHex('00000000000000000000000000000000'))).toBe('::');
    expect(formatIPv6(fromHex('00000000000000000000000000000001'))).toBe('::1');
    expect(formatIPv6(fromHex('20010db8000000010001000100010001'))).toBe('2001:db8:0:1:1:1:1:1');
    expect(formatIPv6(fromHex('20010db8000000000001000000000001'))).toBe('2001:db8::1:0:0:1');
  });
});

describe('parseMessage: hand-built', () => {
  test('A, AAAA, CNAME, DNAME, NS, SOA with compression', () => {
    const soa = concat(
      Uint8Array.of(2, 0x6e, 0x73),
      PTR_QNAME, // ns.example.com.
      Uint8Array.of(5, ...utf8('Admin')),
      PTR_QNAME,
      u32(2026121001),
      u32(7200),
      u32(3600),
      u32(1209600),
      u32(300)
    );
    const bytes = message({
      an: [
        rr(PTR_QNAME, TYPE.A, Uint8Array.of(192, 0, 2, 1)),
        rr(PTR_QNAME, TYPE.AAAA, fromHex('20010db8000000000000000000000001')),
        rr(PTR_QNAME, TYPE.CNAME, concat(Uint8Array.of(3, ...utf8('WWW')), PTR_QNAME)),
        rr(PTR_QNAME, TYPE.DNAME, nameToWire('example.net.'))
      ],
      ns: [rr(PTR_QNAME, TYPE.NS, PTR_QNAME), rr(PTR_QNAME, TYPE.SOA, soa, { ttl: 60 })]
    });
    const m = parseMessage(bytes);
    expect(m.header).toMatchObject({ id: 0x1234, qr: true, rd: true, ra: true, rcode: 0 });
    expect(m.rcodeName).toBe('NOERROR');
    expect(m.edns).toBeUndefined();
    const [a, aaaa, cname, dname] = m.answers as [ResourceRecord, ...ResourceRecord[]];
    expect(a.name).toBe('example.com.');
    expect(data(a, 'A').address).toBe('192.0.2.1');
    expect(data(aaaa!, 'AAAA').address).toBe('2001:db8::1');
    expect(data(cname!, 'CNAME').target).toBe('WWW.example.com.');
    // Pointers are expanded, so rdata stands alone.
    expect(cname!.rdata).toEqual(nameToWire('WWW.example.com.'));
    expect(canonicalRdata(cname!)).toEqual(nameToWire('www.example.com.'));
    expect(data(dname!, 'DNAME').target).toBe('example.net.');
    expect(data(m.authority[0]!, 'NS').target).toBe('example.com.');
    const s = m.authority[1]!;
    expect(s.ttl).toBe(60);
    expect(s.data).toEqual({
      type: 'SOA',
      mname: 'ns.example.com.',
      rname: 'Admin.example.com.',
      serial: 2026121001,
      refresh: 7200,
      retry: 3600,
      expire: 1209600,
      minimum: 300
    });
    expect(canonicalRdata(s).subarray(0, 35)).toEqual(
      concat(nameToWire('ns.example.com.'), nameToWire('admin.example.com.'))
    );
  });

  test('TXT pieces keep their lengths; bad UTF-8 is flagged, not thrown', () => {
    const piece = utf8('bitcoin:?lno=' + 'x'.repeat(242));
    expect(piece.length).toBe(255);
    const rdata = concat(Uint8Array.of(255), piece, Uint8Array.of(0, 2, 0xff, 0x41));
    const m = parseMessage(message({ an: [rr(PTR_QNAME, TYPE.TXT, rdata)] }));
    const t = data(m.answers[0]!, 'TXT');
    expect(t.strings.map((s) => s.length)).toEqual([255, 0, 2]);
    expect(t.strings.map((s) => s.utf8)).toEqual([true, true, false]);
    expect(t.strings[2]!.text).toBe('�A');
    expect(t.joined.length).toBe(257);
    expect(t.text.startsWith('bitcoin:?lno=xxx')).toBe(true);
    expect(m.answers[0]!.rdata).toEqual(rdata);
  });

  test('NSEC, RFC 4034 §4.3 example', () => {
    const rdata = fromHex(
      '04686f7374076578616d706c6503636f6d00' + '0006400100000003' + '041b' + '00'.repeat(26) + '20'
    );
    const m = parseMessage(message({ an: [rr('alfa.example.com.', TYPE.NSEC, rdata)] }));
    expect(m.answers[0]!.data).toEqual({
      type: 'NSEC',
      nextName: 'host.example.com.',
      types: [1, 15, 46, 47, 1234]
    });
    expect(m.answers[0]!.data.type === 'NSEC' && m.answers[0]!.data.types.map(typeName)).toEqual([
      'A',
      'MX',
      'RRSIG',
      'NSEC',
      'TYPE1234'
    ]);
  });

  test('DS, DNSKEY, RRSIG, NSEC3PARAM', () => {
    const key = fromHex('0101030d' + 'aa'.repeat(64));
    const sig = concat(
      u16(TYPE.TXT),
      Uint8Array.of(13, 3),
      u32(3600),
      u32(1797796865),
      u32(1796581865),
      u16(42032),
      Uint8Array.of(7, ...utf8('Example'), 0xc0, 0x14), // Example.com. via pointer to "com"
      fromHex('bb'.repeat(64))
    );
    const m = parseMessage(
      message({
        an: [
          rr(PTR_QNAME, TYPE.DS, fromHex('ec450d02' + 'cc'.repeat(32))),
          rr(PTR_QNAME, TYPE.DNSKEY, key),
          rr(PTR_QNAME, TYPE.RRSIG, sig),
          rr(PTR_QNAME, TYPE.NSEC3PARAM, fromHex('01000000' + '04' + 'deadbeef'))
        ]
      })
    );
    expect(data(m.answers[0]!, 'DS')).toMatchObject({
      keyTag: 60485,
      algorithm: 13,
      digestType: 2
    });
    expect(data(m.answers[1]!, 'DNSKEY')).toMatchObject({
      flags: 257,
      protocol: 3,
      algorithm: 13,
      zoneKey: true,
      sep: true,
      revoked: false
    });
    const r = data(m.answers[2]!, 'RRSIG');
    expect(r).toMatchObject({
      typeCovered: 16,
      typeCoveredName: 'TXT',
      algorithm: 13,
      labels: 3,
      originalTtl: 3600,
      expiration: 1797796865,
      inception: 1796581865,
      keyTag: 42032,
      signerName: 'Example.com.'
    });
    expect(r.signature.length).toBe(64);
    expect(canonicalRdata(m.answers[2]!).subarray(18, 31)).toEqual(nameToWire('example.com.'));
    expect(data(m.answers[3]!, 'NSEC3PARAM')).toEqual({
      type: 'NSEC3PARAM',
      hashAlgorithm: 1,
      flags: 0,
      iterations: 0,
      salt: fromHex('deadbeef')
    });
  });

  test('unknown types keep raw rdata', () => {
    const raw = fromHex('c00c0102'); // looks like a pointer but must stay untouched
    const m = parseMessage(message({ an: [rr(PTR_QNAME, 65280, raw)] }));
    expect(m.answers[0]).toMatchObject({
      type: 65280,
      typeName: 'TYPE65280',
      data: { type: 'unknown' }
    });
    expect(m.answers[0]!.rdata).toEqual(raw);
  });

  test('OPT: extended RCODE and Extended DNS Errors', () => {
    const ede = (code: number, text: string): Uint8Array => {
      const body = concat(u16(code), utf8(text));
      return concat(u16(15), u16(body.length), body);
    };
    const options = concat(
      ede(6, 'RRSIG with malformed signature found for example.com/dnskey (keytag=2371)'),
      ede(9, 'no SEP matching the DS found for example.com.\0'),
      u16(10),
      u16(8),
      fromHex('0102030405060708')
    );
    const opt = rr('.', TYPE.OPT, options, { klass: 512, ttl: 0x01008000 });
    const m = parseMessage(message({ flags: 0x8182, ar: [opt] }));
    expect(m.header.rcode).toBe(2);
    expect(m.rcode).toBe(18);
    expect(m.rcodeName).toBe('RCODE18');
    expect(m.additional).toEqual([]);
    expect(m.edns).toMatchObject({ udpSize: 512, version: 0, dnssecOk: true, flags: 0x8000 });
    expect(m.edns!.options.map((o) => o.code)).toEqual([15, 15, 10]);
    expect(m.edns!.extendedErrors).toEqual([
      {
        infoCode: 6,
        infoName: 'DNSSEC Bogus',
        text: 'RRSIG with malformed signature found for example.com/dnskey (keytag=2371)'
      },
      {
        infoCode: 9,
        infoName: 'DNSKEY Missing',
        text: 'no SEP matching the DS found for example.com.'
      }
    ]);

    const badvers = parseMessage(
      message({ ar: [rr('.', TYPE.OPT, new Uint8Array(0), { ttl: 0x01000000 })] })
    );
    expect(badvers.rcodeName).toBe('BADVERS');
  });

  test('SERVFAIL with an EDE and no answers', () => {
    const body = concat(u16(7), utf8('signature expired'));
    const opt = rr('.', TYPE.OPT, concat(u16(15), u16(body.length), body), { klass: 1232 });
    const m: Message = parseMessage(message({ flags: 0x8192, ar: [opt] }));
    expect(m.header.cd).toBe(true);
    expect(m.rcodeName).toBe('SERVFAIL');
    expect(m.edns!.extendedErrors[0]).toEqual({
      infoCode: 7,
      infoName: 'Signature Expired',
      text: 'signature expired'
    });
  });
});

describe('parseMessage: malformed input', () => {
  const cases: [string, Uint8Array, string][] = [
    ['empty', new Uint8Array(0), '12-byte header'],
    ['short header', fromHex('0000818000'), '12-byte header'],
    ['oversized', new Uint8Array(65536), '65535'],
    [
      // QDCOUNT says 65535 but there is one question: must fail fast, not loop.
      'lying count',
      concat(fromHex('00008180ffff000000000000'), nameToWire('a.'), u16(1), u16(1)),
      'past the end'
    ],
    [
      'pointer to itself',
      concat(fromHex('000081800001000000000000'), Uint8Array.of(0xc0, 0x0c), u16(1), u16(1)),
      'earlier name'
    ],
    [
      'pointer forwards',
      concat(fromHex('000081800001000000000000'), Uint8Array.of(0xc0, 0x10, 0), u16(1), u16(1)),
      'earlier name'
    ],
    [
      // label "a" then a pointer back to that label: a loop through a label.
      'pointer loop via label',
      concat(fromHex('000081800001000000000000'), Uint8Array.of(1, 0x61, 0xc0, 0x0c), u16(1)),
      'earlier name'
    ],
    [
      'extended label type',
      concat(fromHex('000081800001000000000000'), Uint8Array.of(0x41, 0), u16(1), u16(1)),
      'label type'
    ],
    [
      'label past end',
      concat(fromHex('000081800001000000000000'), Uint8Array.of(5, 0x61)),
      'past the end'
    ],
    [
      'rdlength past end',
      message({ an: [concat(PTR_QNAME, u16(1), u16(1), u32(0), u16(10), Uint8Array.of(1, 2))] }),
      'record data'
    ],
    ['A with 5 bytes', message({ an: [rr(PTR_QNAME, TYPE.A, new Uint8Array(5))] }), 'not 4'],
    [
      'CNAME with trailing bytes',
      message({ an: [rr(PTR_QNAME, TYPE.CNAME, concat(PTR_QNAME, Uint8Array.of(0)))] }),
      'extra bytes'
    ],
    [
      'rdata name pointing past rdata end',
      message({ an: [rr(PTR_QNAME, TYPE.NS, Uint8Array.of(3, 0x61, 0x62))] }),
      'past the end'
    ],
    [
      'TXT with no strings',
      message({ an: [rr(PTR_QNAME, TYPE.TXT, new Uint8Array(0))] }),
      'no text'
    ],
    [
      'TXT string too long',
      message({ an: [rr(PTR_QNAME, TYPE.TXT, Uint8Array.of(5, 0x61))] }),
      'TXT string'
    ],
    ['short DS', message({ an: [rr(PTR_QNAME, TYPE.DS, new Uint8Array(4))] }), 'too short'],
    [
      'NSEC windows out of order',
      message({
        an: [rr(PTR_QNAME, TYPE.NSEC, concat(PTR_QNAME, fromHex('010101000140')))]
      }),
      'out of order'
    ],
    [
      'NSEC window too long',
      message({
        an: [
          rr(PTR_QNAME, TYPE.NSEC, concat(PTR_QNAME, Uint8Array.of(0, 33, ...new Uint8Array(33))))
        ]
      }),
      'bad length'
    ],
    [
      'NSEC3 salt past end',
      message({ an: [rr(PTR_QNAME, TYPE.NSEC3, fromHex('0100000009aabb'))] }),
      'salt'
    ],
    [
      'two OPT records',
      message({ ar: [rr('.', TYPE.OPT, new Uint8Array(0)), rr('.', TYPE.OPT, new Uint8Array(0))] }),
      'more than one OPT'
    ],
    [
      'OPT outside additional',
      message({ an: [rr('.', TYPE.OPT, new Uint8Array(0))] }),
      'outside the additional'
    ],
    [
      'EDNS option past end',
      message({ ar: [rr('.', TYPE.OPT, fromHex('000f0010000600'))] }),
      'EDNS option'
    ],
    [
      'EDE too short',
      message({ ar: [rr('.', TYPE.OPT, fromHex('000f000100'))] }),
      'Extended DNS Error'
    ]
  ];
  for (const [label, bytes, msg] of cases) {
    test(label, () => {
      expect(decodeError(() => parseMessage(bytes))).toContain(msg);
    });
  }

  test('a long backwards pointer chain stops at the 255-byte limit', () => {
    // Question i is label "a" plus a pointer to question i-1, so name i has i+1 labels.
    const parts: Uint8Array[] = [Uint8Array.of(1, 0x61, 0), u16(1), u16(1)];
    let prev = 12;
    for (let i = 1; i < 130; i++) {
      const here = 12 + parts.reduce((n, p) => n + p.length, 0);
      parts.push(Uint8Array.of(1, 0x61, 0xc0 | (prev >> 8), prev & 0xff), u16(1), u16(1));
      prev = here;
    }
    const bytes = concat(fromHex('00008180008200000000000'.padEnd(24, '0')), ...parts);
    expect(decodeError(() => parseMessage(bytes))).toContain('255 bytes');
    // The first 126 questions are fine (name 126 has 127 labels: 255 bytes).
    const ok = concat(
      fromHex('00008180007f00000000000'.padEnd(24, '0')),
      ...parts.slice(0, 127 * 3)
    );
    expect(parseMessage(ok).questions.length).toBe(127);
  });
});

describe('parseMessage: recorded answers (Google DoH, 2026-12-10)', () => {
  test('BIP 353 TXT at matt.user._bitcoin-payment.mattcorallo.com', () => {
    const m = parseMessage(fixture('matt-txt'));
    expect(m.header).toMatchObject({ qr: true, rd: true, ra: true, cd: true, tc: false });
    expect(m.rcodeName).toBe('NOERROR');
    expect(m.edns?.dnssecOk).toBe(true);
    expect(m.edns?.extendedErrors).toEqual([]);
    expect(m.answers.map((r) => r.typeName).sort()).toEqual(['RRSIG', 'RRSIG', 'TXT', 'TXT']);
    for (const r of m.answers) expect(r.name).toBe('matt.user._bitcoin-payment.mattcorallo.com.');
    // Resolvers shuffle records within a set, so find each by content.
    const txts = m.answers.filter((r) => r.type === TYPE.TXT).map((r) => data(r, 'TXT'));
    const pay = txts.find((t) => t.text.startsWith('bitcoin:'))!;
    expect(pay.strings.map((s) => s.length)).toEqual([255, 235]);
    expect(pay.text.startsWith('bitcoin:bc1qztwy6xen3zdtt7z0vrgapmjtfz8acjkfp5fp7l?lno=lno1')).toBe(
      true
    );
    expect(pay.text.length).toBe(490);
    expect(txts.find((t) => t !== pay)!.text).toBe(
      "as long as it doesn't start with bitcoin:, other records should be ignored"
    );
    const sigs = m.answers
      .filter((r) => r.type === TYPE.RRSIG)
      .map((r) => data(r, 'RRSIG'))
      .sort((a, b) => a.algorithm - b.algorithm);
    expect(
      sigs.map((s) => [s.algorithm, s.keyTag, s.labels, s.signerName, s.signature.length])
    ).toEqual([
      [13, 42032, 5, 'mattcorallo.com.', 64],
      [14, 1476, 5, 'mattcorallo.com.', 96]
    ]);
  });

  test('NXDOMAIN with NSEC3 proof (empty type bitmaps allowed)', () => {
    const m = parseMessage(fixture('nobody-nxdomain'));
    expect(m.rcodeName).toBe('NXDOMAIN');
    expect(m.answers).toEqual([]);
    const nsec3 = m.authority.filter((r) => r.type === TYPE.NSEC3).map((r) => data(r, 'NSEC3'));
    expect(nsec3.length).toBe(3);
    for (const n of nsec3) {
      expect(n.hashAlgorithm).toBe(1);
      expect(n.iterations).toBe(0);
      expect(n.salt.length).toBe(8);
      expect(n.nextHashed.length).toBe(20);
      expect(n.nextHashedBase32).toMatch(/^[0-9a-v]{32}$/);
    }
    expect(nsec3.map((n) => n.types.map(typeName))).toEqual([[], ['A', 'RRSIG'], []]);
    expect(m.authority[0]!.name).toBe('mattcorallo.com.');
    expect(data(m.authority[0]!, 'SOA').mname).toBe('ns.as397444.net.');
  });

  test('github.com DS: unsigned delegation, opt-out NSEC3 from .com', () => {
    const m = parseMessage(fixture('github-ds'));
    expect(m.rcodeName).toBe('NOERROR');
    expect(m.answers).toEqual([]);
    expect(m.authority.map((r) => r.typeName)).toEqual([
      'NSEC3',
      'RRSIG',
      'SOA',
      'RRSIG',
      'NSEC3',
      'RRSIG'
    ]);
    const n = data(m.authority[0]!, 'NSEC3');
    expect(n.optOut).toBe(true);
    expect(n.flags).toBe(1);
    expect(n.salt.length).toBe(0);
    expect(m.authority[0]!.name).toBe('CK0POJMG874LJREF7EFN8430QVIT8BSM.com.');
    expect(n.types.map(typeName)).toEqual(['NS', 'SOA', 'RRSIG', 'DNSKEY', 'NSEC3PARAM']);
    expect(data(m.authority[4]!, 'NSEC3').types.map(typeName)).toEqual(['NS', 'DS', 'RRSIG']);
    expect(data(m.authority[2]!, 'SOA')).toMatchObject({
      mname: 'a.gtld-servers.net.',
      rname: 'nstld.verisign-grs.com.'
    });
  });

  test('github.com DNSKEY: unsigned zone, no RRSIGs', () => {
    const m = parseMessage(fixture('github-dnskey'));
    expect(m.rcodeName).toBe('NOERROR');
    expect(m.answers).toEqual([]);
    expect(m.authority.map((r) => r.typeName)).toEqual(['SOA']);
  });

  test('root DNSKEY', () => {
    const m = parseMessage(fixture('root-dnskey'));
    expect(m.questions[0]!.name).toBe('.');
    const keys = m.answers.filter((r) => r.type === TYPE.DNSKEY).map((r) => data(r, 'DNSKEY'));
    expect(keys.map((k) => [k.flags, k.algorithm])).toEqual([
      [256, 8],
      [257, 8],
      [257, 8]
    ]);
    expect(m.answers.every((r) => r.name === '.')).toBe(true);
  });
});

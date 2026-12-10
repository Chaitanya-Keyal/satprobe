import { describe, expect, test } from 'bun:test';
import { DecodeError } from '../src/core/errors.js';
import {
  type BitcoinUri,
  getParam,
  getParams,
  isKnownKey,
  parseAmount,
  parseBitcoinUri,
  repeatedSingleKeys,
  unknownRequired
} from '../src/core/encoding/bip21.js';

/*
 * Examples copied from the BIPs (test/vectors holds the copies they were taken from):
 * BIP 21:  https://github.com/bitcoin/bips/blob/b3a069464a8879dd858c392a788c9d19a9f7a075/bip-0021.mediawiki
 * BIP 321: https://github.com/bitcoin/bips/blob/644e484d4a8376cb8ba564a449999148aaaaf8f5/bip-0321.mediawiki
 * BIP 77:  https://github.com/bitcoin/bips/blob/9997e005765d516b40a6646317ff78b5175f630b/bip-0077.md
 */
const ADDR = '175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W';

const pairs = (u: BitcoinUri) => u.params.map((p) => [p.key, p.value]);

describe('BIP 21 examples', () => {
  test('just the address', () => {
    const u = parseBitcoinUri(`bitcoin:${ADDR}`);
    expect(u).toEqual({ address: ADDR, params: [] });
  });

  test('label', () => {
    const u = parseBitcoinUri(`bitcoin:${ADDR}?label=Luke-Jr`);
    expect(pairs(u)).toEqual([['label', 'Luke-Jr']]);
    expect(getParam(u, 'label')?.raw).toBe('label=Luke-Jr');
  });

  test('amount and label', () => {
    const u = parseBitcoinUri(`bitcoin:${ADDR}?amount=20.3&label=Luke-Jr`);
    expect(pairs(u)).toEqual([
      ['amount', '20.3'],
      ['label', 'Luke-Jr']
    ]);
    expect(parseAmount(getParam(u, 'amount')!.value)).toBe(2_030_000_000n);
  });

  test('percent-encoded message', () => {
    const u = parseBitcoinUri(
      `bitcoin:${ADDR}?amount=50&label=Luke-Jr&message=Donation%20for%20project%20xyz`
    );
    expect(getParam(u, 'message')?.value).toBe('Donation for project xyz');
    expect(getParam(u, 'message')?.raw).toBe('message=Donation%20for%20project%20xyz');
    expect(parseAmount(getParam(u, 'amount')!.value)).toBe(5_000_000_000n);
  });

  test('unknown req- parameters make the URI unusable', () => {
    const u = parseBitcoinUri(
      `bitcoin:${ADDR}?req-somethingyoudontunderstand=50&req-somethingelseyoudontget=999`
    );
    expect(unknownRequired(u).map((p) => p.name)).toEqual([
      'somethingyoudontunderstand',
      'somethingelseyoudontget'
    ]);
  });

  test('unknown optional parameters are kept and ignored', () => {
    const u = parseBitcoinUri(
      `bitcoin:${ADDR}?somethingyoudontunderstand=50&somethingelseyoudontget=999`
    );
    expect(u.params).toHaveLength(2);
    expect(unknownRequired(u)).toEqual([]);
  });
});

describe('BIP 321 examples', () => {
  test('lightning with on-chain fallback', () => {
    const u = parseBitcoinUri(`bitcoin:${ADDR}?lightning=lnbc420bogusinvoice`);
    expect(u.address).toBe(ADDR);
    expect(getParam(u, 'lightning')?.value).toBe('lnbc420bogusinvoice');
  });

  test.each([
    ['bitcoin:?lightning=lnbc420bogusinvoice', [['lightning', 'lnbc420bogusinvoice']]],
    ['bitcoin:?lno=lno1bogusoffer', [['lno', 'lno1bogusoffer']]],
    [
      'bitcoin:?lno=lno1bogusoffer&sp=sp1qsilentpayment',
      [
        ['lno', 'lno1bogusoffer'],
        ['sp', 'sp1qsilentpayment']
      ]
    ],
    ['bitcoin:?sp=sp1qsilentpayment', [['sp', 'sp1qsilentpayment']]]
  ])('empty address: %s', (uri, expected) => {
    const u = parseBitcoinUri(uri);
    expect(u.address).toBe('');
    expect(pairs(u)).toEqual(expected);
  });

  test('silent payment with fallback', () => {
    const u = parseBitcoinUri(`bitcoin:${ADDR}?sp=sp1qsilentpayment`);
    expect(u.address).toBe(ADDR);
    expect(getParam(u, 'SP')?.value).toBe('sp1qsilentpayment');
  });

  test('several bc parameters', () => {
    const u = parseBitcoinUri(
      'bitcoin:?bc=bc1qufgy354j3kmvuch987xe4s40836x3h0lg8f5nq&bc=bc1p5swkugezn97763tl0yty6556856uug0q6jflljvep9m4p7339x5qzyrh4q'
    );
    expect(getParams(u, 'bc').map((p) => p.value)).toEqual([
      'bc1qufgy354j3kmvuch987xe4s40836x3h0lg8f5nq',
      'bc1p5swkugezn97763tl0yty6556856uug0q6jflljvep9m4p7339x5qzyrh4q'
    ]);
    expect(repeatedSingleKeys(u)).toEqual([]);
  });

  test('all upper case', () => {
    const u = parseBitcoinUri(
      'BITCOIN:BC1QUFGY354J3KMVUCH987XE4S40836X3H0LG8F5NQ?BC=BC1P5SWKUGEZN97763TL0YTY6556856UUG0Q6JFLLJVEP9M4P7339X5QZYRH4Q'
    );
    expect(u.address).toBe('BC1QUFGY354J3KMVUCH987XE4S40836X3H0LG8F5NQ');
    expect(pairs(u)).toEqual([
      ['bc', 'BC1P5SWKUGEZN97763TL0YTY6556856UUG0Q6JFLLJVEP9M4P7339X5QZYRH4Q']
    ]);
    expect(u.params[0]?.raw).toStartWith('BC=');

    const v = parseBitcoinUri(
      'BITCOIN:?BC=BC1QUFGY354J3KMVUCH987XE4S40836X3H0LG8F5NQ&BC=BC1P5SWKUGEZN97763TL0YTY6556856UUG0Q6JFLLJVEP9M4P7339X5QZYRH4Q'
    );
    expect(v.address).toBe('');
    expect(getParams(v, 'bc')).toHaveLength(2);
  });

  test('tb parameter', () => {
    const u = parseBitcoinUri('bitcoin:?tb=tb1qghfhmd4zh7ncpmxl3qzhmq566jk8ckq4gafnmq');
    expect(pairs(u)).toEqual([['tb', 'tb1qghfhmd4zh7ncpmxl3qzhmq566jk8ckq4gafnmq']]);
  });

  describe('invalid URIs parse, and the problem is reported', () => {
    test('label twice', () => {
      const u = parseBitcoinUri(`bitcoin:${ADDR}?label=Luke-Jr&label=Matt`);
      expect(repeatedSingleKeys(u)).toEqual(['label']);
    });

    test.each([`bitcoin:${ADDR}?amount=42&amount=10`, `bitcoin:${ADDR}?amount=42&amount=42`])(
      'amount twice: %s',
      (uri) => {
        expect(repeatedSingleKeys(parseBitcoinUri(uri))).toEqual(['amount']);
      }
    );

    test('pop and req-pop count as the same key', () => {
      const u = parseBitcoinUri(`bitcoin:${ADDR}?pop=callback%3a&req-pop=callback%3a`);
      expect(repeatedSingleKeys(u)).toEqual(['pop']);
      expect(getParams(u, 'pop').map((p) => [p.required, p.value])).toEqual([
        [false, 'callback:'],
        [true, 'callback:']
      ]);
      // req-pop is a known key, so it doesn't count as an unknown requirement.
      expect(unknownRequired(u)).toEqual([]);
    });
  });

  describe('proof of payment values are decoded once', () => {
    test.each([
      [`bitcoin:${ADDR}?pop=initiatingapp%3a`, 'initiatingapp:'],
      [
        'bitcoin:?lightning=lnbc420bogusinvoice&pop=callbackuri%3abody%3fpop=',
        'callbackuri:body?pop='
      ],
      [`bitcoin:${ADDR}?lightning=lnbc420bogusinvoice&pop=app%3a%3f`, 'app:?'],
      [`bitcoin:${ADDR}?pop=https%3aiwantyouripaddress.com`, 'https:iwantyouripaddress.com'],
      [`bitcoin:${ADDR}?req-pop=https%3aevilwebsite.com`, 'https:evilwebsite.com']
    ])('%s', (uri, pop) => {
      expect(getParam(parseBitcoinUri(uri), 'pop')?.value).toBe(pop);
    });
  });
});

describe('BIP 77 payjoin example', () => {
  test('pj and pjos', () => {
    const u = parseBitcoinUri(
      'bitcoin:tb1q6q6de88mj8qkg0q5lupmpfexwnqjsr4d2gvx2p?amount=0.00666666&pjos=0&pj=HTTPS://PAYJO.IN/TXJCGKTKXLUUZ%23EX1WKV8CEC-OH1QYPM59NK2LXXS4890SUAXXYT25Z2VAPHP0X7YEYCJXGWAG6UG9ZU6NQ-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV'
    );
    expect(u.address).toBe('tb1q6q6de88mj8qkg0q5lupmpfexwnqjsr4d2gvx2p');
    expect(parseAmount(getParam(u, 'amount')!.value)).toBe(666_666n);
    expect(getParam(u, 'pjos')?.value).toBe('0');
    expect(getParam(u, 'pj')?.value).toStartWith('HTTPS://PAYJO.IN/TXJCGKTKXLUUZ#EX1WKV8CEC-');
    expect(u.params.every((p) => isKnownKey(p.name))).toBe(true);
  });
});

describe('parsing rules', () => {
  test('scheme is case-insensitive', () => {
    expect(parseBitcoinUri('BitCoin:?lno=x').params).toHaveLength(1);
  });

  test('keys are lower-cased, values keep their case', () => {
    const u = parseBitcoinUri('bitcoin:?LNO=LNO1ABC&Req-Foo=Bar');
    expect(pairs(u)).toEqual([
      ['lno', 'LNO1ABC'],
      ['req-foo', 'Bar']
    ]);
    expect(u.params[1]).toMatchObject({ name: 'foo', required: true, raw: 'Req-Foo=Bar' });
  });

  test('a parameter without "=" has an empty value', () => {
    expect(pairs(parseBitcoinUri('bitcoin:?flag&lno=x'))).toEqual([
      ['flag', ''],
      ['lno', 'x']
    ]);
  });

  test('empty segments are skipped', () => {
    expect(pairs(parseBitcoinUri('bitcoin:?&lno=x&&'))).toEqual([['lno', 'x']]);
    expect(parseBitcoinUri('bitcoin:?').params).toEqual([]);
  });

  test('"+" is not a space', () => {
    expect(getParam(parseBitcoinUri('bitcoin:?label=a+b'), 'label')?.value).toBe('a+b');
  });

  test('percent-escapes decode as UTF-8, including in keys', () => {
    const u = parseBitcoinUri('bitcoin:?label=M%C3%BCnchen&%6Cno=x');
    expect(getParam(u, 'label')?.value).toBe('München');
    expect(getParam(u, 'lno')?.value).toBe('x');
  });

  test('raw non-ASCII text is kept', () => {
    expect(getParam(parseBitcoinUri('bitcoin:?label=Zürich%21'), 'label')?.value).toBe('Zürich!');
  });

  test('known keys', () => {
    for (const k of ['amount', 'label', 'message', 'pop', 'lightning', 'lno', 'pay', 'sp', 'pj']) {
      expect(isKnownKey(k)).toBe(true);
    }
    expect(isKnownKey('toString')).toBe(false);
    expect(unknownRequired(parseBitcoinUri('bitcoin:?req-toString=1'))).toHaveLength(1);
  });
});

describe('broken URIs', () => {
  test.each([
    ['bitcoin', 'Does not start with "bitcoin:".'],
    ['lightning:lnbc1', 'Does not start with "bitcoin:".'],
    [`bitcoin: ${ADDR}`, 'Contains a space at position 9; encode it as %XX.'],
    ['bitcoin:?lno=abc\n', 'Contains a control character at position 17'],
    ['bitcoin:?=x', 'Parameter "=x" has no name before "=".'],
    ['bitcoin:?label=50%', 'The value of "label" has a "%" not followed by two hex digits.'],
    ['bitcoin:?label=%zz', 'The value of "label" has a "%" not followed by two hex digits.'],
    ['bitcoin:?label=%ff', 'The value of "label" has percent-escapes that are not valid UTF-8.'],
    ['bitcoin:abc%2', 'The address has a "%" not followed by two hex digits.']
  ])('%p', (uri, message) => {
    expect(() => parseBitcoinUri(uri)).toThrow(message);
  });
});

describe('parseAmount', () => {
  test.each([
    ['0', 0n],
    ['1', 100_000_000n],
    ['.5', 50_000_000n],
    ['5.', 500_000_000n],
    ['0.00000001', 1n],
    ['21000000', 2_100_000_000_000_000n]
  ])('%s BTC', (value, sats) => {
    expect(parseAmount(value)).toBe(sats);
  });

  test.each(['', '.', '50,000.00', '-1', '1e3', '0.000000001', '21000000.00000001', ' 1'])(
    'rejects %p',
    (value) => {
      expect(() => parseAmount(value)).toThrow(DecodeError);
    }
  );
});

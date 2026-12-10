import { describe, expect, test } from 'bun:test';
import { DecodeError } from '../src/core/errors.js';
import { bytesToWords, encode } from '../src/core/encoding/bech32.js';
import { utf8 } from '../src/core/encoding/bytes.js';
import { decodeLnurl } from '../src/core/encoding/lnurl.js';

/*
 * LUD-01 example and LUD-17 schemes:
 * https://github.com/lnurl/luds/blob/bd93433261872bf69bbe75e29376504b848d5353/01.md
 * https://github.com/lnurl/luds/blob/f04d4f11a88ff6b42eb14bc44710b53af4292048/17.md
 */
const LUD01 =
  'LNURL1DP68GURN8GHJ7UM9WFMXJCM99E3K7MF0V9CXJ0M385EKVCENXC6R2C35XVUKXEFCV5MKVV34X5EKZD3EV56NYD3HXQURZEPEXEJXXEPNXSCRVWFNV9NXZCN9XQ6XYEFHVGCXXCMYXYMNSERXFQ5FNS';
const LUD01_URL =
  'https://service.com/api?q=3fc3645b439ce8e7f2553a69e5267081d96dcd340693afabe04be7b0ccd178df';

const lnurl = (url: string) => encode('lnurl', bytesToWords(utf8(url)), 'bech32');

describe('LUD-01', () => {
  test('example decodes to its URL', () => {
    expect(LUD01.length).toBeGreaterThan(90);
    expect(decodeLnurl(LUD01)).toEqual({ url: LUD01_URL, form: 'bech32' });
  });

  test('lower case and the lightning: prefix', () => {
    expect(decodeLnurl(LUD01.toLowerCase()).url).toBe(LUD01_URL);
    expect(decodeLnurl(`lightning:${LUD01}`).url).toBe(LUD01_URL);
    expect(decodeLnurl(`LIGHTNING:${LUD01}`).url).toBe(LUD01_URL);
  });

  test('tag sets the kind', () => {
    expect(decodeLnurl(lnurl('https://x.com/w?tag=withdrawRequest&k1=ab')).kind).toBe('withdraw');
    expect(decodeLnurl(lnurl('https://x.com/a?tag=login&k1=ab')).kind).toBe('auth');
  });

  test('http is allowed only for .onion hosts', () => {
    const onion = 'http://examplennnnnnnn.onion/path';
    expect(decodeLnurl(lnurl(onion)).url).toBe(onion);
    expect(() => decodeLnurl(lnurl('http://service.com/api'))).toThrow(
      'Decodes to "http://service.com/api"; an LNURL must use https, or http for a .onion host.'
    );
  });

  test('a typo fails the checksum', () => {
    expect(() => decodeLnurl(LUD01.slice(0, -1) + 'T')).toThrow('Checksum does not match');
  });

  test('wrong prefix or checksum variant', () => {
    const words = bytesToWords(utf8('https://x.com'));
    expect(() => decodeLnurl(encode('lnurl', words, 'bech32m'))).toThrow(
      'Uses a bech32m checksum; LNURL uses bech32.'
    );
    expect(() => decodeLnurl('lnbc1')).toThrow(DecodeError);
    expect(() => decodeLnurl('https://x.com')).toThrow('Does not start with "lnurl1"');
  });

  test('payload that is not a URL', () => {
    expect(() => decodeLnurl(lnurl('not a url'))).toThrow(
      'Decodes to "not a url", which is not a valid URL.'
    );
  });
});

describe('LUD-17', () => {
  test.each([
    ['lnurlw://domain.com/path', 'https://domain.com/path', 'withdraw'],
    ['lnurlp://domain.com/path?x=1', 'https://domain.com/path?x=1', 'pay'],
    ['lnurlc://domain.com/c', 'https://domain.com/c', 'channel'],
    ['keyauth://domain.com/a?k1=ab', 'https://domain.com/a?k1=ab', 'auth'],
    ['LNURLP://Domain.com/path', 'https://domain.com/path', 'pay'],
    ['lnurlp://examplennnnnnnn.onion/path', 'http://examplennnnnnnn.onion/path', 'pay'],
    ['lightning:lnurlp://domain.com/path', 'https://domain.com/path', 'pay']
  ])('%s', (input, url, kind) => {
    expect(decodeLnurl(input)).toEqual({ url, form: 'lud17', kind: kind as never });
  });
});

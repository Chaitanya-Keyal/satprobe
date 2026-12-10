import { describe, expect, test } from 'bun:test';
import { isLightningAddressUser, parseName } from '../src/core/name.js';
import { DecodeError } from '../src/core/errors.js';

describe('parseName', () => {
  test('plain name, with and without ₿', () => {
    for (const input of ['alice@example.com', '₿alice@example.com', '  ₿alice@example.com ']) {
      const p = parseName(input);
      expect(p.user).toBe('alice');
      expect(p.domain).toBe('example.com');
      expect(p.recordName).toBe('alice.user._bitcoin-payment.example.com.');
      expect(p.foreign).toEqual([]);
      expect(p.domainUnicode).toBeUndefined();
    }
  });

  test('lower-cases and remembers upper case', () => {
    const p = parseName('Alice@Example.COM');
    expect(p.recordName).toBe('alice.user._bitcoin-payment.example.com.');
    expect(p.hadUpperCase).toBe(true);
  });

  test('trailing dot on the domain is accepted', () => {
    expect(parseName('alice@example.com.').domain).toBe('example.com');
  });

  test('IDN domain becomes punycode and is shown in Unicode', () => {
    const p = parseName('alice@münchen.de');
    expect(p.domain).toBe('xn--mnchen-3ya.de');
    expect(p.domainUnicode).toBe('münchen.de');
    expect(p.foreign).toEqual([
      { char: 'ü', codePoint: 'U+00FC', script: 'Latin', part: 'domain' }
    ]);
    expect(p.mixedScriptLabels).toEqual([]);
  });

  test('punycode input is decoded for display', () => {
    const p = parseName('alice@xn--mnchen-3ya.de');
    expect(p.domain).toBe('xn--mnchen-3ya.de');
    expect(p.domainUnicode).toBe('münchen.de');
  });

  test('Cyrillic lookalike is flagged as mixed script', () => {
    // "аpple" with a Cyrillic а (U+0430)
    const p = parseName('alice@аpple.com');
    expect(p.foreign[0]).toMatchObject({ codePoint: 'U+0430', script: 'Cyrillic', part: 'domain' });
    expect(p.mixedScriptLabels).toEqual(['аpple']);
  });

  test('rejects malformed names with plain messages', () => {
    const bad: Array<[string, RegExp]> = [
      ['', /Enter a name/],
      ['alice', /exactly one "@"/],
      ['a@b@c.com', /exactly one "@"/],
      ['@example.com', /before "@" is empty/],
      ['alice@', /after "@" is empty/],
      ['alice@localhost', /not a full domain/],
      ['alice@exa..mple.com', /two dots/],
      ['al ice@example.com', /space/],
      [`${'a'.repeat(64)}@example.com`, /63 characters/]
    ];
    for (const [input, msg] of bad) {
      expect(() => parseName(input)).toThrow(DecodeError);
      expect(() => parseName(input)).toThrow(msg);
    }
  });
});

test('isLightningAddressUser', () => {
  expect(isLightningAddressUser('alice.b+tips_1-x')).toBe(true);
  expect(isLightningAddressUser('Alice')).toBe(false);
  expect(isLightningAddressUser('a!b')).toBe(false);
});

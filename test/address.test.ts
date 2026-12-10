import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { DecodeError } from '../src/core/errors.js';
import { type AddressNetwork, decodeAddress, scriptPubKey } from '../src/core/encoding/address.js';
import { encodeBase58Check } from '../src/core/encoding/base58.js';
import { bytesToWords, encode } from '../src/core/encoding/bech32.js';
import { fromHex, toHex } from '../src/core/encoding/bytes.js';

/*
 * Official vectors (data only; parsed below):
 * BIP 173 and BIP 350 segwit address lists:
 *   https://github.com/bitcoin/bips/blob/24e96e870fffaa257b465ce1f0370c14aac588e8/bip-0173.mediawiki
 *   https://github.com/bitcoin/bips/blob/8d36efb3e056bce8ad90fa2e792645ac764e979e/bip-0350.mediawiki
 * Bitcoin Core key_io vectors ([string, scriptPubKey hex or key, options]):
 *   https://github.com/bitcoin/bitcoin/blob/7c200ece80575d399a552f5757c07ac2c8c7ec6c/src/test/data/key_io_valid.json
 *     sha256 90bd1d35d12763e0d00c5400b2c9fe551e532a821e1e466c20cad3aced70a7fe
 *   https://github.com/bitcoin/bitcoin/blob/fa506add25cbe5efbbabca647f5378c4128cf945/src/test/data/key_io_invalid.json
 *     sha256 c3ca74ddad7c01faaca7c26063537feb73ff2be03eb7fc83a42a655d2979261d
 */
const read = (name: string) => readFileSync(new URL(`vectors/${name}`, import.meta.url), 'utf8');
const bip173 = read('bip-0173.mediawiki');
const bip350 = read('bip-0350.mediawiki');

/** `* <tt>address</tt>: <tt>script</tt>` or `* <tt>address</tt>: reason` items after `heading`. */
function items(text: string, heading: string): [string, string][] {
  const start = text.indexOf(heading);
  if (start === -1) throw new Error(`heading not found: ${heading}`);
  const out: [string, string][] = [];
  const lines = text
    .slice(start + heading.length)
    .split('\n')
    .slice(1);
  for (const line of lines) {
    if (line.startsWith('==')) break;
    if (line.startsWith('The following') && out.length > 0) break;
    const m = /^\* <tt>(.*?)<\/tt>: (?:<tt>(.*?)<\/tt>|(.*))$/.exec(line);
    if (m) out.push([m[1]!, m[2] ?? m[3]!]);
  }
  return out;
}

const VALID = 'The following list gives valid segwit addresses';
const INVALID = 'The following list gives invalid segwit addresses';
const bip350Valid = items(bip350, VALID);
const bip350Invalid = items(bip350, INVALID);
const bip173Valid = items(bip173, VALID);
const bip173Invalid = items(bip173, INVALID);

type KeyIo = [string, string, { chain: string; isPrivkey: boolean; tryCaseFlip?: boolean }];
const keyIoValid = JSON.parse(read('key_io_valid.json')) as KeyIo[];
const keyIoInvalid = JSON.parse(read('key_io_invalid.json')) as [string][];
const keyIoAddresses = keyIoValid.filter((v) => !v[2].isPrivkey);
const keyIoPrivkeys = keyIoValid.filter((v) => v[2].isPrivkey);

const hrpNetwork = (addr: string): AddressNetwork =>
  addr.toLowerCase().startsWith('bc1') ? 'mainnet' : 'testnet';

test('the vector lists parse to the expected sizes', () => {
  expect(bip350Valid).toHaveLength(8);
  expect(bip350Invalid).toHaveLength(15);
  expect(bip173Valid).toHaveLength(6);
  expect(bip173Invalid).toHaveLength(10);
  expect(keyIoAddresses).toHaveLength(54);
  expect(keyIoPrivkeys).toHaveLength(16);
  expect(keyIoInvalid.length).toBeGreaterThan(40);
});

describe('BIP 350 segwit addresses', () => {
  test.each(bip350Valid)('valid: %s', (addr, spk) => {
    const a = decodeAddress(addr);
    expect(toHex(scriptPubKey(a))).toBe(spk);
    expect(a.network).toBe(hrpNetwork(addr));
  });

  test.each(bip350Invalid)('invalid: %s (%s)', (addr) => {
    expect(() => decodeAddress(addr)).toThrow(DecodeError);
  });
});

describe('BIP 173 segwit addresses', () => {
  // BIP 350 replaced the bech32 checksum for version 1+, so those BIP 173 examples are now invalid.
  test.each(bip173Valid)('%s', (addr, spk) => {
    if (spk.startsWith('00')) expect(toHex(scriptPubKey(decodeAddress(addr)))).toBe(spk);
    else
      expect(() => decodeAddress(addr)).toThrow('use a bech32m checksum, but this one uses bech32');
  });

  test.each(bip173Invalid)('invalid: %s (%s)', (addr) => {
    expect(() => decodeAddress(addr)).toThrow(DecodeError);
  });
});

describe('Bitcoin Core key_io_valid.json', () => {
  const expected: Record<string, AddressNetwork> = {
    main: 'mainnet',
    testnet4: 'testnet',
    signet: 'testnet',
    regtest: 'regtest'
  };

  test.each(keyIoAddresses)('%s', (addr, spk, opts) => {
    const a = decodeAddress(addr);
    expect(toHex(scriptPubKey(a))).toBe(spk);
    const base58 = a.encoding === 'base58';
    // Regtest base58 addresses share testnet's version bytes.
    const net = base58 && opts.chain === 'regtest' ? 'testnet' : expected[opts.chain];
    expect(a.network).toBe(net!);
    if (a.network === 'testnet') expect(a.note).toContain('signet');
    if (opts.tryCaseFlip) {
      expect(toHex(scriptPubKey(decodeAddress(addr.toUpperCase())))).toBe(spk);
    }
  });

  test.each(keyIoPrivkeys)('private key %s is refused', (key) => {
    expect(() => decodeAddress(key)).toThrow('This is a private key (WIF), not an address.');
  });
});

describe('Bitcoin Core key_io_invalid.json', () => {
  test.each(keyIoInvalid)('%p', (s) => {
    expect(() => decodeAddress(s)).toThrow(DecodeError);
  });
});

describe('types', () => {
  const cases: [string, string, number | undefined][] = [
    ['BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4', 'p2wpkh', 0],
    ['tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7', 'p2wsh', 0],
    ['bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0', 'p2tr', 1],
    ['BC1SW50QGDZ25J', 'witness-unknown', 16],
    ['1FsSia9rv4NeEwvJ2GvXrX7LyxYspbN2mo', 'p2pkh', undefined],
    ['36j4NfKv6Akva9amjWrLG6MuSQym1GuEmm', 'p2sh', undefined]
  ];
  test.each(cases)('%s is %s', (addr, type, version) => {
    const a = decodeAddress(addr);
    expect(a.type).toBe(type as never);
    expect(a.witnessVersion).toBe(version as never);
  });

  test('v1 with a 20-byte program is witness-unknown, not p2tr', () => {
    const words = [1, ...bytesToWords(new Uint8Array(20))];
    expect(decodeAddress(encode('bc', words, 'bech32m')).type).toBe('witness-unknown');
  });
});

describe('error messages', () => {
  test('v0 with a bech32m checksum', () => {
    expect(() => decodeAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh')).toThrow(
      'Version 0 addresses use a bech32 checksum, but this one uses bech32m.'
    );
  });

  test('unknown prefix', () => {
    expect(() =>
      decodeAddress('tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut')
    ).toThrow('Prefix "tc" is not a Bitcoin network');
  });

  test('wrong v0 program length', () => {
    expect(() => decodeAddress('BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P')).toThrow(
      'Version 0 witness program is 16 bytes; it must be 20 or 32.'
    );
  });

  test('unknown base58 version byte', () => {
    const addr = encodeBase58Check(fromHex('30' + '00'.repeat(20)));
    expect(() => decodeAddress(addr)).toThrow('Version byte 0x30 is not a Bitcoin address type.');
  });

  test('wrong base58 payload length', () => {
    const addr = encodeBase58Check(fromHex('00' + '00'.repeat(19)));
    expect(() => decodeAddress(addr)).toThrow('Holds 19 bytes after the version byte');
  });

  test('empty', () => {
    expect(() => decodeAddress('')).toThrow('The address is empty.');
  });
});

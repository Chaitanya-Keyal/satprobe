/**
 * Bitcoin on-chain addresses: base58check P2PKH/P2SH and segwit
 * (BIP 173 bech32 for version 0, BIP 350 bech32m for versions 1 to 16).
 */
import { fail } from '../errors.js';
import { decodeBase58Check } from './base58.js';
import { decode as decodeBech32, wordsToBytes, type Variant } from './bech32.js';
import { concat } from './bytes.js';

export type AddressType = 'p2pkh' | 'p2sh' | 'p2wpkh' | 'p2wsh' | 'p2tr' | 'witness-unknown';
export type AddressNetwork = 'mainnet' | 'testnet' | 'signet' | 'regtest';

export interface Address {
  type: AddressType;
  /** Testnet and signet share prefixes, so both are reported as 'testnet' (see `note`). */
  network: AddressNetwork;
  encoding: 'base58' | Variant;
  /** The 20-byte hash for base58 addresses, the witness program for segwit. */
  program: Uint8Array;
  witnessVersion?: number;
  /** Set when the network can't be told apart from the address alone. */
  note?: string;
}

const TESTNET_NOTE = 'Testnet and signet use the same prefix, so this may be a signet address.';
const BASE58_TEST_NOTE =
  'Testnet, signet and regtest use the same prefix, so this may be a signet or regtest address.';

const BASE58_VERSIONS: Record<number, { type: 'p2pkh' | 'p2sh'; network: AddressNetwork }> = {
  0x00: { type: 'p2pkh', network: 'mainnet' },
  0x05: { type: 'p2sh', network: 'mainnet' },
  0x6f: { type: 'p2pkh', network: 'testnet' },
  0xc4: { type: 'p2sh', network: 'testnet' }
};

const HRPS: Record<string, AddressNetwork> = { bc: 'mainnet', tb: 'testnet', bcrt: 'regtest' };

/** Decodes a base58 or bech32/bech32m Bitcoin address. */
export function decodeAddress(str: string): Address {
  if (str.length === 0) fail('The address is empty.');
  if (str.length > 90) fail('Longer than 90 characters, which no Bitcoin address is.');
  const lower = str.toLowerCase();
  if (/^(bc|tb|bcrt)1/.test(lower) || !/^[1-9A-HJ-NP-Za-km-z]+$/.test(str)) {
    return decodeSegwit(str);
  }
  return decodeBase58Address(str);
}

function decodeBase58Address(str: string): Address {
  const payload = decodeBase58Check(str);
  const version = payload[0]!;
  if ((version === 0x80 || version === 0xef) && (payload.length === 33 || payload.length === 34)) {
    fail('This is a private key (WIF), not an address. Do not share it.');
  }
  const known = BASE58_VERSIONS[version];
  if (known === undefined) {
    fail(`Version byte 0x${version.toString(16).padStart(2, '0')} is not a Bitcoin address type.`);
  }
  if (payload.length !== 21) {
    fail(`Holds ${payload.length - 1} bytes after the version byte; a base58 address holds 20.`);
  }
  const out: Address = {
    type: known.type,
    network: known.network,
    encoding: 'base58',
    program: payload.slice(1)
  };
  if (known.network === 'testnet') out.note = BASE58_TEST_NOTE;
  return out;
}

function decodeSegwit(str: string): Address {
  const { hrp, words, variant } = decodeBech32(str);
  const network = HRPS[hrp];
  if (network === undefined) {
    fail(`Prefix "${hrp}" is not a Bitcoin network; expected "bc", "tb" or "bcrt".`);
  }
  const version = words[0];
  if (version === undefined) fail('Has no witness version or program.');
  if (version > 16) fail(`Witness version ${version} does not exist; the highest is 16.`);
  if (version === 0 && variant !== 'bech32') {
    fail('Version 0 addresses use a bech32 checksum, but this one uses bech32m.');
  }
  if (version > 0 && variant !== 'bech32m') {
    fail(`Version ${version} addresses use a bech32m checksum, but this one uses bech32.`);
  }
  const program = wordsToBytes(words.slice(1));
  if (program.length < 2 || program.length > 40) {
    fail(`Witness program is ${program.length} bytes; it must be 2 to 40.`);
  }
  let type: AddressType = 'witness-unknown';
  if (version === 0) {
    if (program.length === 20) type = 'p2wpkh';
    else if (program.length === 32) type = 'p2wsh';
    else fail(`Version 0 witness program is ${program.length} bytes; it must be 20 or 32.`);
  } else if (version === 1 && program.length === 32) {
    type = 'p2tr';
  }
  const out: Address = { type, network, encoding: variant, program, witnessVersion: version };
  if (network === 'testnet') out.note = TESTNET_NOTE;
  return out;
}

/** The output script (scriptPubKey) an address pays to. */
export function scriptPubKey(addr: Address): Uint8Array {
  switch (addr.type) {
    case 'p2pkh':
      return concat(Uint8Array.of(0x76, 0xa9, 20), addr.program, Uint8Array.of(0x88, 0xac));
    case 'p2sh':
      return concat(Uint8Array.of(0xa9, 20), addr.program, Uint8Array.of(0x87));
    default: {
      const v = addr.witnessVersion ?? 0;
      return concat(Uint8Array.of(v === 0 ? 0 : 0x50 + v, addr.program.length), addr.program);
    }
  }
}

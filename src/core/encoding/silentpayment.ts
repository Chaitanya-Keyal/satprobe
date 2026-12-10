/**
 * Silent Payments addresses (BIP 352): decoding and validation only.
 * https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { fail } from '../errors.js';
import { decode, wordsToBytes } from './bech32.js';

/** BIP 352 lifts BIP 173's 90-character limit to 1023 so later versions can add data. */
export const MAX_LENGTH = 1023;

const KEY_LENGTH = 33;
const PAYLOAD_LENGTH = KEY_LENGTH * 2;

const NETWORKS = { sp: 'mainnet', tsp: 'test' } as const;

export interface SilentPaymentAddress {
  /** `sp` is mainnet; `tsp` covers testnet, signet and regtest. */
  network: 'mainnet' | 'test';
  /** 0 to 30. Versions 1 to 30 are read as version 0 (BIP 352). */
  version: number;
  /** Compressed scan public key, B_scan. */
  scanKey: Uint8Array;
  /** Compressed spend public key, B_m (B_spend plus the label tweak, if any). */
  spendKey: Uint8Array;
}

function checkKey(key: Uint8Array, which: 'scan' | 'spend'): void {
  if (!secp256k1.utils.isValidPublicKey(key, true)) {
    fail(`The ${which} key is not a valid compressed secp256k1 public key.`);
  }
}

/** Decodes an `sp1…` or `tsp1…` address. Throws a DecodeError when it is malformed. */
export function decodeSilentPayment(address: string): SilentPaymentAddress {
  const { hrp, words, variant } = decode(address, MAX_LENGTH);

  const network = hrp === 'sp' || hrp === 'tsp' ? NETWORKS[hrp] : undefined;
  if (network === undefined) {
    fail(`Starts with "${hrp}1", but Silent Payments addresses start with "sp1" or "tsp1".`);
  }
  if (variant !== 'bech32m') {
    fail('Uses the bech32 checksum; Silent Payments addresses use bech32m.');
  }

  const version = words[0];
  if (version === undefined) fail('Has no version character after "1".');
  if (version === 31) {
    fail('Is version 31, which BIP 352 reserves for an incompatible future change.');
  }

  const payload = wordsToBytes(words.slice(1));
  if (version === 0 && payload.length !== PAYLOAD_LENGTH) {
    fail(`Version 0 holds ${PAYLOAD_LENGTH} bytes of keys; this one holds ${payload.length}.`);
  }
  if (payload.length < PAYLOAD_LENGTH) {
    fail(`Holds ${payload.length} bytes of keys; at least ${PAYLOAD_LENGTH} are needed.`);
  }

  // Versions 1 to 30: read the first 66 bytes and ignore the rest.
  const scanKey = payload.slice(0, KEY_LENGTH);
  const spendKey = payload.slice(KEY_LENGTH, PAYLOAD_LENGTH);
  checkKey(scanKey, 'scan');
  checkKey(spendKey, 'spend');

  return { network, version, scanKey, spendKey };
}

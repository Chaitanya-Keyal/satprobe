/** Nostr public keys as `npub1…` (NIP-19): bech32 of the 32-byte x-only key. */
import { fail } from '../errors.js';
import {
  bytesToWords,
  decode as decodeBech32,
  encode as encodeBech32,
  wordsToBytes
} from './bech32.js';
import { fromHex, toHex } from './bytes.js';

/** Encodes a 32-byte public key (hex or bytes) as an npub. */
export function npubEncode(pubkey: string | Uint8Array): string {
  if (typeof pubkey === 'string' && !/^[0-9a-fA-F]{64}$/.test(pubkey)) {
    fail('A Nostr public key is 64 hex characters.');
  }
  const bytes = typeof pubkey === 'string' ? fromHex(pubkey) : pubkey;
  if (bytes.length !== 32) fail(`A Nostr public key is 32 bytes, not ${bytes.length}.`);
  return encodeBech32('npub', bytesToWords(bytes), 'bech32');
}

/** Decodes an npub to its 32-byte public key as lower-case hex. */
export function npubDecode(npub: string): string {
  const { hrp, words, variant } = decodeBech32(npub);
  if (hrp === 'nsec') {
    fail('This is a Nostr private key (nsec), not a public key. Do not share it.');
  }
  if (hrp !== 'npub') fail(`Prefix is "${hrp}", expected "npub".`);
  if (variant !== 'bech32') fail('Uses a bech32m checksum; npub uses bech32.');
  const bytes = wordsToBytes(words);
  if (bytes.length !== 32) fail(`Holds ${bytes.length} bytes; an npub holds 32.`);
  return toHex(bytes);
}

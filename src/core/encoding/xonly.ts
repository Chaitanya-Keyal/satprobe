import { schnorr } from '@noble/curves/secp256k1.js';

/** True if `hex` is 64 lowercase-or-uppercase hex characters naming a point on secp256k1 (BIP 340). */
export function isXOnlyPubkey(hex: string): boolean {
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) return false;
  try {
    schnorr.utils.lift_x(BigInt(`0x${hex}`));
    return true;
  } catch {
    return false;
  }
}

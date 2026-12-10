/** `satprobe decode`: shows what an offer, invoice, address, URI, LNURL or npub contains. */
import type { Check, Detail } from './report.js';
import { DecodeError } from './errors.js';
import { checkPayment, offerChecks } from './checks/payment.js';
import { decodeOffer } from './encoding/bolt12.js';
import { decodeInvoice, expiresAt } from './encoding/bolt11.js';
import { decodeSilentPayment } from './encoding/silentpayment.js';
import { decodeAddress } from './encoding/address.js';
import { decodeLnurl } from './encoding/lnurl.js';
import { npubDecode } from './encoding/nip19.js';
import { toHex } from './encoding/bytes.js';

const info = (id: string, message: string, details: Detail[]): Check => ({
  id,
  scheme: 'bip353',
  level: 'info',
  message,
  details
});
const when = (unix: number): string => new Date(unix * 1000).toISOString().replace('.000Z', 'Z');

export function decodeAny(raw: string): Check[] {
  const input = raw.trim().replace(/^lightning:/i, '');
  const lower = input.toLowerCase();
  try {
    if (lower.startsWith('bitcoin:')) return checkPayment(input).checks;
    if (lower.startsWith('lno1')) return offerChecks(decodeOffer(input));
    if (/^ln(bc|tbs|tb|bcrt)/.test(lower)) {
      const inv = decodeInvoice(input);
      return [
        info('decode.invoice', 'Decoded the BOLT11 invoice.', [
          { label: 'Network', value: inv.network },
          {
            label: 'Amount',
            value: inv.amountMsat === undefined ? 'any amount' : `${inv.amountMsat} msat`
          },
          ...(inv.description !== undefined
            ? [{ label: 'Description', value: inv.description }]
            : []),
          ...(inv.descriptionHash
            ? [{ label: 'Description hash', value: toHex(inv.descriptionHash), mono: true }]
            : []),
          { label: 'Created', value: when(inv.timestamp) },
          { label: 'Expires', value: when(expiresAt(inv)) },
          { label: 'Payment hash', value: toHex(inv.paymentHash), mono: true },
          { label: 'Payee', value: toHex(inv.payee), mono: true }
        ])
      ];
    }
    if (/^t?sp1/.test(lower)) {
      const sp = decodeSilentPayment(input);
      return [
        info('decode.sp', 'Decoded the Silent Payments address.', [
          { label: 'Network', value: sp.network },
          { label: 'Version', value: String(sp.version) },
          { label: 'Scan key', value: toHex(sp.scanKey), mono: true },
          { label: 'Spend key', value: toHex(sp.spendKey), mono: true }
        ])
      ];
    }
    if (lower.startsWith('lnurl') || /^(lnurl[pwc]|keyauth):\/\//.test(lower)) {
      const l = decodeLnurl(input);
      return [
        info('decode.lnurl', 'Decoded the LNURL.', [
          { label: 'URL', value: l.url, mono: true },
          ...(l.kind ? [{ label: 'Kind', value: l.kind }] : [])
        ])
      ];
    }
    if (lower.startsWith('npub1')) {
      return [
        info('decode.npub', 'Decoded the npub.', [
          { label: 'Public key (hex)', value: npubDecode(input), mono: true }
        ])
      ];
    }
    const addr = decodeAddress(input);
    return [
      info('decode.address', 'Decoded the on-chain address.', [
        { label: 'Type', value: addr.type },
        { label: 'Network', value: addr.network },
        ...(addr.note ? [{ label: 'Note', value: addr.note }] : [])
      ])
    ];
  } catch (e) {
    const message = e instanceof DecodeError ? e.message : 'Not something satprobe can decode.';
    return [{ id: 'decode', scheme: 'bip353', level: 'fail', message }];
  }
}

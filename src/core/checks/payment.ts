/**
 * Checks on what a BIP 353 record points to: the `bitcoin:` URI and every payment
 * method inside it (BOLT12 offer, Silent Payments address, on-chain address, BOLT11 invoice).
 */
import type { Check, Detail, Level } from '../report.js';
import { DecodeError } from '../errors.js';
import {
  getParams,
  parseBitcoinUri,
  unknownRequired,
  repeatedSingleKeys,
  type BitcoinUri
} from '../encoding/bip21.js';
import { decodeAddress, type Address } from '../encoding/address.js';
import {
  decodeOffer,
  formatOfferAmount,
  offerChainNames,
  offerProblems,
  type Offer
} from '../encoding/bolt12.js';
import { decodeSilentPayment } from '../encoding/silentpayment.js';
import { decodeInvoice, expiresAt } from '../encoding/bolt11.js';
import { toHex } from '../encoding/bytes.js';

type Id = `uri.${string}` | `offer.${string}` | `sp.${string}`;
const check = (
  id: Id,
  level: Level,
  message: string,
  extra: { details?: Detail[]; fix?: string } = {}
): Check => ({
  id,
  scheme: 'bip353',
  level,
  message,
  ...extra
});

/** Mainnet vs any test network; that's the distinction wallets care about. */
type Net = 'mainnet' | 'test' | 'other';
const net = (n: string): Net => (n === 'mainnet' ? 'mainnet' : n === 'liquidv1' ? 'other' : 'test');

const when = (unix: number | bigint): string =>
  new Date(Number(unix) * 1000).toISOString().replace('.000Z', 'Z');

function shorten(s: string, keep = 24): string {
  return s.length <= keep * 2 + 1 ? s : `${s.slice(0, keep)}…${s.slice(-keep)}`;
}

const reason = (e: unknown): string =>
  e instanceof DecodeError ? e.message : 'Could not be decoded.';

export interface PaymentOptions {
  /** How long wallets may cache the record (seconds), from the DNSSEC chain. */
  maxCacheTtl?: number;
  now?: Date;
}

export interface PaymentResult {
  checks: Check[];
  uri?: BitcoinUri;
  offer?: Offer;
}

/** Runs every check on a joined `bitcoin:` record value. */
export function checkPayment(
  value: string,
  { maxCacheTtl, now = new Date() }: PaymentOptions = {}
): PaymentResult {
  const checks: Check[] = [];
  let uri: BitcoinUri;
  try {
    uri = parseBitcoinUri(value);
  } catch (e) {
    checks.push(
      check('uri.parse', 'fail', `The record is not a valid bitcoin: URI. ${reason(e)}`, {
        details: [{ label: 'Value', value: shorten(value, 60), mono: true }]
      })
    );
    return { checks };
  }

  checks.push(
    check('uri.parse', 'pass', 'The record is a valid bitcoin: URI.', {
      details: [
        { label: 'Address part', value: uri.address || '(empty)', mono: uri.address !== '' },
        ...uri.params.map((p) => ({ label: p.key, value: shorten(p.value), mono: true }))
      ]
    })
  );

  const required = unknownRequired(uri);
  if (required.length) {
    checks.push(
      check(
        'uri.req-params',
        'fail',
        `Wallets must refuse this URI: it requires "${required[0]!.key}", which no standard defines.`,
        {
          fix: `Remove "${required[0]!.key}" from the record, or drop the "req-" prefix if wallets may ignore it.`
        }
      )
    );
  }
  for (const key of repeatedSingleKeys(uri)) {
    checks.push(
      check('uri.parse', 'fail', `"${key}" appears more than once, which BIP 321 does not allow.`, {
        fix: `Keep one "${key}" parameter.`
      })
    );
  }

  const networks: Array<{ what: string; net: Net }> = [];
  let methods = 0;
  let result: PaymentResult = { checks, uri };

  // On-chain: the address part, plus BIP 321's per-network keys (bc=, tb=, bcrt=).
  const onchain: Array<{ text: string; key: string }> = [];
  if (uri.address) onchain.push({ text: uri.address, key: 'address part' });
  for (const k of ['bc', 'tb', 'bcrt'] as const)
    for (const p of getParams(uri, k)) onchain.push({ text: p.value, key: p.key });
  for (const { text, key } of onchain) {
    let addr: Address;
    try {
      addr = decodeAddress(text);
    } catch (e) {
      checks.push(
        check('uri.onchain', 'fail', `The on-chain address (${key}) is not valid. ${reason(e)}`, {
          details: [{ label: 'Address', value: text, mono: true }]
        })
      );
      continue;
    }
    methods++;
    networks.push({ what: 'on-chain address', net: net(addr.network) });
    const expected =
      key === 'bc' ? 'mainnet' : key === 'tb' ? 'testnet' : key === 'bcrt' ? 'regtest' : undefined;
    if (
      expected &&
      addr.network !== expected &&
      !(expected === 'testnet' && addr.network === 'testnet')
    ) {
      checks.push(
        check('uri.onchain', 'fail', `"${key}=" holds a ${addr.network} address.`, {
          fix: `Use the "${addr.network === 'mainnet' ? 'bc' : addr.network === 'regtest' ? 'bcrt' : 'tb'}" key for this address.`
        })
      );
      continue;
    }
    const details: Detail[] = [
      { label: 'Address', value: text, mono: true },
      { label: 'Type', value: addr.type },
      { label: 'Network', value: addr.network }
    ];
    if (addr.note) details.push({ label: 'Note', value: addr.note });
    checks.push(
      check(
        'uri.onchain',
        'warn',
        'The record has a fixed on-chain address, so every payer reuses it and payments can be linked together.',
        {
          details,
          fix: 'Remove the on-chain address and rely on the offer or a Silent Payments address, or rotate it after each payment and keep the TTL short.'
        }
      )
    );
  }

  for (const p of getParams(uri, 'lightning')) {
    methods++;
    try {
      const inv = decodeInvoice(p.value);
      networks.push({ what: 'BOLT11 invoice', net: net(inv.network) });
      const exp = expiresAt(inv);
      checks.push(
        check(
          'uri.lightning-bolt11',
          'warn',
          'The record holds a BOLT11 invoice, which can be paid once and expires.',
          {
            details: [
              { label: 'Expires', value: when(exp) },
              {
                label: 'Amount',
                value: inv.amountMsat === undefined ? 'any amount' : `${inv.amountMsat} msat`
              }
            ],
            fix:
              exp * 1000 < now.getTime()
                ? 'This invoice has already expired. Replace it with a BOLT12 offer ("lno=").'
                : 'Use a BOLT12 offer ("lno="), which can be paid many times.'
          }
        )
      );
    } catch (e) {
      checks.push(
        check(
          'uri.lightning-bolt11',
          'fail',
          `The "lightning" value is not a valid BOLT11 invoice. ${reason(e)}`
        )
      );
    }
  }

  for (const p of getParams(uri, 'sp')) {
    try {
      const sp = decodeSilentPayment(p.value);
      methods++;
      networks.push({ what: 'Silent Payments address', net: sp.network });
      const details: Detail[] = [
        {
          label: 'Network',
          value: sp.network === 'mainnet' ? 'mainnet' : 'testnet, signet or regtest'
        },
        { label: 'Version', value: String(sp.version) },
        { label: 'Scan key', value: toHex(sp.scanKey), mono: true },
        { label: 'Spend key', value: toHex(sp.spendKey), mono: true }
      ];
      checks.push(
        sp.version === 0
          ? check('sp.decode', 'pass', 'The Silent Payments address is valid.', { details })
          : check(
              'sp.decode',
              'warn',
              `The Silent Payments address is version ${sp.version}. Wallets read it as version 0, but only version 0 is defined today.`,
              { details }
            )
      );
    } catch (e) {
      checks.push(
        check('sp.decode', 'fail', `The Silent Payments address is not valid. ${reason(e)}`, {
          details: [{ label: 'Value', value: shorten(p.value), mono: true }]
        })
      );
    }
  }

  const offers = getParams(uri, 'lno');
  if (offers.length > 1) {
    checks.push(
      check('offer.valid', 'warn', `The record has ${offers.length} offers; wallets use the first.`)
    );
  }
  const first = offers[0];
  if (first) {
    try {
      const offer = decodeOffer(first.value);
      result = { ...result, offer };
      methods++;
      checks.push(
        ...offerChecks(offer, { now, ...(maxCacheTtl === undefined ? {} : { maxCacheTtl }) })
      );
      for (const name of offerChainNames(offer)) networks.push({ what: 'offer', net: net(name) });
    } catch (e) {
      checks.push(
        check('offer.decode', 'fail', `The offer can't be decoded. ${reason(e)}`, {
          details: [{ label: 'Offer', value: shorten(first.value), mono: true }]
        })
      );
    }
  }

  checks.push(
    methods > 0
      ? check(
          'uri.known-method',
          'pass',
          `The record has ${methods} payment method${methods === 1 ? '' : 's'} wallets can use.`
        )
      : check('uri.known-method', 'fail', 'The record has no payment method wallets know.', {
          fix: 'Add a BOLT12 offer ("lno="), a Silent Payments address ("sp=") or an on-chain address.'
        })
  );

  const nets = new Set(networks.map((n) => n.net));
  if (nets.size > 1) {
    checks.push(
      check('uri.network', 'fail', 'The payment methods are on different networks.', {
        details: networks.map((n) => ({ label: n.what, value: n.net }))
      })
    );
  } else if (nets.has('test')) {
    checks.push(
      check('uri.network', 'warn', 'Every payment method is for a test network, not mainnet.')
    );
  }

  return result;
}

/** Decoded-offer checks: fields, validity, chain, expiry against the DNS cache time, currency. */
export function offerChecks(
  offer: Offer,
  { now = new Date(), maxCacheTtl }: { now?: Date; maxCacheTtl?: number } = {}
): Check[] {
  const checks: Check[] = [];
  const details: Detail[] = [
    { label: 'Description', value: offer.description ?? '(none)' },
    { label: 'Amount', value: formatOfferAmount(offer) }
  ];
  if (offer.issuer !== undefined) details.push({ label: 'Issuer', value: offer.issuer });
  if (offer.absoluteExpiry !== undefined)
    details.push({ label: 'Expires', value: when(offer.absoluteExpiry) });
  details.push({ label: 'Chains', value: offerChainNames(offer).join(', ') });
  if (offer.quantityMax !== undefined)
    details.push({
      label: 'Quantity',
      value: offer.quantityMax === 0n ? 'any' : `up to ${offer.quantityMax}`
    });
  if (offer.issuerId) details.push({ label: 'Node id', value: toHex(offer.issuerId), mono: true });
  for (const [i, path] of (offer.paths ?? []).entries()) {
    const entry =
      path.introduction.kind === 'node_id'
        ? toHex(path.introduction.nodeId)
        : `channel ${path.introduction.shortChannelId} (side ${path.introduction.direction})`;
    details.push({
      label: `Path ${i + 1}`,
      value: `enters at ${entry}, ${path.hops.length} hop${path.hops.length === 1 ? '' : 's'}`,
      mono: true
    });
  }
  checks.push(check('offer.decode', 'info', 'Decoded the BOLT12 offer.', { details }));

  const problems = offerProblems(offer);
  checks.push(
    problems.length === 0
      ? check('offer.valid', 'pass', 'The offer is well formed.')
      : check('offer.valid', 'fail', problems[0]!, {
          details: problems.slice(1).map((p) => ({ label: 'Also', value: p }))
        })
  );

  const chains = offerChainNames(offer);
  if (!chains.includes('mainnet')) {
    checks.push(
      check('offer.chain', 'warn', `The offer is for ${chains.join(', ')}, not mainnet.`)
    );
  } else {
    checks.push(check('offer.chain', 'pass', 'The offer is for mainnet.'));
  }

  if (offer.absoluteExpiry !== undefined) {
    const expiry = Number(offer.absoluteExpiry);
    const nowS = Math.floor(now.getTime() / 1000);
    if (expiry <= nowS) {
      checks.push(
        check('offer.expiry-vs-ttl', 'fail', `The offer expired on ${when(expiry)}.`, {
          fix: 'Publish a new offer, ideally one without an expiry.'
        })
      );
    } else if (maxCacheTtl !== undefined && nowS + maxCacheTtl > expiry) {
      const room = expiry - nowS;
      checks.push(
        check(
          'offer.expiry-vs-ttl',
          'fail',
          `The offer expires on ${when(expiry)}, but wallets may cache this record until ${when(nowS + maxCacheTtl)}.`,
          {
            fix: `Lower the TTL below ${room} seconds, or use an offer without an expiry.`
          }
        )
      );
    } else {
      checks.push(
        check(
          'offer.expiry-vs-ttl',
          'pass',
          `The offer expires on ${when(expiry)}, after any cached copy of the record.`
        )
      );
    }
  }

  if (offer.currency !== undefined) {
    checks.push(
      check(
        'offer.currency',
        'info',
        `The amount is in ${offer.currency}; the wallet converts it to bitcoin when paying.`
      )
    );
  }
  return checks;
}

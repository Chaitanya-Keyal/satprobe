/** What each check looks at and why it matters. Shown on the site's docs pages. */

export interface CheckDoc {
  title: string;
  /** Short paragraphs, plain text. */
  body: string[];
  /** Where the rule comes from. */
  source?: { label: string; url: string };
}

const BIP353 = {
  label: 'BIP 353',
  url: 'https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki'
};
const BIP321 = {
  label: 'BIP 321',
  url: 'https://github.com/bitcoin/bips/blob/master/bip-0321.mediawiki'
};
const BOLT12 = {
  label: 'BOLT 12',
  url: 'https://github.com/lightning/bolts/blob/master/12-offer-encoding.md'
};
const BOLT11 = {
  label: 'BOLT 11',
  url: 'https://github.com/lightning/bolts/blob/master/11-payment-encoding.md'
};
const BIP352 = {
  label: 'BIP 352',
  url: 'https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki'
};
const LUD06 = { label: 'LUD-06', url: 'https://github.com/lnurl/luds/blob/luds/06.md' };
const LUD16 = { label: 'LUD-16', url: 'https://github.com/lnurl/luds/blob/luds/16.md' };
const LUD01 = { label: 'LUD-01', url: 'https://github.com/lnurl/luds/blob/luds/01.md' };
const NIP05 = { label: 'NIP-05', url: 'https://github.com/nostr-protocol/nips/blob/master/05.md' };
const NIP57 = { label: 'NIP-57', url: 'https://github.com/nostr-protocol/nips/blob/master/57.md' };
const RFC4035 = { label: 'RFC 4035', url: 'https://www.rfc-editor.org/rfc/rfc4035' };
const RFC9102 = { label: 'RFC 9102', url: 'https://www.rfc-editor.org/rfc/rfc9102' };

export const CHECK_DOCS: Record<string, CheckDoc> = {
  'name.parse': {
    title: 'Reading the name',
    body: [
      'A payment name looks like an email address: a user part, one "@", and a domain. A leading ₿ is dropped.',
      'For BIP 353, satprobe looks up the DNS name user.user._bitcoin-payment.domain. The report shows that name so you can compare it with what you published.'
    ],
    source: BIP353
  },
  'name.scripts': {
    title: 'Letters outside English',
    body: [
      'DNS stores non-English names in an ASCII form called punycode ("xn--…"). The report shows both forms and lists every non-English character with its alphabet.',
      'Some letters from other alphabets look the same as English ones, such as Cyrillic "а" and Latin "a". A name that mixes alphabets inside one label is a common way to make a lookalike of someone else\'s name, so satprobe warns about it.',
      'BIP 353 asks wallets to avoid names like these, so some wallets may refuse them.'
    ],
    source: BIP353
  },
  'name.lnaddr-charset': {
    title: 'Valid as a Lightning Address',
    body: [
      'A Lightning Address user part may only contain a-z, 0-9, and the characters - _ . +. A BIP 353 name allows more. If you want one name to work for both, stay within the smaller set.'
    ],
    source: LUD16
  },
  'name.case': {
    title: 'Upper-case letters',
    body: [
      'DNS ignores case, so Alice@Example.com and alice@example.com are the same name. satprobe looks up the lower-case form.'
    ]
  },

  'txt.present': {
    title: 'The TXT record exists',
    body: [
      'BIP 353 stores the payment instructions in a TXT record at user.user._bitcoin-payment.domain. The "user" label appears twice: once as the name and once as the literal word "user".',
      'When nothing is found there, satprobe also tries the names people often use by mistake (missing "user", or missing "_bitcoin-payment") and tells you if the record is at one of them.'
    ],
    source: BIP353
  },
  'txt.single': {
    title: 'Exactly one bitcoin: record',
    body: [
      'There must be exactly one TXT record starting with "bitcoin:" at the name. With two or more, wallets must refuse to pay, because they can\'t tell which one you meant. Other TXT records at the same name are ignored.'
    ],
    source: BIP353
  },
  'txt.strings': {
    title: 'How the value is stored',
    body: [
      'A single TXT string holds at most 255 bytes, so longer values are split into several strings. Wallets join them back together with nothing in between.',
      'This is only shown for information. A space or line break at a join is a mistake, which txt.hygiene looks for.'
    ],
    source: BIP353
  },
  'txt.hygiene': {
    title: 'Stray quotes, spaces or line breaks',
    body: [
      'DNS control panels often add quotes, or split a long value with spaces where the pieces join. Those characters end up inside the URI and break it.',
      'The record value should start with "bitcoin:" and contain no spaces, quotes or line breaks.'
    ]
  },

  'dnssec.zone-signed': {
    title: 'The zone is signed',
    body: [
      'DNSSEC adds signatures to DNS answers so a wallet can prove the record came from the domain owner and was not changed on the way. BIP 353 requires it: without signatures, anyone on the network path could swap in their own address.',
      'Most DNS hosts have a "DNSSEC" switch. After you turn it on, the host shows a DS record that you add at your domain registrar.'
    ],
    source: BIP353
  },
  'dnssec.ds-present': {
    title: 'The DS record is at the registrar',
    body: [
      'Signing a zone is half the job. The parent zone (for example .com) must also publish a DS record, a fingerprint of your signing key, so the chain of trust reaches your zone.',
      'You add the DS record at your registrar, not at your DNS host. When satprobe can see your keys, it shows the exact DS value to add.'
    ],
    source: RFC4035
  },
  'dnssec.ds-matches': {
    title: 'Every link in the chain matches',
    body: [
      "Each zone's key is vouched for by a DS record in its parent, from the root down to your zone. If the DS at the parent doesn't match any of your keys, every validating resolver treats your domain as broken, not only for payments.",
      'This usually happens after moving DNS hosts or rotating keys without updating the registrar. The report shows the DS that is published and the one that would match.'
    ],
    source: RFC4035
  },
  'dnssec.algorithms': {
    title: 'Signing algorithms',
    body: [
      'BIP 353 tells wallets to reject proofs that rely on weak algorithms: RSA/MD5, RSA/SHA-1 and RSA keys shorter than 1024 bits. Modern zones use ECDSA P-256 (algorithm 13) or Ed25519 (15).'
    ],
    source: BIP353
  },
  'dnssec.rrsig-window': {
    title: 'Signatures are in date',
    body: [
      'Every DNSSEC signature has a start and an end date. A signature that has expired, or does not start yet, fails validation.',
      'Expired signatures usually mean the DNS host stopped re-signing the zone. If you sign it yourself, check that the re-signing job is running.'
    ],
    source: RFC4035
  },
  'dnssec.cname-chain': {
    title: 'CNAME redirects',
    body: [
      'BIP 353 allows the record name to be a CNAME pointing elsewhere, for example to a payment provider. Every zone along the way must be signed, because the wallet checks each step.'
    ],
    source: BIP353
  },
  'dnssec.wildcard': {
    title: 'Wildcard answers',
    body: [
      'The answer came from a wildcard record (*.example.com). That works, and the proof covers it, but every name under that wildcard pays to the same place.'
    ]
  },
  'dnssec.verified': {
    title: 'Proof verified',
    body: [
      'satprobe collects every record a wallet needs, from the root zone down to your TXT record, and checks the signatures on your device with dnssec-prover, the same library several wallets use.',
      'If this passes, a wallet that follows BIP 353 will accept the record. You can download the proof in RFC 9102 format, or as the PSBT field that hardware wallets read.'
    ],
    source: RFC9102
  },

  'ttl.chain': {
    title: 'How long wallets may cache the name',
    body: [
      'Every DNS record has a TTL, the number of seconds it may be cached. Wallets may reuse an answer for the shortest TTL in the whole proof chain, or until a signature expires, whichever comes first.'
    ],
    source: BIP353
  },
  'ttl.long': {
    title: 'Long cache time',
    body: [
      'With a TTL longer than a day, a change to your payment instructions can take that long to reach everyone. Short TTLs matter most when the record has something that should change, such as an on-chain address.'
    ]
  },

  'uri.parse': {
    title: 'The bitcoin: URI',
    body: [
      'The record value is a bitcoin: URI as defined in BIP 321. The part before "?" may be an on-chain address or empty; payment methods follow as parameters, such as lno= for a BOLT 12 offer or sp= for a Silent Payments address.',
      'Parameters that can only appear once, such as amount or label, must not repeat.'
    ],
    source: BIP321
  },
  'uri.req-params': {
    title: 'Required parameters',
    body: [
      'A parameter whose name starts with "req-" tells wallets: refuse to pay if you don\'t understand this. If no standard defines it, every wallet will refuse the record.'
    ],
    source: BIP321
  },
  'uri.onchain': {
    title: 'Fixed on-chain address',
    body: [
      'A static name with a fixed on-chain address means every payer sends to the same address. Anyone can then see all payments to you on the blockchain and link them together.',
      'BIP 353 recommends against it. Prefer a BOLT 12 offer or a Silent Payments address, which give a fresh destination for each payment. If you keep an address, rotate it and use a short TTL.'
    ],
    source: BIP353
  },
  'uri.lightning-bolt11': {
    title: 'BOLT 11 invoice in the record',
    body: [
      'A BOLT 11 invoice can only be paid once and expires, usually within hours or days. In a long-lived DNS record it soon stops working. Use a BOLT 12 offer instead, which can be paid many times.'
    ],
    source: BIP353
  },
  'uri.known-method': {
    title: 'A method wallets can use',
    body: [
      'The record needs at least one payment method that wallets understand: an on-chain address, a BOLT 12 offer (lno=) or a Silent Payments address (sp=).'
    ],
    source: BIP321
  },
  'uri.network': {
    title: 'Every method is on the same network',
    body: [
      'Mixing mainnet and test network methods in one record confuses wallets: a mainnet wallet will skip the test entries, and the other way round.'
    ]
  },

  'offer.decode': {
    title: 'Reading the BOLT 12 offer',
    body: [
      'A BOLT 12 offer (lno1…) is a reusable Lightning payment code. The wallet uses it to ask your node for a fresh invoice each time. The report shows what the offer contains: description, amount, chains, expiry and the blinded paths that reach your node.'
    ],
    source: BOLT12
  },
  'offer.valid': {
    title: 'The offer is well formed',
    body: [
      'The offer must follow the BOLT 12 rules: required fields present, no unknown even-numbered fields, valid keys, and a path or node id the wallet can reach.'
    ],
    source: BOLT12
  },
  'offer.chain': {
    title: "The offer's network",
    body: [
      'An offer with no chains field is for mainnet. Otherwise it lists the networks it can be paid on.'
    ],
    source: BOLT12
  },
  'offer.expiry-vs-ttl': {
    title: 'The offer outlives the cache',
    body: [
      "If the offer expires before wallets' cached copy of the record does, wallets will keep handing out an expired offer. Keep the record's TTL shorter than the time left on the offer, or use an offer without an expiry."
    ],
    source: BOLT12
  },
  'offer.currency': {
    title: 'Amount in another currency',
    body: [
      "The offer asks for an amount in a currency such as USD. The payer's wallet has to convert it to bitcoin itself, and not all wallets can."
    ],
    source: BOLT12
  },
  'sp.decode': {
    title: 'Silent Payments address',
    body: [
      'A Silent Payments address (sp1…) lets each payer derive a fresh on-chain address that only you can find. It can sit in a public record without linking payments together.',
      "satprobe checks the address decodes and has valid keys. It does not create addresses, because that needs the payer's own keys."
    ],
    source: BIP352
  },

  'lnaddr.reachable': {
    title: 'The Lightning Address answers',
    body: [
      'A Lightning Address user@domain points to https://domain/.well-known/lnurlp/user. The server there must answer with a JSON description of how to pay. A 404 means no Lightning Address is set up.'
    ],
    source: LUD16
  },
  'lnaddr.cors': {
    title: 'Browser wallets can read it',
    body: [
      "Web wallets run in a browser, and browsers only let a page read another site's answer if that site sends the header Access-Control-Allow-Origin: *. Without it, browser wallets can't pay the address. LUD-01 requires the header.",
      'The CLI can see the header. In the browser, a missing header looks like a network error, so the site reports it as unreachable.'
    ],
    source: LUD01
  },
  'lnaddr.shape': {
    title: 'The pay request is complete',
    body: [
      'The answer must have tag "payRequest", a https callback URL, minSendable and maxSendable amounts in millisatoshis with min no larger than max, and a metadata string.'
    ],
    source: LUD06
  },
  'lnaddr.identifier': {
    title: 'The address is in the metadata',
    body: [
      'The metadata should include the address itself as a "text/identifier" or "text/email" entry, so the payer\'s wallet can show who it is paying.'
    ],
    source: LUD16
  },
  'lnaddr.extras': {
    title: 'Comments and payer data',
    body: [
      'Optional extras: commentAllowed lets payers attach a short note (LUD-12), and payerData asks for details such as a name (LUD-18).'
    ]
  },
  'lnaddr.zaps': {
    title: 'Zaps',
    body: [
      'Zaps are Lightning payments that show up on Nostr. The server advertises them with allowsNostr: true and a nostrPubkey, the key that signs zap receipts.'
    ],
    source: NIP57
  },

  'nostr.reachable': {
    title: 'The Nostr name answers',
    body: [
      'A Nostr name (NIP-05) user@domain is looked up at https://domain/.well-known/nostr.json?name=user. Nostr clients use it to show a verified name next to a public key.',
      'The answer must not redirect. NIP-05 forbids it, and many clients will not follow one.'
    ],
    source: NIP05
  },
  'nostr.cors': {
    title: 'Web clients can read it',
    body: [
      'Nostr web clients read nostr.json from the browser, so the server must send Access-Control-Allow-Origin: *.'
    ],
    source: NIP05
  },
  'nostr.shape': {
    title: 'The name maps to a key',
    body: [
      'nostr.json must have a "names" object that maps the user part to a 64-character lower-case hex public key. The report also shows it as an npub.'
    ],
    source: NIP05
  },
  'nostr.relays': {
    title: 'Relay hints',
    body: [
      'Optionally, a "relays" object can list the relays where this key posts, so clients know where to look.'
    ],
    source: NIP05
  },

  'invoice.fetch': {
    title: 'Fetching an invoice',
    body: [
      "satprobe asks the Lightning Address callback for an invoice, the same request a wallet makes before paying. Nothing is paid. The invoice may show up as unpaid in the owner's wallet and then expire."
    ],
    source: LUD06
  },
  'invoice.decode': {
    title: 'The invoice',
    body: [
      'The BOLT 11 invoice the server returned: network, amount, when it was made and expires, its payment hash and the node that would be paid.'
    ],
    source: BOLT11
  },
  'invoice.amount': {
    title: 'The amount matches',
    body: [
      "The invoice must be for exactly the amount that was asked for. Wallets refuse to pay one that isn't."
    ],
    source: LUD06
  },
  'invoice.description-hash': {
    title: 'The description hash',
    body: [
      'LUD-06 used to require the invoice to carry the SHA-256 hash of the Lightning Address metadata, so the wallet could tell the invoice belongs to that request. The rule was dropped in 2023, but older wallets still check it and refuse invoices that miss it.',
      'Self-hosted setups often get this wrong by putting a plain description in the invoice. The report shows both hashes when they differ.'
    ],
    source: LUD06
  },
  'invoice.expiry': {
    title: 'Time to pay',
    body: [
      'An invoice that expires within a minute leaves the payer little time, especially if the wallet asks them to confirm.'
    ],
    source: BOLT11
  },
  'invoice.network': {
    title: "The invoice's network",
    body: [
      "A Lightning Address that gives out testnet invoices can't be paid from a mainnet wallet."
    ],
    source: BOLT11
  },

  'zap.fetch': {
    title: 'Fetching a zap invoice',
    body: [
      'satprobe makes a zap request, signs it with a throwaway Nostr key that exists only for this one request, and sends it to the callback the way a Nostr client would. Nothing is paid and nothing is posted to Nostr.',
      "Zap receipts can't be tested, because the server only publishes them after a payment."
    ],
    source: NIP57
  },
  'zap.decode': {
    title: 'The zap invoice',
    body: ['The BOLT 11 invoice the server returned for the zap request.'],
    source: BOLT11
  },
  'zap.description-hash': {
    title: 'The invoice commits to the zap request',
    body: [
      "NIP-57 requires the invoice's description hash to be the SHA-256 of the zap request, exactly as it was sent. The server later publishes that request inside the zap receipt, and clients check the two match.",
      'A server that hashes the normal Lightning Address metadata instead ignores zap requests, so zaps to the address never show up on Nostr.'
    ],
    source: NIP57
  },
  'zap.amount': {
    title: 'The zap amount matches',
    body: ['The invoice must be for the amount in the zap request.'],
    source: NIP57
  }
};

/** Short definitions for terms that show up in reports. */
export const GLOSSARY: Record<string, string> = {
  DNSSEC: 'Signatures on DNS answers that prove they came from the domain owner.',
  DS: "A fingerprint of a zone's signing key, published by the parent zone. You add it at your registrar.",
  DNSKEY: 'A public key a zone uses to sign its records.',
  TTL: 'How many seconds a DNS answer may be cached.',
  DoH: 'DNS over HTTPS: sending DNS lookups to a resolver as normal web requests.',
  punycode: 'The ASCII form DNS uses for non-English names, starting with "xn--".',
  'BOLT 12 offer':
    'A reusable Lightning payment code (lno1…). Wallets use it to request a fresh invoice for each payment.',
  'Silent Payments':
    'A reusable on-chain address (sp1…). Each payer derives a fresh address that only the receiver can find.',
  'Lightning Address':
    "A name like user@domain that a wallet turns into a Lightning invoice by asking the domain's web server.",
  'Nostr name': 'A name like user@domain (NIP-05) that points to a Nostr public key.',
  zap: 'A Lightning payment that is announced on Nostr with a signed receipt.',
  CORS: "A header that lets web pages on other sites read a server's answers."
};

/** Docs page path for a check id, e.g. `/docs/dnssec.ds-present`. */
export const docsPath = (id: string): string => `/docs/${id}`;

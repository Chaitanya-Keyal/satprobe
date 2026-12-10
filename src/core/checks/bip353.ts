/**
 * BIP 353 checks: the TXT record, the DNSSEC chain and caching.
 *
 * The verdict comes from dnssec-prover (`dnssec.verified`). Everything else here explains
 * it: raw records are fetched with checking disabled, so broken data still comes back, and
 * the chain is walked zone by zone to name the first broken link.
 */
import type { Check, Detail, Level } from '../report.js';
import { dohQuery, type DohOptions } from '../dns/doh.js';
import {
  buildQuery,
  parseMessage,
  nameEquals,
  labelCount,
  parentName,
  type Message,
  type ResourceRecord
} from '../dns/wire.js';
import {
  algorithmName,
  dsFor,
  dsMatchesKey,
  formatDs,
  isBannedByBip353,
  keyTag,
  rsaKeyBits,
  RSA_ALGORITHMS,
  signatureWindow
} from '../dns/dnssec-util.js';
import {
  buildProof,
  verifyProof,
  TYPE_TXT,
  type DnssecWasm,
  type Verdict
} from '../dnssec/prover.js';
import { edeName } from '../dns/wire.js';

const T = { TXT: 16, CNAME: 5, DNAME: 39, SOA: 6, DS: 43, DNSKEY: 48, RRSIG: 46 } as const;
const MAX_ZONES = 12;
const DAY = 86_400;

const check = (
  id: string,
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

const when = (unix: number): string => new Date(unix * 1000).toISOString().replace('.000Z', 'Z');
const bare = (name: string): string => (name === '.' ? 'the root zone' : name.replace(/\.$/, ''));
const plural = (n: number, unit: string): string => `${n} ${unit}${n === 1 ? '' : 's'}`;
const duration = (s: number): string =>
  s >= DAY && s % 3600 === 0
    ? plural(+(s / DAY).toFixed(1), 'day')
    : s >= 3600
      ? plural(+(s / 3600).toFixed(1), 'hour')
      : plural(s, 'second');

export interface Bip353Options extends DohOptions {
  wasm: DnssecWasm;
  /** DoH endpoint URL. */
  endpoint: string;
  user: string;
  domain: string;
  now?: Date;
}

export interface Bip353Result {
  checks: Check[];
  /** A `bitcoin:` record exists, at the right name or a common wrong one. */
  exists: boolean;
  /** The joined `bitcoin:` value; verified when `verified` is true. */
  value?: string;
  verified: boolean;
  /** RFC 9102 proof, when one could be built. */
  proof?: Uint8Array;
  /** Lowest TTL across the chain, in seconds. */
  maxCacheTtl?: number;
}

/** Sends DoH queries for one run, caching answers by name and type. */
export function makeQuerier(endpoint: string, options: DohOptions) {
  const cache = new Map<string, Promise<Message>>();
  return (name: string, type: number, checkingDisabled = true): Promise<Message> => {
    const key = `${name.toLowerCase()}|${type}|${checkingDisabled}`;
    let p = cache.get(key);
    if (!p) {
      p = dohQuery(endpoint, buildQuery(name, type, { checkingDisabled }), options).then(
        parseMessage
      );
      cache.set(key, p);
    }
    return p;
  };
}

type Query = ReturnType<typeof makeQuerier>;

const rrsigsFor = (records: ResourceRecord[], owner: string, type: number): ResourceRecord[] =>
  records.filter(
    (r) => r.data.type === 'RRSIG' && r.data.typeCovered === type && nameEquals(r.name, owner)
  );

const ofType = (records: ResourceRecord[], owner: string, type: number): ResourceRecord[] =>
  records.filter((r) => r.type === type && nameEquals(r.name, owner));

const isBitcoin = (r: ResourceRecord): boolean =>
  r.data.type === 'TXT' && r.data.text.toLowerCase().startsWith('bitcoin:');

/** Problems found in one zone link of the chain. Only the first one matters for the report. */
interface ZoneFinding {
  id: string;
  message: string;
  details?: Detail[];
  fix?: string;
}

interface Walk {
  /** Zones from the record's zone up to the root, in order. */
  zones: string[];
  findings: ZoneFinding[];
  /** Notes that pass but are worth showing (e.g. algorithms in use). */
  notes: Detail[];
  minTtl: number;
}

/** The zone that holds `owner`, from the RRSIG signer or the SOA in an answer. */
async function zoneOf(query: Query, owner: string, msg: Message, type: number): Promise<string> {
  const sig = rrsigsFor(msg.answers, owner, type)[0];
  if (sig?.data.type === 'RRSIG') return sig.data.signerName;
  const soa = [...msg.answers, ...msg.authority].find((r) => r.type === T.SOA);
  if (soa) return soa.name;
  const soaMsg = await query(owner, T.SOA);
  const s = [...soaMsg.answers, ...soaMsg.authority].find((r) => r.type === T.SOA);
  return s?.name ?? parentName(owner) ?? '.';
}

function signatureProblems(
  sigs: ResourceRecord[],
  what: string,
  now: number
): ZoneFinding | undefined {
  const statuses = sigs.flatMap((s) =>
    s.data.type === 'RRSIG' ? [{ s: s.data, w: signatureWindow(s.data, now) }] : []
  );
  if (statuses.length === 0 || statuses.some((x) => x.w.status === 'valid')) return undefined;
  const x = statuses[0]!;
  const details: Detail[] = [
    { label: 'Signed by key', value: String(x.s.keyTag) },
    { label: 'Valid from', value: when(x.w.inception) },
    { label: 'Valid until', value: when(x.w.expiration) }
  ];
  if (x.w.status === 'expired') {
    return {
      id: 'dnssec.rrsig-window',
      message: `The signature on ${what} ended on ${when(x.w.expiration)}.`,
      details,
      fix: "Your DNS host has stopped re-signing the zone. Contact them, or turn DNSSEC off and on again at the host. If those dates look right, check your computer's clock."
    };
  }
  if (x.w.status === 'not-yet-valid') {
    return {
      id: 'dnssec.rrsig-window',
      message: `The signature on ${what} only starts on ${when(x.w.inception)}.`,
      details,
      fix: "Check your computer's clock. If it is right, the DNS host is signing with a clock set in the future."
    };
  }
  return {
    id: 'dnssec.rrsig-window',
    message: `The signature on ${what} ends before it starts.`,
    details
  };
}

/** Walks DS → DNSKEY links from `zone` up to the root. Stops at the first broken link. */
export async function walkChain(query: Query, zone: string, now: number): Promise<Walk> {
  const walk: Walk = { zones: [], findings: [], notes: [], minTtl: Infinity };
  let current = zone;
  for (let i = 0; i < MAX_ZONES; i++) {
    walk.zones.push(current);
    const keysMsg = await query(current, T.DNSKEY);
    const keys = ofType(keysMsg.answers, current, T.DNSKEY);
    for (const k of keys) walk.minTtl = Math.min(walk.minTtl, k.ttl);

    for (const k of keys) {
      if (k.data.type !== 'DNSKEY') continue;
      const bits = RSA_ALGORITHMS.includes(k.data.algorithm)
        ? rsaKeyBits(k.data.publicKey)
        : undefined;
      if (isBannedByBip353(k.data.algorithm, bits)) {
        walk.findings.push({
          id: 'dnssec.algorithms',
          message: `${bare(current)} uses ${algorithmName(k.data.algorithm)}${bits ? ` with a ${bits}-bit key` : ''}, which BIP 353 does not accept.`,
          details: [{ label: 'Key tag', value: String(keyTag(k.rdata)) }],
          fix: 'Ask your DNS host to sign with ECDSA P-256 (algorithm 13) or Ed25519 (algorithm 15).'
        });
        return walk;
      }
    }

    const keySigProblem = signatureProblems(
      rrsigsFor(keysMsg.answers, current, T.DNSKEY),
      `${bare(current)}'s keys`,
      now
    );
    if (keySigProblem) {
      walk.findings.push(keySigProblem);
      return walk;
    }

    if (current === '.') return walk;

    const dsMsg = await query(current, T.DS);
    const ds = ofType(dsMsg.answers, current, T.DS);
    const dsSig = rrsigsFor(dsMsg.answers, current, T.DS)[0];
    const soa = dsMsg.authority.find((r) => r.type === T.SOA);
    const parent =
      dsSig?.data.type === 'RRSIG'
        ? dsSig.data.signerName
        : (soa?.name ?? parentName(current) ?? '.');
    for (const d of ds) walk.minTtl = Math.min(walk.minTtl, d.ttl);

    const sepKeys = keys.filter(
      (k) => k.data.type === 'DNSKEY' && k.data.zoneKey && !k.data.revoked
    );
    const preferred = sepKeys.filter((k) => k.data.type === 'DNSKEY' && k.data.sep);
    const wanted = (preferred.length ? preferred : sepKeys).map((k) =>
      formatDs(dsFor(current, k.rdata))
    );

    if (ds.length === 0) {
      if (keys.length === 0) {
        walk.findings.push({
          id: 'dnssec.zone-signed',
          message: `${bare(current)} is not signed with DNSSEC.`,
          fix: 'Turn on DNSSEC at your DNS host, then add the DS record it gives you at your registrar.'
        });
      } else {
        walk.findings.push({
          id: 'dnssec.ds-present',
          message: `${bare(current)} is signed, but ${bare(parent)} has no DS record for it.`,
          details: wanted.map((w) => ({ label: 'DS to add', value: w, mono: true })),
          fix: `If you turned on DNSSEC in the last day or two, wait. Otherwise add this DS at your registrar: ${wanted[0] ?? '(see your DNS host)'}`
        });
      }
      return walk;
    }

    const matches = ds.filter((d) =>
      d.data.type === 'DS'
        ? keys.some((k) =>
            dsMatchesKey(d.data as Parameters<typeof dsMatchesKey>[0], current, k.rdata)
          )
        : false
    );
    if (matches.length === 0) {
      const tags = ds.map((d) => (d.data.type === 'DS' ? d.data.keyTag : 0)).join(', ');
      walk.findings.push({
        id: 'dnssec.ds-matches',
        message: `The DS at ${bare(parent)} (key ${tags}) does not match any key ${bare(current)} uses now.`,
        details: [
          ...ds.map((d) => ({
            label: 'DS published',
            value: d.data.type === 'DS' ? formatDs(d.data) : '',
            mono: true
          })),
          ...wanted.map((w) => ({ label: 'DS expected', value: w, mono: true }))
        ],
        fix: `This usually happens after moving to a new DNS host. Replace the DS at your registrar with: ${wanted[0] ?? '(see your DNS host)'}`
      });
      return walk;
    }

    const dsSigProblem = signatureProblems(
      rrsigsFor(dsMsg.answers, current, T.DS),
      `the DS for ${bare(current)}`,
      now
    );
    if (dsSigProblem) {
      walk.findings.push(dsSigProblem);
      return walk;
    }

    const algs = [
      ...new Set(matches.map((d) => (d.data.type === 'DS' ? algorithmName(d.data.algorithm) : '')))
    ];
    walk.notes.push({
      label: bare(current),
      value: `key ${matches.map((d) => (d.data.type === 'DS' ? d.data.keyTag : '')).join(', ')} (${algs.join(', ')}), vouched for by ${bare(parent)}`
    });
    current = parent;
  }
  walk.findings.push({
    id: 'dnssec.verified',
    message: 'The DNSSEC chain is longer than satprobe follows.'
  });
  return walk;
}

/** Common wrong places people put the record. */
const wrongNames = (user: string, domain: string): string[] => [
  `${user}._bitcoin-payment.${domain}.`,
  `_bitcoin-payment.${domain}.`,
  `${user}.${domain}.`,
  `${user}.user.${domain}.`
];

export async function checkBip353(recordName: string, opts: Bip353Options): Promise<Bip353Result> {
  const { wasm, endpoint, user, domain, now = new Date(), ...doh } = opts;
  const nowS = Math.floor(now.getTime() / 1000);
  const query = makeQuerier(endpoint, doh);
  const checks: Check[] = [];

  const verdictP: Promise<{ verdict?: Verdict; proof?: Uint8Array; error?: string }> = buildProof(
    wasm,
    endpoint,
    recordName,
    TYPE_TXT,
    doh
  ).then(
    (proof) => ({ proof, verdict: verifyProof(wasm, proof, recordName) }),
    (e: unknown) => ({ error: e instanceof Error ? e.message : String(e) })
  );
  const validatingP = query(recordName, T.TXT, false).catch(() => undefined);
  const raw = await query(recordName, T.TXT);

  // Follow CNAME/DNAME redirects in the answer.
  let owner = recordName;
  const hops: Array<{ from: string; to: string; signed: boolean }> = [];
  for (let i = 0; i < 8; i++) {
    const cname = ofType(raw.answers, owner, T.CNAME)[0];
    if (cname?.data.type !== 'CNAME') break;
    hops.push({
      from: owner,
      to: cname.data.target,
      signed: rrsigsFor(raw.answers, owner, T.CNAME).length > 0
    });
    owner = cname.data.target;
  }
  let answer = raw;
  if (hops.length && ofType(raw.answers, owner, T.TXT).length === 0)
    answer = await query(owner, T.TXT);

  const txts = ofType(answer.answers, owner, T.TXT);
  const bitcoinTxts = txts.filter(isBitcoin);
  const others = txts.filter((t) => !isBitcoin(t));

  if (bitcoinTxts.length === 0) {
    const found = (
      await Promise.all(
        wrongNames(user, domain).map(async (name) => {
          try {
            const m = await query(name, T.TXT);
            return ofType(m.answers, name, T.TXT).some(isBitcoin) ? name : undefined;
          } catch {
            return undefined;
          }
        })
      )
    ).find(Boolean);
    const details: Detail[] = [{ label: 'Looked up', value: recordName, mono: true }];
    if (others.length)
      details.push({ label: 'Other TXT records here', value: String(others.length) });
    if (found) {
      checks.push(
        check(
          'txt.present',
          'fail',
          `The record is at ${bare(found)}, not at ${bare(recordName)}.`,
          {
            details,
            fix: `Move the TXT record to ${bare(recordName)}.`
          }
        )
      );
      return { checks, exists: true, verified: false };
    }
    checks.push(
      check('txt.present', 'info', `There is no BIP 353 record for ${user}@${domain}.`, {
        details: [...details, { label: 'Answer', value: answer.rcodeName }]
      })
    );
    return { checks, exists: false, verified: false };
  }

  checks.push(check('txt.present', 'pass', `Found a bitcoin: record at ${bare(owner)}.`));

  if (bitcoinTxts.length > 1) {
    checks.push(
      check(
        'txt.single',
        'fail',
        `There are ${bitcoinTxts.length} bitcoin: records at this name, so wallets must refuse it.`,
        {
          details: bitcoinTxts.map((t, i) => ({
            label: `Record ${i + 1}`,
            value: t.data.type === 'TXT' ? t.data.text.slice(0, 120) : '',
            mono: true
          })),
          fix: 'Delete all but one of these records.'
        }
      )
    );
  } else {
    checks.push(
      check('txt.single', 'pass', 'There is exactly one bitcoin: record.', {
        details: others.length
          ? [
              {
                label: 'Ignored',
                value: `${others.length} other TXT record${others.length === 1 ? '' : 's'} at this name`
              }
            ]
          : []
      })
    );
  }

  const record = bitcoinTxts[0]!;
  const txt = record.data.type === 'TXT' ? record.data : undefined;
  const rawValue = txt?.text ?? '';
  if (txt) {
    checks.push(
      check(
        'txt.strings',
        'info',
        `The value is stored in ${txt.strings.length} piece${txt.strings.length === 1 ? '' : 's'}, ${txt.joined.length} bytes in total.`,
        {
          details: txt.strings.map((s, i) => ({
            label: `Piece ${i + 1}`,
            value: `${s.length} bytes`
          }))
        }
      )
    );
    const hygiene: string[] = [];
    if (/^"|"$/.test(rawValue) || txt.strings.some((s) => /^"|"$/.test(s.text)))
      hygiene.push('The value contains quote characters, probably pasted with the value.');
    if (/^\s|\s$/.test(rawValue)) hygiene.push('The value starts or ends with a space.');
    if (/[\r\n]/.test(rawValue)) hygiene.push('The value contains a line break.');
    if (rawValue.toLowerCase().indexOf('bitcoin:', 1) !== -1)
      hygiene.push('"bitcoin:" appears a second time, as if two records were pasted into one.');
    checks.push(
      hygiene.length
        ? check('txt.hygiene', 'fail', hygiene[0]!, {
            details: hygiene.slice(1).map((h) => ({ label: 'Also', value: h })),
            fix: 'Edit the record so the value is exactly the bitcoin: URI, with no quotes, spaces or line breaks.'
          })
        : check('txt.hygiene', 'pass', 'The value has no stray quotes, spaces or line breaks.')
    );
  }

  // Chain walk, for every zone that signed part of the answer (CNAME owners and the record).
  const recordZone = await zoneOf(query, owner, answer, T.TXT);
  const txtSigs = rrsigsFor(answer.answers, owner, T.TXT);
  const walks: Walk[] = [];
  // Redirecting zones first, in the order a resolver meets them, then the record's zone.
  const firstZones = new Set<string>();
  for (const hop of hops) {
    const sig = rrsigsFor(raw.answers, hop.from, T.CNAME)[0];
    if (sig?.data.type === 'RRSIG') firstZones.add(sig.data.signerName);
  }
  firstZones.add(recordZone);
  for (const z of firstZones) walks.push(await walkChain(query, z, nowS));

  const findings: ZoneFinding[] = [];
  if (txtSigs.length === 0 && walks.every((w) => w.findings.length === 0)) {
    findings.push({
      id: 'dnssec.zone-signed',
      message: 'The record has no signature, although its zone is signed.'
    });
  }
  const recSig = signatureProblems(txtSigs, 'the record', nowS);
  if (recSig) findings.push(recSig);
  for (const w of walks) findings.push(...w.findings);

  for (const hop of hops) {
    if (!hop.signed) {
      findings.push({
        id: 'dnssec.cname-chain',
        message: `The redirect from ${bare(hop.from)} to ${bare(hop.to)} is not signed.`
      });
    }
  }
  if (hops.length) {
    checks.push(
      check(
        'dnssec.cname-chain',
        findings.some((f) => f.id === 'dnssec.cname-chain') ? 'fail' : 'pass',
        `The name redirects ${hops.length} time${hops.length === 1 ? '' : 's'}.`,
        {
          details: hops.map((h) => ({
            label: bare(h.from),
            value: `→ ${bare(h.to)}${h.signed ? '' : ' (not signed)'}`,
            mono: true
          }))
        }
      )
    );
  }

  const wildcard = txtSigs.find(
    (s) => s.data.type === 'RRSIG' && s.data.labels < labelCount(owner)
  );
  if (wildcard)
    checks.push(
      check('dnssec.wildcard', 'info', 'The record comes from a catch-all (*) entry in the zone.')
    );

  // Resolver's own explanation, from a normal (validating) query.
  const validating = await validatingP;
  const ede = validating?.edns?.extendedErrors ?? [];
  const resolverNote: Detail[] = ede.map((e) => ({
    label: 'Resolver says',
    value: `${edeName(e.infoCode)}${e.text ? `: ${e.text}` : ''}`
  }));

  const first = findings[0];
  if (first) {
    checks.push(
      check(first.id, 'fail', first.message, {
        details: [...(first.details ?? []), ...resolverNote],
        ...(first.fix ? { fix: first.fix } : {})
      })
    );
  } else {
    const chain = walks.flatMap((w) => w.notes);
    checks.push(
      check('dnssec.ds-matches', 'pass', 'Every link in the DNSSEC chain is in place.', {
        details: chain
      })
    );
  }

  // The verdict.
  const { verdict, proof, error } = await verdictP;
  const result: Bip353Result = { checks, exists: true, verified: false };
  if (proof) result.proof = proof;
  let value = rawValue;
  if (verdict?.ok) {
    const verifiedBitcoin = verdict.records.filter(
      (r) =>
        r.type === 'txt' &&
        typeof r.contents === 'string' &&
        r.contents.toLowerCase().startsWith('bitcoin:')
    );
    if (verifiedBitcoin.length === 1) {
      value = verifiedBitcoin[0]!.contents!;
      result.verified = true;
      result.maxCacheTtl = verdict.maxCacheTtl;
      checks.push(
        check(
          'dnssec.verified',
          'pass',
          'dnssec-prover verified the record from the root down. It is safe to pay.',
          {
            details: [
              { label: 'Proof', value: `${proof?.length ?? 0} bytes` },
              { label: 'Proof valid until', value: when(verdict.expires) }
            ]
          }
        )
      );
    } else {
      checks.push(
        check(
          'dnssec.verified',
          'fail',
          verifiedBitcoin.length
            ? 'dnssec-prover verified more than one bitcoin: record.'
            : 'dnssec-prover verified the chain but found no bitcoin: record.'
        )
      );
    }
  } else {
    const why = error ?? (verdict && !verdict.ok ? verdict.error : 'unknown error');
    checks.push(
      check(
        'dnssec.verified',
        'fail',
        first
          ? 'dnssec-prover could not verify the record, for the reason above.'
          : 'dnssec-prover could not verify the record, and the step-by-step check found no broken link.',
        {
          details: [{ label: 'dnssec-prover', value: why }, ...(first ? [] : resolverNote)],
          ...(first
            ? {}
            : { fix: 'This may be a satprobe bug. Please open an issue with the proof below.' })
        }
      )
    );
  }

  // Caching.
  const walkMin = Math.min(...walks.map((w) => w.minTtl), record.ttl);
  const ttl = result.maxCacheTtl ?? (Number.isFinite(walkMin) ? walkMin : record.ttl);
  result.maxCacheTtl ??= ttl;
  checks.push(
    check('ttl.chain', 'info', `Wallets may cache this name for up to ${duration(ttl)}.`, {
      details: [{ label: 'Record TTL', value: `${record.ttl} seconds` }]
    })
  );
  if (ttl > DAY) {
    checks.push(
      check('ttl.long', 'warn', `Changes take up to ${duration(ttl)} to reach every wallet.`, {
        fix: 'Lower the TTL on the record to an hour (3600) or less.'
      })
    );
  }

  result.value = value;
  return result;
}

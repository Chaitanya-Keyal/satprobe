/** Runs every check for one name and builds the Report. */
import type { Check, Detail, Report, Scheme, SchemeSummary } from './report.js';
import { DecodeError } from './errors.js';
import { isLightningAddressUser, parseName, type ParsedName } from './name.js';
import { resolverUrl, type Fetch } from './dns/doh.js';
import type { DnssecWasm } from './dnssec/prover.js';
import { checkBip353, type Bip353Result } from './checks/bip353.js';
import { checkPayment } from './checks/payment.js';
import { checkLnaddr, type LnaddrResult } from './checks/lnaddr.js';
import { checkNostr, type NostrResult } from './checks/nostr.js';

export interface ProbeOptions {
  wasm: DnssecWasm;
  /** `google` (default), `cloudflare` or an https DoH URL. */
  resolver?: string;
  /** Check the Lightning Address and Nostr name. Default true. */
  web?: boolean;
  fetch?: Fetch;
  /** Running in a browser: CORS headers are hidden and CORS failures look like network errors. */
  inBrowser?: boolean;
  now?: Date;
  /** Called as each scheme finishes, so a UI can fill in the report as it goes. */
  onScheme?: (summary: SchemeSummary, checks: Check[]) => void;
}

export interface ProbeResult {
  report: Report;
  /** RFC 9102 proof for the BIP 353 record, when one could be built. */
  proof?: Uint8Array;
  bip353?: Bip353Result;
  lnaddr?: LnaddrResult;
  nostr?: NostrResult;
}

export function nameChecks(n: ParsedName): Check[] {
  const checks: Check[] = [];
  const shown = `${n.userUnicode ?? n.user}@${n.domainUnicode ?? n.domain}`;
  const details: Detail[] = [{ label: 'Name', value: shown }];
  if (n.domainUnicode || n.userUnicode)
    details.push({ label: 'In DNS', value: `${n.user}@${n.domain}`, mono: true });
  checks.push({
    id: 'name.parse',
    scheme: 'name',
    level: 'pass',
    message: `Checking ${shown}.`,
    details
  });

  if (n.foreign.length) {
    const chars: Detail[] = n.foreign.map((f) => ({
      label: `${f.char} (${f.codePoint})`,
      value: `${f.script}, in the ${f.part} part`
    }));
    checks.push(
      n.mixedScriptLabels.length
        ? {
            id: 'name.scripts',
            scheme: 'name',
            level: 'warn',
            message: `"${n.mixedScriptLabels[0]}" mixes letters from different alphabets, which is how lookalike names are made.`,
            details: chars
          }
        : {
            id: 'name.scripts',
            scheme: 'name',
            level: 'info',
            message:
              'The name has letters outside English. BIP 353 asks wallets to avoid such names, so some may refuse it.',
            details: chars
          }
    );
  }

  checks.push(
    isLightningAddressUser(n.user)
      ? {
          id: 'name.lnaddr-charset',
          scheme: 'name',
          level: 'pass',
          message: `"${n.user}" is also valid as a Lightning Address.`
        }
      : {
          id: 'name.lnaddr-charset',
          scheme: 'name',
          level: 'info',
          message: `"${n.user}" can't be a Lightning Address, which only allows a-z, 0-9 and - _ . +`
        }
  );
  if (n.hadUpperCase) {
    checks.push({
      id: 'name.case',
      scheme: 'name',
      level: 'info',
      message: 'DNS ignores upper case, so satprobe looked up the lower-case name.'
    });
  }
  return checks;
}

function summarise(scheme: Scheme, checks: Check[], exists: boolean | undefined): SchemeSummary {
  if (exists === undefined) return { scheme, status: 'not-checked' };
  if (!exists) return { scheme, status: 'missing' };
  const failure = checks.find((c) => c.level === 'fail');
  return failure
    ? { scheme, status: 'broken', firstFailure: failure.message }
    : { scheme, status: 'works' };
}

/**
 * Checks `₿user@domain`. Throws DecodeError when the input isn't a name; every other
 * problem ends up in the report.
 */
export async function probe(input: string, opts: ProbeOptions): Promise<ProbeResult> {
  const {
    wasm,
    resolver = 'google',
    web = true,
    fetch,
    inBrowser = false,
    now = new Date(),
    onScheme
  } = opts;
  const startedAt = new Date().toISOString();
  const name = parseName(input);
  const endpoint = resolverUrl(resolver);
  const fetchOpt = fetch ? { fetch } : {};

  const bip353P = checkBip353(name.recordName, {
    wasm,
    endpoint,
    user: name.user,
    domain: name.domain,
    now,
    ...fetchOpt
  }).then((r) => {
    const checks = [...r.checks];
    if (r.value !== undefined) {
      checks.push(
        ...checkPayment(r.value, {
          now,
          ...(r.maxCacheTtl === undefined ? {} : { maxCacheTtl: r.maxCacheTtl })
        }).checks
      );
    }
    r.checks = checks;
    onScheme?.(summarise('bip353', checks, r.exists), checks);
    return r;
  });
  const lnaddrP = web
    ? checkLnaddr(name.user, name.domain, { inBrowser, ...fetchOpt }).then(
        (r) => (onScheme?.(summarise('lnaddr', r.checks, r.exists), r.checks), r)
      )
    : undefined;
  const nostrP = web
    ? checkNostr(name.user, name.domain, { inBrowser, ...fetchOpt }).then(
        (r) => (onScheme?.(summarise('nostr', r.checks, r.exists), r.checks), r)
      )
    : undefined;

  const [bip353, lnaddr, nostr] = await Promise.all([bip353P, lnaddrP, nostrP]);

  const report: Report = {
    version: 1,
    input: name.input,
    user: name.user,
    domain: name.domain,
    recordName: name.recordName,
    resolver: new URL(endpoint).host,
    startedAt,
    finishedAt: new Date().toISOString(),
    summary: [
      summarise('bip353', bip353.checks, bip353.exists),
      summarise('lnaddr', lnaddr?.checks ?? [], lnaddr?.exists),
      summarise('nostr', nostr?.checks ?? [], nostr?.exists)
    ],
    checks: [
      ...nameChecks(name),
      ...bip353.checks,
      ...(lnaddr?.checks ?? []),
      ...(nostr?.checks ?? [])
    ]
  };
  if (name.domainUnicode) report.domainUnicode = name.domainUnicode;

  const result: ProbeResult = { report, bip353 };
  if (bip353.proof) result.proof = bip353.proof;
  if (lnaddr) result.lnaddr = lnaddr;
  if (nostr) result.nostr = nostr;
  return result;
}

export { DecodeError };

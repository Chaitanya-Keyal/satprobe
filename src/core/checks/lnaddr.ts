/**
 * Lightning Address checks (LUD-16 on top of LUD-06), plus the extras wallets read from the
 * same response: comments (LUD-12), payer data (LUD-18) and zaps (NIP-57).
 */
import type { Check, Detail, Level } from '../report.js';
import { fetchJson, type FetchResult } from '../web/http.js';
import type { Fetch } from '../dns/doh.js';
import { isXOnlyPubkey } from '../encoding/xonly.js';

/** The parts of a valid payRequest that the invoice fetch needs. */
export interface PayRequest {
  callback: string;
  minSendable: bigint;
  maxSendable: bigint;
  /** The raw metadata string; LUD-06 invoices commit to sha256 of exactly these bytes. */
  metadata: string;
  commentAllowed: number;
  allowsNostr: boolean;
  nostrPubkey?: string;
}

export interface LnaddrResult {
  checks: Check[];
  /** Whether anything exists at the endpoint (for the overview: missing vs broken). */
  exists: boolean;
  payRequest?: PayRequest;
}

export interface LnaddrOptions {
  fetch?: Fetch;
  /** Browsers hide CORS headers and report CORS failures as network errors. */
  inBrowser?: boolean;
}

const check = (
  id: string,
  level: Level,
  message: string,
  extra: { details?: Detail[]; fix?: string } = {}
): Check => ({ id: `lnaddr.${id}`, scheme: 'lnaddr', level, message, ...extra });

export function lnaddrUrl(user: string, domain: string): string {
  return `https://${domain}/.well-known/lnurlp/${encodeURIComponent(user)}`;
}

function asInt(v: unknown): bigint | undefined {
  if (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0) return BigInt(v);
  // Some servers send amounts as strings; LUD-06 says numbers, so this is reported separately.
  if (typeof v === 'string' && /^\d{1,19}$/.test(v)) return BigInt(v);
  return undefined;
}

const sats = (msat: bigint): string =>
  msat % 1000n === 0n ? `${(msat / 1000n).toLocaleString('en-US')} sats` : `${msat} msat`;

export async function checkLnaddr(
  user: string,
  domain: string,
  { fetch, inBrowser = false }: LnaddrOptions = {}
): Promise<LnaddrResult> {
  const url = lnaddrUrl(user, domain);
  const res: FetchResult = await fetchJson(url, fetch);
  const checks: Check[] = [];

  if (!res.ok) {
    if (res.kind === 'status' && (res.status === 404 || res.status === 410)) {
      checks.push(
        check('reachable', 'info', `There is no Lightning Address at ${user}@${domain}.`, {
          details: [
            { label: 'URL', value: url, mono: true },
            { label: 'Answer', value: `HTTP ${res.status}` }
          ]
        })
      );
      return { checks, exists: false };
    }
    if (res.kind === 'unreachable' && inBrowser) {
      checks.push(
        check(
          'reachable',
          'info',
          `No Lightning Address found at ${user}@${domain}. If there is one, its server doesn't allow requests from web pages, so browser wallets can't use it either.`,
          {
            details: [
              { label: 'URL', value: url, mono: true },
              { label: 'Tell these apart', value: `npx satprobe ${user}@${domain}`, mono: true }
            ]
          }
        )
      );
      return { checks, exists: false };
    }
    checks.push(
      check('reachable', 'fail', res.message, {
        details: [{ label: 'URL', value: url, mono: true }]
      })
    );
    return {
      checks,
      exists: res.kind === 'status' || res.kind === 'not-json' || res.kind === 'too-large'
    };
  }

  checks.push(
    check('reachable', 'pass', `${domain} answers at the Lightning Address URL.`, {
      details: [{ label: 'URL', value: res.url, mono: true }]
    })
  );

  if (!inBrowser) {
    const origin = res.allowOrigin;
    checks.push(
      origin === '*'
        ? check('cors', 'pass', 'The server allows requests from web wallets.')
        : check(
            'cors',
            'fail',
            origin
              ? `The server only allows web requests from ${origin}, so most web wallets can't use this address.`
              : "The server does not send a CORS header, so web wallets can't use this address.",
            {
              fix: 'Send `Access-Control-Allow-Origin: *` on this URL and on the callback (LUD-01).'
            }
          )
    );
  }

  const body = res.json;
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    checks.push(check('shape', 'fail', 'The answer is not a JSON object.'));
    return { checks, exists: true };
  }
  const o = body as Record<string, unknown>;

  if (typeof o.status === 'string' && o.status.toUpperCase() === 'ERROR') {
    const reason = typeof o.reason === 'string' ? o.reason.slice(0, 300) : 'no reason given';
    checks.push(
      check('shape', 'fail', 'The server answered with an error.', {
        details: [{ label: 'Reason', value: reason }]
      })
    );
    return { checks, exists: true };
  }

  const problems: string[] = [];
  if (o.tag !== 'payRequest')
    problems.push(`"tag" is ${JSON.stringify(o.tag) ?? 'missing'}, not "payRequest".`);

  let callback: string | undefined;
  if (typeof o.callback !== 'string') problems.push('"callback" is missing.');
  else if (!/^https:\/\//i.test(o.callback))
    problems.push(`"callback" is not an https URL: ${o.callback.slice(0, 200)}`);
  else {
    try {
      callback = new URL(o.callback).toString();
    } catch {
      problems.push('"callback" is not a valid URL.');
    }
  }

  const min = asInt(o.minSendable);
  const max = asInt(o.maxSendable);
  if (min === undefined)
    problems.push('"minSendable" is missing or not a whole number of millisatoshis.');
  if (max === undefined)
    problems.push('"maxSendable" is missing or not a whole number of millisatoshis.');
  if (typeof o.minSendable === 'string' || typeof o.maxSendable === 'string')
    problems.push('Amounts are sent as strings; LUD-06 says numbers. Some wallets reject this.');
  if (min !== undefined && max !== undefined) {
    if (min < 1n)
      problems.push('"minSendable" is 0; the smallest payment must be at least 1 millisatoshi.');
    if (min > max)
      problems.push(`"minSendable" (${sats(min)}) is above "maxSendable" (${sats(max)}).`);
  }

  let metadata: string | undefined;
  let entries: Array<[string, unknown]> = [];
  if (typeof o.metadata !== 'string') problems.push('"metadata" is missing or not a string.');
  else {
    metadata = o.metadata;
    try {
      const parsed: unknown = JSON.parse(metadata);
      if (!Array.isArray(parsed)) throw new Error();
      entries = parsed.filter(
        (e): e is [string, unknown] => Array.isArray(e) && typeof e[0] === 'string'
      );
      if (!entries.some(([k, v]) => k === 'text/plain' && typeof v === 'string'))
        problems.push('"metadata" has no "text/plain" description.');
    } catch {
      problems.push('"metadata" is not a JSON array encoded as a string.');
    }
  }

  const details: Detail[] = [];
  if (min !== undefined && max !== undefined)
    details.push({ label: 'Amount', value: `${sats(min)} to ${sats(max)}` });
  const description = entries.find(([k]) => k === 'text/plain')?.[1];
  if (typeof description === 'string')
    details.push({ label: 'Description', value: description.slice(0, 300) });
  if (callback) details.push({ label: 'Callback', value: callback, mono: true });

  checks.push(
    problems.length === 0
      ? check('shape', 'pass', 'The answer has every field LUD-06 requires.', { details })
      : check('shape', 'fail', problems[0]!, {
          details: [...problems.slice(1).map((p) => ({ label: 'Also', value: p })), ...details]
        })
  );

  const address = `${user}@${domain}`;
  const ids = entries
    .filter(([k]) => k === 'text/identifier' || k === 'text/email')
    .map(([, v]) => v);
  if (metadata !== undefined) {
    checks.push(
      ids.length === 0
        ? check('identifier', 'warn', 'The description does not name this address.', {
            fix: `Add ["text/identifier", "${address}"] to "metadata" (LUD-16).`
          })
        : ids.some((v) => typeof v === 'string' && v.toLowerCase() === address)
          ? check('identifier', 'pass', `The description names ${address}.`)
          : check(
              'identifier',
              'warn',
              `The description names ${String(ids[0]).slice(0, 100)}, not ${address}.`,
              {
                fix: `Set "text/identifier" in "metadata" to "${address}" (LUD-16).`
              }
            )
    );
  }

  const extras: Detail[] = [];
  const commentAllowed =
    typeof o.commentAllowed === 'number' && o.commentAllowed > 0 ? o.commentAllowed : 0;
  extras.push({
    label: 'Comments (LUD-12)',
    value: commentAllowed ? `up to ${commentAllowed} characters` : 'not accepted'
  });
  extras.push({
    label: 'Payer details (LUD-18)',
    value:
      typeof o.payerData === 'object' && o.payerData !== null
        ? Object.keys(o.payerData).join(', ') || 'none'
        : 'not requested'
  });
  checks.push(
    check('extras', 'info', 'Optional features this address supports.', { details: extras })
  );

  const allowsNostr = o.allowsNostr === true;
  let nostrPubkey: string | undefined;
  if (!allowsNostr) {
    checks.push(check('zaps', 'info', 'Zaps are not enabled for this address.'));
  } else if (typeof o.nostrPubkey !== 'string' || !isXOnlyPubkey(o.nostrPubkey)) {
    checks.push(
      check(
        'zaps',
        'fail',
        'Zaps are enabled, but "nostrPubkey" is not a valid Nostr public key.',
        {
          details: [
            { label: 'nostrPubkey', value: String(o.nostrPubkey).slice(0, 100), mono: true }
          ],
          fix: 'Set "nostrPubkey" to the 64-character hex public key that signs zap receipts (NIP-57).'
        }
      )
    );
  } else {
    nostrPubkey = o.nostrPubkey.toLowerCase();
    checks.push(
      check('zaps', 'pass', 'Zaps are enabled.', {
        details: [{ label: 'Receipt signing key', value: nostrPubkey, mono: true }]
      })
    );
  }

  const result: LnaddrResult = { checks, exists: true };
  if (
    problems.length === 0 &&
    callback &&
    min !== undefined &&
    max !== undefined &&
    metadata !== undefined
  ) {
    result.payRequest = {
      callback,
      minSendable: min,
      maxSendable: max,
      metadata,
      commentAllowed,
      allowsNostr
    };
    if (nostrPubkey) result.payRequest.nostrPubkey = nostrPubkey;
  }
  return result;
}

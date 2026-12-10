/** Nostr name checks (NIP-05): `https://domain/.well-known/nostr.json?name=user`. */
import type { Check, Detail, Level } from '../report.js';
import { fetchJson } from '../web/http.js';
import type { Fetch } from '../dns/doh.js';
import { isXOnlyPubkey } from '../encoding/xonly.js';
import { bytesToWords, encode } from '../encoding/bech32.js';
import { fromHex } from '../encoding/bytes.js';

export interface NostrResult {
  checks: Check[];
  exists: boolean;
  pubkey?: string;
}

export interface NostrOptions {
  fetch?: Fetch;
  inBrowser?: boolean;
}

const check = (
  id: string,
  level: Level,
  message: string,
  extra: { details?: Detail[]; fix?: string } = {}
): Check => ({
  id: `nostr.${id}`,
  scheme: 'nostr',
  level,
  message,
  ...extra
});

export function nostrUrl(user: string, domain: string): string {
  return `https://${domain}/.well-known/nostr.json?name=${encodeURIComponent(user)}`;
}

const npub = (hex: string): string => encode('npub', bytesToWords(fromHex(hex)), 'bech32');

export async function checkNostr(
  user: string,
  domain: string,
  { fetch, inBrowser = false }: NostrOptions = {}
): Promise<NostrResult> {
  const url = nostrUrl(user, domain);
  const res = await fetchJson(url, fetch);
  const checks: Check[] = [];

  if (!res.ok) {
    if (res.kind === 'status' && (res.status === 404 || res.status === 410)) {
      checks.push(
        check('reachable', 'info', `There is no Nostr name at ${user}@${domain}.`, {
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
          `No Nostr name found at ${user}@${domain}. If there is one, its server doesn't allow requests from web pages, so web clients can't read it either.`,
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
    const message = res.message;
    checks.push(
      check('reachable', 'fail', message, { details: [{ label: 'URL', value: url, mono: true }] })
    );
    return {
      checks,
      exists: res.kind === 'status' || res.kind === 'not-json' || res.kind === 'too-large'
    };
  }

  if (res.url !== url) {
    checks.push(
      check(
        'reachable',
        'warn',
        'The server redirected the request. NIP-05 tells clients to ignore redirects, so many will not find this name.',
        {
          details: [
            { label: 'Asked', value: url, mono: true },
            { label: 'Redirected to', value: res.url, mono: true }
          ],
          fix: 'Serve nostr.json directly at the URL above, without a redirect.'
        }
      )
    );
  } else {
    checks.push(
      check('reachable', 'pass', `${domain} serves nostr.json.`, {
        details: [{ label: 'URL', value: url, mono: true }]
      })
    );
  }

  if (!inBrowser) {
    checks.push(
      res.allowOrigin === '*'
        ? check('cors', 'pass', 'The server allows requests from web clients.')
        : check(
            'cors',
            'fail',
            "The server does not send `Access-Control-Allow-Origin: *`, so web clients can't read this name.",
            {
              fix: 'Send `Access-Control-Allow-Origin: *` on /.well-known/nostr.json (NIP-05).'
            }
          )
    );
  }

  const body = res.json as { names?: unknown; relays?: unknown } | null;
  const names = body && typeof body === 'object' ? body.names : undefined;
  if (!names || typeof names !== 'object' || Array.isArray(names)) {
    checks.push(check('shape', 'fail', 'nostr.json has no "names" object.'));
    return { checks, exists: true };
  }
  const entry = (names as Record<string, unknown>)[user];
  if (entry === undefined) {
    const listed = Object.keys(names).slice(0, 5);
    checks.push(
      check('shape', 'info', `nostr.json does not list "${user}".`, {
        details: listed.length ? [{ label: 'Names listed', value: listed.join(', ') }] : []
      })
    );
    return { checks, exists: false };
  }
  if (typeof entry !== 'string' || !isXOnlyPubkey(entry)) {
    checks.push(
      check('shape', 'fail', `The key for "${user}" is not a valid Nostr public key.`, {
        details: [{ label: 'Value', value: String(entry).slice(0, 100), mono: true }],
        fix: 'Use the 64-character hex form of the public key, not the npub.'
      })
    );
    return { checks, exists: true };
  }
  const pubkey = entry.toLowerCase();
  const details: Detail[] = [
    { label: 'npub', value: npub(pubkey), mono: true },
    { label: 'Hex', value: pubkey, mono: true }
  ];
  checks.push(
    entry === pubkey
      ? check('shape', 'pass', `"${user}" maps to a Nostr public key.`, { details })
      : check(
          'shape',
          'warn',
          `The key for "${user}" is upper-case hex; NIP-05 requires lower case.`,
          {
            details,
            fix: 'Write the key in lower-case hex.'
          }
        )
  );

  const relaysObj =
    body && typeof body.relays === 'object' && body.relays !== null
      ? (body.relays as Record<string, unknown>)
      : {};
  const relays = relaysObj[pubkey];
  const list = Array.isArray(relays)
    ? relays.filter((r): r is string => typeof r === 'string')
    : [];
  checks.push(
    list.length
      ? check(
          'relays',
          'info',
          `Lists ${list.length} relay${list.length === 1 ? '' : 's'} for this key.`,
          {
            details: list.slice(0, 10).map((r) => ({ label: 'Relay', value: r, mono: true }))
          }
        )
      : check('relays', 'info', 'Lists no relays for this key.')
  );

  return { checks, exists: true, pubkey };
}

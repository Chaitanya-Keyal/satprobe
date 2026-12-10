/**
 * Fetches (never pays) an invoice from a Lightning Address callback, per LUD-06, and checks it.
 * There is no payment code here: the invoice is decoded, shown and left to expire.
 */
import { sha256 } from '@noble/hashes/sha2.js';
import type { Check, Detail, Level } from '../report.js';
import type { Fetch } from '../dns/doh.js';
import type { PayRequest } from '../checks/lnaddr.js';
import { fetchJson } from './http.js';
import { DecodeError } from '../errors.js';
import { decodeInvoice, expiresAt, type Invoice } from '../encoding/bolt11.js';
import { equal, toHex, utf8 } from '../encoding/bytes.js';

export interface InvoiceOptions {
  fetch?: Fetch;
  /** The current time, for the expiry check. */
  now?: Date;
}

export interface InvoiceResult {
  checks: Check[];
  /** The URL that was requested, when a request was made. */
  url?: string;
  /** The raw `pr` string from the server. */
  pr?: string;
  /** Set when `pr` decoded. */
  invoice?: Invoice;
}

/** Below this many seconds left, the expiry check warns. */
export const SHORT_EXPIRY_SECONDS = 60;

export const check = (
  id: string,
  level: Level,
  message: string,
  extra: { details?: Detail[]; fix?: string } = {}
): Check => ({ id, scheme: 'lnaddr', level, message, ...extra });

export const sats = (msat: bigint): string =>
  msat === 1000n
    ? '1 sat'
    : msat % 1000n === 0n
      ? `${(msat / 1000n).toLocaleString('en-US')} sats`
      : `${msat} msat`;

const iso = (unixSeconds: number): string => {
  const d = new Date(unixSeconds * 1000);
  return Number.isNaN(d.getTime()) ? `${unixSeconds} (Unix time)` : d.toISOString();
};

/**
 * Adds query parameters to a callback URL, keeping any query string it already has
 * (LUD-06: `<callback><?|&>amount=<msat>`). Values are percent-encoded with
 * encodeURIComponent, so a space is `%20` and never `+`.
 */
export function callbackUrl(callback: string, params: ReadonlyArray<[string, string]>): string {
  const url = new URL(callback);
  for (const [k] of params) if (url.searchParams.has(k)) url.searchParams.delete(k);
  const extra = params.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`);
  const existing = url.search.replace(/^\?/, '');
  url.search = existing ? `${existing}&${extra.join('&')}` : extra.join('&');
  return url.toString();
}

/** Says why `amountMsat` can't be requested, or undefined when it can. */
export function amountProblem(pay: PayRequest, amountMsat: bigint): string | undefined {
  if (amountMsat < 1n) return 'The amount must be at least 1 millisatoshi.';
  if (amountMsat < pay.minSendable || amountMsat > pay.maxSendable)
    return `${sats(amountMsat)} is outside the range this address accepts: ${sats(pay.minSendable)} to ${sats(pay.maxSendable)}.`;
  return undefined;
}

export type CallbackAnswer =
  { ok: true; pr: string } | { ok: false; message: string; details: Detail[] };

/** GETs the callback and returns `pr`, or why there is none. */
export async function requestInvoice(url: string, fetch?: Fetch): Promise<CallbackAnswer> {
  const shown: Detail = {
    label: 'URL',
    value: url.length > 400 ? `${url.slice(0, 400)}…` : url,
    mono: true
  };
  if (!url.startsWith('https://'))
    return { ok: false, message: 'The callback is not an https URL.', details: [shown] };
  const res = await fetchJson(url, fetch);
  if (!res.ok) return { ok: false, message: res.message, details: [shown] };
  const body = res.json;
  if (typeof body !== 'object' || body === null || Array.isArray(body))
    return { ok: false, message: 'The callback answer is not a JSON object.', details: [shown] };
  const o = body as Record<string, unknown>;
  if (typeof o.status === 'string' && o.status.toUpperCase() === 'ERROR') {
    const reason = typeof o.reason === 'string' ? o.reason.slice(0, 300) : 'no reason given';
    return {
      ok: false,
      message: 'The callback answered with an error instead of an invoice.',
      details: [{ label: 'Reason', value: reason }, shown]
    };
  }
  if (typeof o.pr !== 'string' || o.pr.trim() === '')
    return { ok: false, message: 'The callback answer has no invoice ("pr").', details: [shown] };
  return { ok: true, pr: o.pr.trim() };
}

/** Decodes `pr`; returns the invoice or a failing check with the given id. */
export function decodePr(pr: string, id: string): { invoice: Invoice } | { failure: Check } {
  try {
    return { invoice: decodeInvoice(pr) };
  } catch (e) {
    if (!(e instanceof DecodeError)) throw e;
    return {
      failure: check(id, 'fail', `The invoice does not decode: ${e.message}`, {
        details: [{ label: 'Invoice', value: pr.slice(0, 2000), mono: true }]
      })
    };
  }
}

/** The facts shown for a decoded invoice. */
export function invoiceDetails(invoice: Invoice): Detail[] {
  const details: Detail[] = [
    { label: 'Network', value: invoice.network },
    {
      label: 'Amount',
      value: invoice.amountMsat === undefined ? 'any amount' : sats(invoice.amountMsat)
    },
    { label: 'Created', value: iso(invoice.timestamp) },
    { label: 'Expires', value: iso(expiresAt(invoice)) },
    { label: 'Payment hash', value: toHex(invoice.paymentHash), mono: true },
    { label: 'Payee node id', value: toHex(invoice.payee), mono: true }
  ];
  if (invoice.description !== undefined)
    details.push({ label: 'Description', value: invoice.description.slice(0, 300) });
  if (invoice.descriptionHash)
    details.push({ label: 'Description hash', value: toHex(invoice.descriptionHash), mono: true });
  return details;
}

export function amountCheck(id: string, invoice: Invoice, amountMsat: bigint): Check {
  if (invoice.amountMsat === undefined)
    return check(id, 'fail', `The invoice has no amount; ${sats(amountMsat)} was asked for.`, {
      fix: 'Put the requested amount in the invoice; wallets compare the two before paying (LUD-06).'
    });
  if (invoice.amountMsat !== amountMsat)
    return check(
      id,
      'fail',
      `The invoice is for ${sats(invoice.amountMsat)}, but ${sats(amountMsat)} was asked for. Wallets refuse to pay it.`,
      { fix: 'Create the invoice for exactly the `amount` query parameter (LUD-06).' }
    );
  return check(id, 'pass', `The invoice is for ${sats(amountMsat)}, the amount asked for.`);
}

/**
 * Fetches an invoice for `amountMsat` from the address's callback and checks it.
 * Nothing is paid; the invoice is left to expire.
 */
export async function fetchInvoice(
  pay: PayRequest,
  amountMsat: bigint,
  { fetch, now = new Date() }: InvoiceOptions = {}
): Promise<InvoiceResult> {
  const checks: Check[] = [];
  const problem = amountProblem(pay, amountMsat);
  if (problem) {
    checks.push(check('invoice.fetch', 'fail', problem));
    return { checks };
  }

  const url = callbackUrl(pay.callback, [['amount', amountMsat.toString()]]);
  const answer = await requestInvoice(url, fetch);
  if (!answer.ok) {
    checks.push(check('invoice.fetch', 'fail', answer.message, { details: answer.details }));
    return { checks, url };
  }
  const { pr } = answer;
  checks.push(
    check('invoice.fetch', 'pass', `The server returned an invoice for ${sats(amountMsat)}.`)
  );

  const decoded = decodePr(pr, 'invoice.decode');
  if ('failure' in decoded) {
    checks.push(decoded.failure);
    return { checks, url, pr };
  }
  const { invoice } = decoded;
  checks.push(
    check('invoice.decode', 'info', 'The invoice decodes and its signature is valid.', {
      details: invoiceDetails(invoice)
    })
  );

  checks.push(amountCheck('invoice.amount', invoice, amountMsat));
  checks.push(descriptionHashCheck(invoice, pay.metadata));
  checks.push(expiryCheck(invoice, now));
  checks.push(
    invoice.network === 'mainnet'
      ? check('invoice.network', 'pass', 'The invoice is for Bitcoin mainnet.')
      : check(
          'invoice.network',
          'fail',
          `The invoice is for ${invoice.network}, not mainnet. Mainnet wallets can't pay it.`,
          { fix: 'Point the Lightning Address at a node running on mainnet.' }
        )
  );
  return { checks, url, pr, invoice };
}

/**
 * The invoice's `h` against sha256 of the metadata string. LUD-06 required this match
 * until 2023 and older wallets still refuse invoices that miss it, so a miss warns.
 */
function descriptionHashCheck(invoice: Invoice, metadata: string): Check {
  const id = 'invoice.description-hash';
  const expected = sha256(utf8(metadata));
  const fix =
    'Create the invoice with a description hash of sha256 of the exact "metadata" string the Lightning Address returns, byte for byte (LUD-06).';
  if (!invoice.descriptionHash) {
    return check(
      id,
      'warn',
      'The invoice has a plain description instead of a hash of the Lightning Address metadata. Some wallets refuse to pay it.',
      {
        details: [
          { label: 'Description', value: (invoice.description ?? '').slice(0, 300) },
          { label: 'Expected hash', value: toHex(expected), mono: true }
        ],
        fix
      }
    );
  }
  if (equal(invoice.descriptionHash, expected)) {
    return check(id, 'pass', 'The invoice commits to the Lightning Address metadata.', {
      details: [{ label: 'Description hash', value: toHex(expected), mono: true }]
    });
  }
  return check(
    id,
    'warn',
    "The invoice's description hash does not match the Lightning Address metadata. Some wallets refuse to pay it.",
    {
      details: [
        { label: 'Invoice hash', value: toHex(invoice.descriptionHash), mono: true },
        { label: 'sha256(metadata)', value: toHex(expected), mono: true }
      ],
      fix
    }
  );
}

function expiryCheck(invoice: Invoice, now: Date): Check {
  const id = 'invoice.expiry';
  const at = expiresAt(invoice);
  const left = Math.floor(at - now.getTime() / 1000);
  const details: Detail[] = [
    { label: 'Expires', value: iso(at) },
    { label: 'Expiry', value: `${invoice.expiry} seconds after creation` }
  ];
  if (left <= 0)
    return check(id, 'warn', `The invoice had already expired when it arrived (${iso(at)}).`, {
      details,
      fix: "Check the server's clock, and create invoices with an expiry of at least a few minutes."
    });
  if (left < SHORT_EXPIRY_SECONDS)
    return check(
      id,
      'warn',
      `The invoice expires ${left} seconds after it arrived, too soon for many payments to finish.`,
      { details, fix: 'Create invoices with an expiry of at least a few minutes.' }
    );
  return check(id, 'info', `The invoice can be paid for ${formatDuration(left)}.`, { details });
}

function formatDuration(seconds: number): string {
  if (seconds < 120) return `${seconds} seconds`;
  if (seconds < 7200) return `${Math.floor(seconds / 60)} minutes`;
  if (seconds < 172_800) return `${Math.floor(seconds / 3600)} hours`;
  return `${Math.floor(seconds / 86_400)} days`;
}

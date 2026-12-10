#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { writeFile } from 'node:fs/promises';
import { probe } from '../core/probe.js';
import { DecodeError } from '../core/errors.js';
import { DohError } from '../core/dns/doh.js';
import type { Check, Detail, Level, Report, SchemeStatus } from '../core/report.js';
import { loadWasm } from './wasm.js';
import { decodeAny } from '../core/decode.js';
import { fetchInvoice } from '../core/web/invoice.js';
import { fetchZapInvoice } from '../core/web/zap.js';
import { lnaddrUrl } from '../core/checks/lnaddr.js';

const HELP = `satprobe: check a Bitcoin payment name (BIP 353), Lightning Address and Nostr name.

Usage:
  satprobe <user@domain>          look up and check a name
  satprobe decode <string>        decode an offer, invoice, SP address, bitcoin: URI, LNURL or npub

Options:
  --no-web                        skip the Lightning Address and Nostr checks (DNS only)
  --resolver <name|url>           google (default), cloudflare, or an https DoH URL
  --json                          print the report as JSON
  --proof <file>                  save the DNSSEC proof (RFC 9102) to a file
  --strict                        warnings count as failures
  --fetch-invoice                 also ask the Lightning Address for an invoice (never paid)
  --fetch-zap-invoice             also ask for a zap invoice, signed with a throwaway key
  --amount <sats>                 amount for those invoices (default: the minimum allowed)
  -h, --help                      show this help
  -v, --version                   show the version

Exit codes: 0 passed, 1 failed (or warned with --strict), 2 bad arguments, 3 network error.
`;

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code: string) => (s: string) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const red = paint('31');
const green = paint('32');
const yellow = paint('33');
const cyan = paint('36');
const dim = paint('2');
const bold = paint('1');

const LABEL: Record<Level, string> = {
  pass: green('pass'),
  warn: yellow('warn'),
  fail: red('fail'),
  info: cyan('info'),
  skip: dim('skip')
};

const STATUS: Record<SchemeStatus, string> = {
  works: green('works'),
  broken: red('broken'),
  missing: dim('not set up'),
  'not-checked': dim('not checked')
};

const TITLE = {
  name: 'Name',
  bip353: 'BIP 353',
  lnaddr: 'Lightning Address',
  nostr: 'Nostr'
} as const;

/** Long keys and offers are cut in the middle on screen; --json keeps them whole. */
function clip(d: Detail): string {
  if (!d.mono || d.value.length <= 72) return d.value;
  return `${d.value.slice(0, 40)}…${d.value.slice(-24)}`;
}

export function renderChecks(checks: Check[]): string {
  const lines: string[] = [];
  for (const c of checks) {
    lines.push(`  ${LABEL[c.level]}  ${c.message}  ${dim(c.id)}`);
    for (const d of c.details ?? []) lines.push(`        ${dim(`${d.label}:`)} ${clip(d)}`);
    if (c.fix) lines.push(`        ${bold('Fix:')} ${c.fix}`);
  }
  return lines.join('\n');
}

function render(report: Report): string {
  const out: string[] = [];
  out.push(
    `${bold(report.domainUnicode ? `${report.user}@${report.domainUnicode}` : `${report.user}@${report.domain}`)}  ${dim(`resolver ${report.resolver}`)}`,
    ''
  );
  for (const s of report.summary) {
    const line = `  ${TITLE[s.scheme].padEnd(19)} ${STATUS[s.status]}`;
    out.push(s.firstFailure ? `${line}  ${dim(s.firstFailure)}` : line);
  }
  for (const group of ['name', 'bip353', 'lnaddr', 'nostr'] as const) {
    const checks = report.checks.filter((c) => c.scheme === group);
    if (!checks.length) continue;
    out.push('', bold(TITLE[group]), renderChecks(checks));
  }
  return out.join('\n');
}

async function main(argv: string[]): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      allowNegative: true,
      options: {
        web: { type: 'boolean', default: true },
        resolver: { type: 'string', default: 'google' },
        json: { type: 'boolean', default: false },
        proof: { type: 'string' },
        strict: { type: 'boolean', default: false },
        'fetch-invoice': { type: 'boolean', default: false },
        'fetch-zap-invoice': { type: 'boolean', default: false },
        amount: { type: 'string' },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'v', default: false }
      }
    });
  } catch (e) {
    process.stderr.write(`${e instanceof Error ? e.message : String(e)}\n\n${HELP}`);
    return 2;
  }
  const { values, positionals } = parsed;
  if (values.help) {
    process.stdout.write(HELP);
    return 0;
  }
  if (values.version) {
    const pkg = (await import('../../package.json', { with: { type: 'json' } })) as {
      default: { version: string };
    };
    process.stdout.write(`${pkg.default.version}\n`);
    return 0;
  }

  if (positionals[0] === 'decode') {
    const input = positionals.slice(1).join('');
    if (!input) {
      process.stderr.write('Give a string to decode, e.g. `satprobe decode lno1...`.\n');
      return 2;
    }
    const checks = decodeAny(input);
    process.stdout.write(
      values.json ? `${JSON.stringify(checks, null, 2)}\n` : `${renderChecks(checks)}\n`
    );
    return exitCode(checks, values.strict);
  }

  if (positionals.length !== 1) {
    process.stderr.write(HELP);
    return 2;
  }

  try {
    const wasm = await loadWasm();
    let amountMsat: bigint | undefined;
    if (values.amount !== undefined) {
      if (!/^\d{1,12}$/.test(values.amount)) {
        process.stderr.write('--amount takes a whole number of sats.\n');
        return 2;
      }
      amountMsat = BigInt(values.amount) * 1000n;
    }
    const result = await probe(positionals[0]!, {
      wasm,
      resolver: values.resolver,
      web: values.web
    });
    const pay = result.lnaddr?.payRequest;
    if ((values['fetch-invoice'] || values['fetch-zap-invoice']) && !pay) {
      process.stderr.write('There is no working Lightning Address to ask for an invoice.\n');
    }
    if (pay && values['fetch-invoice']) {
      const inv = await fetchInvoice(pay, amountMsat ?? pay.minSendable);
      result.report.checks.push(...inv.checks);
    }
    if (pay && values['fetch-zap-invoice']) {
      const recipient = result.nostr?.pubkey ?? pay.nostrPubkey;
      if (!recipient) {
        process.stderr.write('This Lightning Address does not accept zaps.\n');
      } else {
        const zap = await fetchZapInvoice(pay, amountMsat ?? pay.minSendable, recipient, {
          lnurl: lnaddrUrl(result.report.user, result.report.domain)
        });
        result.report.checks.push(...zap.checks);
      }
    }
    if (values.proof) {
      if (result.proof) await writeFile(values.proof, result.proof);
      else process.stderr.write('No proof could be built, so none was saved.\n');
    }
    process.stdout.write(
      values.json ? `${JSON.stringify(result.report, null, 2)}\n` : `${render(result.report)}\n`
    );
    const nothing = result.report.summary.every(
      (x) => x.status === 'missing' || x.status === 'not-checked'
    );
    if (nothing) process.stderr.write('Nothing is set up at this address.\n');
    return nothing ? 1 : exitCode(result.report.checks, values.strict);
  } catch (e) {
    if (e instanceof DecodeError) {
      process.stderr.write(`${e.message}\n`);
      return 2;
    }
    if (e instanceof DohError) {
      process.stderr.write(`${e.message}\n`);
      return 3;
    }
    if (e instanceof Error && /is not google, cloudflare|must use https/.test(e.message)) {
      process.stderr.write(`${e.message}\n`);
      return 2;
    }
    throw e;
  }
}

function exitCode(checks: Check[], strict: boolean): number {
  if (checks.some((c) => c.level === 'fail')) return 1;
  if (strict && checks.some((c) => c.level === 'warn')) return 1;
  return 0;
}

process.exitCode = await main(process.argv.slice(2));

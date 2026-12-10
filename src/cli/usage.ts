/** The CLI's commands and flags. Used for `--help` and for the site's CLI page. */

export const COMMANDS = [
  { usage: 'satprobe <user@domain>', text: 'Check a name' },
  {
    usage: 'satprobe decode <string>',
    text: 'Decode an offer, invoice, Silent Payments address, bitcoin: link, LNURL or npub'
  }
] as const;

export const FLAGS = [
  { flag: '--no-web', text: 'Skip the Lightning Address and Nostr checks (DNS only)' },
  { flag: '--resolver <name|url>', text: 'google (default), cloudflare, or an https DoH URL' },
  { flag: '--json', text: 'Print the report as JSON' },
  { flag: '--proof <file>', text: 'Save the DNSSEC proof (RFC 9102) to a file' },
  { flag: '--strict', text: 'Count warnings as failures' },
  { flag: '--fetch-invoice', text: 'Also ask the Lightning Address for an invoice (never paid)' },
  { flag: '--fetch-zap-invoice', text: 'Also ask for a zap invoice, signed with a throwaway key' },
  { flag: '--amount <sats>', text: 'Amount for those invoices (default: the minimum allowed)' },
  { flag: '-h, --help', text: 'Show this help' },
  { flag: '-v, --version', text: 'Show the version' }
] as const;

export const EXIT_CODES = [
  { code: 0, text: 'Every check passed' },
  { code: 1, text: 'A check failed, or warned with --strict, or nothing is set up' },
  { code: 2, text: 'Bad arguments' },
  { code: 3, text: 'The DNS resolver could not be reached' }
] as const;

const pad = (s: string) => s.padEnd(32);

export const HELP = `satprobe: check a Bitcoin payment name (BIP 353), Lightning Address and Nostr name.

Usage:
${COMMANDS.map((c) => `  ${pad(c.usage)}${c.text}`).join('\n')}

Options:
${FLAGS.map((f) => `  ${pad(f.flag)}${f.text}`).join('\n')}

Exit codes:
${EXIT_CODES.map((e) => `  ${e.code}  ${e.text}`).join('\n')}
`;

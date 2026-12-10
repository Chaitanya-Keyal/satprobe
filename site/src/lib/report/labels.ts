import type { Group, Level, SchemeStatus } from '../core.js';

export const GROUP_TITLE: Record<Group, string> = {
  name: 'Name',
  bip353: 'BIP 353',
  lnaddr: 'Lightning Address',
  nostr: 'Nostr'
};

export const GROUP_HINT: Record<Group, string> = {
  name: 'How the name was read.',
  bip353: 'Payment instructions in DNS, signed with DNSSEC.',
  lnaddr: 'Lightning invoices from the domain’s web server.',
  nostr: 'A Nostr public key for this name.'
};

export const LEVEL_LABEL: Record<Level, string> = {
  pass: 'Pass',
  warn: 'Warning',
  fail: 'Fail',
  info: 'Info',
  skip: 'Skipped'
};

export const STATUS_LABEL: Record<SchemeStatus | 'checking', string> = {
  works: 'Works',
  broken: 'Set up, but broken',
  missing: 'Not set up',
  'not-checked': 'Not checked',
  checking: 'Checking'
};

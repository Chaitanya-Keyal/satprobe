/** How a single check turned out. */
export type Level = 'pass' | 'info' | 'warn' | 'fail' | 'skip';

/** The three schemes that can live at `user@domain`. */
export type Scheme = 'bip353' | 'lnaddr' | 'nostr';

/** Where a check belongs: one of the schemes, or the name itself. */
export type Group = 'name' | Scheme;

/** One labelled fact shown under a check, e.g. "Key tag: 2371". */
export interface Detail {
  label: string;
  value: string;
  /** Show the value in a monospace font (keys, hashes, record values). */
  mono?: boolean;
}

export interface Check {
  /** Stable id, e.g. `dnssec.ds-present`. Used in JSON output and docs links. */
  id: string;
  scheme: Group;
  level: Level;
  /** One line, plain and specific. */
  message: string;
  details?: Detail[];
  /** Only set when we can say exactly what to change. */
  fix?: string;
}

/** Overall state of one scheme, shown as one row of the overview. */
export type SchemeStatus = 'works' | 'broken' | 'missing' | 'not-checked';

export interface SchemeSummary {
  scheme: Scheme;
  status: SchemeStatus;
  /** For `broken`: the first failing check. */
  firstFailure?: string;
}

export interface Report {
  /** Bumped when the shape of the report changes. */
  version: 1;
  /** The name as typed, after dropping a leading ₿. */
  input: string;
  user: string;
  /** Domain in the form DNS uses (punycode). */
  domain: string;
  /** Domain as people read it (Unicode), when it differs from `domain`. */
  domainUnicode?: string;
  /** The DNS name looked up for BIP 353. */
  recordName: string;
  resolver: string;
  startedAt: string;
  finishedAt: string;
  summary: SchemeSummary[];
  checks: Check[];
}

const ORDER: Record<Level, number> = { fail: 0, warn: 1, pass: 2, info: 3, skip: 4 };

/** Worst level among the given checks; `skip` when there are none. */
export function worst(checks: readonly Check[]): Level {
  let level: Level = 'skip';
  for (const c of checks) if (ORDER[c.level] < ORDER[level]) level = c.level;
  return level;
}

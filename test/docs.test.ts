import { describe, expect, test } from 'bun:test';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { CHECK_DOCS } from '../src/core/docs.js';

/** Every check id literal in the core, including the short ids that get a group prefix. */
function idsInSource(): Set<string> {
  const ids = new Set<string>();
  const groups = 'name|txt|dnssec|ttl|uri|offer|sp|lnaddr|nostr|invoice|zap';
  const full = new RegExp(`['\`]((?:${groups})\\.[a-z0-9-]+)['\`]`, 'g');
  const dirs = ['src/core', 'src/core/checks', 'src/core/web'];
  for (const dir of dirs) {
    for (const file of readdirSync(dir).filter((f) => f.endsWith('.ts') && f !== 'docs.ts')) {
      const text = readFileSync(join(dir, file), 'utf8');
      for (const m of text.matchAll(full)) ids.add(m[1]!);
      const prefix = file === 'lnaddr.ts' ? 'lnaddr' : file === 'nostr.ts' ? 'nostr' : undefined;
      if (prefix)
        for (const m of text.matchAll(/check\('([a-z-]+)'/g)) ids.add(`${prefix}.${m[1]!}`);
    }
  }
  return ids;
}

describe('docs', () => {
  test('every check id has a docs entry', () => {
    const missing = [...idsInSource()].filter((id) => !(id in CHECK_DOCS));
    expect(missing).toEqual([]);
  });
  test('docs copy avoids banned words', () => {
    const banned = /\b(real|seamless|powerful|robust|simply|just)\b|!/i;
    for (const [id, doc] of Object.entries(CHECK_DOCS)) {
      for (const text of [doc.title, ...doc.body])
        expect({ id, bad: banned.test(text) }).toEqual({ id, bad: false });
    }
  });
});

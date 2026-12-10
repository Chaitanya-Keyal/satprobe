import { describe, expect, test } from 'bun:test';
import { checkPayment } from '../src/core/checks/payment.js';
import type { Check } from '../src/core/report.js';

// Public BIP 353 record of matt@mattcorallo.com, read 2026-12-10.
const MATT =
  'bitcoin:bc1qztwy6xen3zdtt7z0vrgapmjtfz8acjkfp5fp7l?lno=lno1zr5qyugqgskrk70kqmuq7v3dnr2fnmhukps9n8hut48vkqpqnskt2svsqwjakp7k6pyhtkuxw7y2kqmsxlwruhzqv0zsnhh9q3t9xhx39suc6qsr07ekm5esdyum0w66mnx8vdquwvp7dp5jp7j3v5cp6aj0w329fnkqqv60q96sz5nkrc5r95qffx002q53tqdk8x9m2tmt85jtpmcycvfnrpx3lr45h2g7na3sec7xguctfzzcm8jjqtj5ya27te60j03vpt0vq9tm2n9yxl2hngfnmygesa25s4u4zlxewqpvp94xt7rur4rhxunwkthk9vly3lm5hh0pqv4aymcqejlgssnlpzwlggykkajp7yjs5jvr2agkyypcdlj280cy46jpynsezrcj2kwa2lyr8xvd6lfkph4xrxtk2xc3lpq';
// BIP 352 receiving vector address.
const SP =
  'sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjuexzk6murw56suy3e0rd2cgqvycxttddwsvgxe2usfpxumr70xc9pkqwv';
// BOLT12 vector "with expiry": expires 2034-12-31T13:30:00Z (0x7a4297d8).
const EXPIRING =
  'lno1pgx9getnwss8vetrw3hhyucwq3ay997czcss9mk8y3wkklfvevcrszlmu23kfrxh49px20665dqwmn4p72pksese';
const NOW = new Date('2026-12-10T00:00:00Z');

const byId = (checks: Check[]) => {
  const out: Record<string, Check[]> = {};
  for (const c of checks) (out[c.id] ??= []).push(c);
  return out;
};
const level = (checks: Check[], id: string) => byId(checks)[id]?.map((c) => c.level);

describe('checkPayment', () => {
  test('a public record: offer decodes, fixed address warns', () => {
    const { checks, offer } = checkPayment(MATT, { now: NOW, maxCacheTtl: 3600 });
    expect(level(checks, 'uri.parse')).toEqual(['pass']);
    expect(level(checks, 'uri.onchain')).toEqual(['warn']);
    expect(level(checks, 'offer.valid')).toEqual(['pass']);
    expect(level(checks, 'offer.chain')).toEqual(['pass']);
    expect(level(checks, 'uri.known-method')).toEqual(['pass']);
    expect(byId(checks)['uri.network']).toBeUndefined();
    expect(offer?.paths?.length).toBe(1);
  });

  test('offer and SP only: no warnings', () => {
    const { checks } = checkPayment(`bitcoin:?lno=${EXPIRING}&sp=${SP}`, {
      now: NOW,
      maxCacheTtl: 3600
    });
    expect(checks.filter((c) => c.level === 'warn' || c.level === 'fail')).toEqual([]);
    expect(level(checks, 'sp.decode')).toEqual(['pass']);
    expect(level(checks, 'offer.expiry-vs-ttl')).toEqual(['pass']);
  });

  test('offer expiring before the cache time fails with a TTL fix', () => {
    const now = new Date('2034-12-31T12:00:00Z');
    const { checks } = checkPayment(`bitcoin:?lno=${EXPIRING}`, { now, maxCacheTtl: 86400 });
    const c = byId(checks)['offer.expiry-vs-ttl']![0]!;
    expect(c.level).toBe('fail');
    expect(c.fix).toBe('Lower the TTL below 5400 seconds, or use an offer without an expiry.');
  });

  test('expired offer fails', () => {
    const { checks } = checkPayment(`bitcoin:?lno=${EXPIRING}`, { now: new Date('2035-06-01Z') });
    expect(byId(checks)['offer.expiry-vs-ttl']![0]!.message).toContain('expired on 2034-12-31');
  });

  test('unknown req- parameter fails', () => {
    const { checks } = checkPayment(`bitcoin:?lno=${EXPIRING}&req-somethingnew=1`, { now: NOW });
    expect(level(checks, 'uri.req-params')).toEqual(['fail']);
  });

  test('no payment method fails', () => {
    const { checks } = checkPayment('bitcoin:?label=alice', { now: NOW });
    expect(level(checks, 'uri.known-method')).toEqual(['fail']);
  });

  test('broken offer and SP are reported, not thrown', () => {
    const { checks } = checkPayment(`bitcoin:?lno=lno1bbbb&sp=sp1qqqq`, { now: NOW });
    expect(level(checks, 'offer.decode')).toEqual(['fail']);
    const empty = checkPayment(`bitcoin:?lno=lno1qqqq`, { now: NOW }).checks;
    expect(level(empty, 'offer.valid')).toEqual(['fail']);
    expect(level(checks, 'sp.decode')).toEqual(['fail']);
  });

  test('mainnet offer with a testnet address fails uri.network', () => {
    const { checks } = checkPayment(
      `bitcoin:tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx?lno=${EXPIRING}`,
      { now: NOW }
    );
    expect(level(checks, 'uri.network')).toEqual(['fail']);
  });

  test('bc= holding a testnet address fails', () => {
    const { checks } = checkPayment('bitcoin:?bc=tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', {
      now: NOW
    });
    expect(byId(checks)['uri.onchain']![0]!.message).toBe('"bc=" holds a testnet address.');
  });

  test('not a URI at all', () => {
    const { checks } = checkPayment('hello', { now: NOW });
    expect(level(checks, 'uri.parse')).toEqual(['fail']);
  });
});

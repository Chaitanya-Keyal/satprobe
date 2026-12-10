/**
 * Fetches JSON from a domain's web server with the limits satprobe applies to all
 * untrusted endpoints: https only, a timeout, a size cap and a nesting cap.
 */
import type { Fetch } from '../dns/doh.js';

export const LIMITS = { timeoutMs: 10_000, maxBytes: 64 * 1024, maxDepth: 32 } as const;

export type FetchFailure =
  /** Network error, DNS failure, TLS error, or (in browsers) a missing CORS header. */
  | { kind: 'unreachable'; message: string }
  | { kind: 'timeout'; message: string }
  | { kind: 'status'; status: number; message: string }
  | { kind: 'insecure'; message: string }
  | { kind: 'too-large'; message: string }
  | { kind: 'not-json'; message: string };

export interface FetchedJson {
  ok: true;
  status: number;
  /** URL after redirects. */
  url: string;
  /** `null` when the runtime hides it (browsers hide CORS headers from cross-origin reads). */
  allowOrigin: string | null;
  contentType: string | null;
  json: unknown;
}

export type FetchResult = FetchedJson | ({ ok: false } & FetchFailure);

/** Reads at most `max` bytes of the body; returns undefined if there is more. */
async function readCapped(res: Response, max: number): Promise<Uint8Array | undefined> {
  if (!res.body) return new Uint8Array(await res.arrayBuffer());
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > max) {
      await reader.cancel();
      return undefined;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function depthOf(value: unknown, limit: number): number {
  let max = 0;
  const stack: Array<[unknown, number]> = [[value, 1]];
  while (stack.length) {
    const [v, d] = stack.pop()!;
    if (v === null || typeof v !== 'object') continue;
    if (d > max) max = d;
    if (max > limit) return max;
    for (const child of Object.values(v)) stack.push([child, d + 1]);
  }
  return max;
}

export async function fetchJson(
  url: string,
  fetch: Fetch = globalThis.fetch
): Promise<FetchResult> {
  const host = new URL(url).host;
  if (!url.startsWith('https://')) {
    return { ok: false, kind: 'insecure', message: `${url} does not use https.` };
  }
  let res: Response;
  try {
    res = await fetch(url, {
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(LIMITS.timeoutMs),
      redirect: 'follow',
      credentials: 'omit',
      referrerPolicy: 'no-referrer'
    });
  } catch (e) {
    if (e instanceof Error && e.name === 'TimeoutError') {
      return { ok: false, kind: 'timeout', message: `${host} did not answer within 10 seconds.` };
    }
    return { ok: false, kind: 'unreachable', message: `Could not reach ${host}.` };
  }
  if (res.url && !res.url.startsWith('https://')) {
    return {
      ok: false,
      kind: 'insecure',
      message: `${host} redirected to ${res.url}, which is not https.`
    };
  }
  if (!res.ok) {
    return {
      ok: false,
      kind: 'status',
      status: res.status,
      message: `${host} answered with HTTP ${res.status}.`
    };
  }
  const body = await readCapped(res, LIMITS.maxBytes);
  if (!body)
    return {
      ok: false,
      kind: 'too-large',
      message: `The answer from ${host} is larger than 64 KB.`
    };
  let json: unknown;
  try {
    json = JSON.parse(new TextDecoder().decode(body));
  } catch {
    return { ok: false, kind: 'not-json', message: `The answer from ${host} is not JSON.` };
  }
  if (depthOf(json, LIMITS.maxDepth) > LIMITS.maxDepth) {
    return { ok: false, kind: 'not-json', message: `The JSON from ${host} is nested too deeply.` };
  }
  return {
    ok: true,
    status: res.status,
    url: res.url || url,
    allowOrigin: res.headers.get('access-control-allow-origin'),
    contentType: res.headers.get('content-type'),
    json
  };
}

/**
 * DNS over HTTPS (RFC 8484): sends a DNS message as an HTTPS GET and reads the binary answer.
 */
import { toBase64Url } from '../encoding/bytes.js';

export const RESOLVERS = {
  google: 'https://dns.google/dns-query',
  cloudflare: 'https://cloudflare-dns.com/dns-query'
} as const;

export type ResolverName = keyof typeof RESOLVERS;

/** Resolves `google`, `cloudflare` or an https URL to an endpoint URL. */
export function resolverUrl(resolver: string): string {
  if (resolver in RESOLVERS) return RESOLVERS[resolver as ResolverName];
  let url: URL;
  try {
    url = new URL(resolver);
  } catch {
    throw new Error(`"${resolver}" is not google, cloudflare or a URL.`);
  }
  if (url.protocol !== 'https:') throw new Error('The resolver URL must use https.');
  return url.toString();
}

export class DohError extends Error {
  override name = 'DohError';
}

export type Fetch = typeof globalThis.fetch;

export interface DohOptions {
  fetch?: Fetch;
  timeoutMs?: number;
}

/** DNS messages are capped at 65535 bytes; anything larger is not a DNS answer. */
const MAX_ANSWER = 65535;

/** Sends one wire-format DNS query and returns the wire-format answer. */
export async function dohQuery(
  endpoint: string,
  query: Uint8Array,
  { fetch = globalThis.fetch, timeoutMs = 10_000 }: DohOptions = {}
): Promise<Uint8Array> {
  const url = `${endpoint}${endpoint.includes('?') ? '&' : '?'}dns=${toBase64Url(query)}`;
  let res: Response;
  try {
    res = await fetch(url, {
      headers: { accept: 'application/dns-message' },
      signal: AbortSignal.timeout(timeoutMs),
      redirect: 'error'
    });
  } catch (e) {
    const why = e instanceof Error && e.name === 'TimeoutError' ? 'timed out' : 'failed';
    throw new DohError(`The DNS request to ${new URL(endpoint).host} ${why}.`);
  }
  if (!res.ok) {
    throw new DohError(`${new URL(endpoint).host} answered with HTTP ${res.status}.`);
  }
  const body = new Uint8Array(await res.arrayBuffer());
  if (body.length > MAX_ANSWER) throw new DohError('The DNS answer is larger than 64 KB.');
  return body;
}

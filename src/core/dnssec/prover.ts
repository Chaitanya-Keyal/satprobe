/**
 * Wraps dnssec-prover's WASM build: fetches every record from the root down over DoH,
 * builds an RFC 9102 proof and verifies it locally. This is the only source of the
 * "safe to pay" verdict.
 */
import { dohQuery, type DohOptions } from '../dns/doh.js';

/** The functions satprobe uses from the WASM module. Callers pass an initialised module. */
export interface DnssecWasm {
  init_proof_builder(name: string, ty: number): ProofBuilder | undefined;
  get_next_query(builder: ProofBuilder): Uint8Array | undefined;
  process_query_response(builder: ProofBuilder, response: Uint8Array): void;
  get_unverified_proof(builder: ProofBuilder): Uint8Array;
  verify_byte_stream(stream: Uint8Array, name: string): string;
}

/** Opaque handle owned by the WASM module. */
export interface ProofBuilder {
  free(): void;
}

export const TYPE_TXT = 16;

/** Safety net: a proof for one name never needs this many queries. */
const MAX_QUERIES = 64;

export class ProofError extends Error {
  override name = 'ProofError';
}

/** Builds an unverified RFC 9102 proof for `name` (absolute or not) and record type `ty`. */
export async function buildProof(
  wasm: DnssecWasm,
  endpoint: string,
  name: string,
  ty: number,
  options: DohOptions = {}
): Promise<Uint8Array> {
  const fqdn = name.endsWith('.') ? name : `${name}.`;
  const builder = wasm.init_proof_builder(fqdn, ty);
  if (!builder) throw new ProofError(`"${fqdn}" is not a valid DNS name.`);
  let sent = 0;
  // Queries come back in batches; each answer may queue more (DS, DNSKEY up the chain).
  for (let query = wasm.get_next_query(builder); query; query = wasm.get_next_query(builder)) {
    if (++sent > MAX_QUERIES) throw new ProofError('Building the proof needed too many queries.');
    const answer = await dohQuery(endpoint, query, options);
    wasm.process_query_response(builder, answer);
  }
  try {
    return wasm.get_unverified_proof(builder);
  } catch (e) {
    throw new ProofError(`Could not build a proof: ${String(e)}`);
  }
}

/** A record dnssec-prover verified. Only TXT contents matter to satprobe. */
export interface VerifiedRecord {
  type: string;
  name: string;
  contents?: string;
  [key: string]: unknown;
}

export type Verdict =
  | {
      ok: true;
      /** Unix seconds: the proof is valid from/until (signature windows across the chain). */
      validFrom: number;
      expires: number;
      /** Lowest TTL across the chain: how long the result may be cached. */
      maxCacheTtl: number;
      records: VerifiedRecord[];
    }
  | { ok: false; error: string };

/** Verifies a proof and returns the records at `name`, following CNAME/DNAME. */
export function verifyProof(wasm: DnssecWasm, proof: Uint8Array, name: string): Verdict {
  const fqdn = name.endsWith('.') ? name : `${name}.`;
  let raw: unknown;
  try {
    raw = JSON.parse(wasm.verify_byte_stream(proof, fqdn));
  } catch {
    return { ok: false, error: 'dnssec-prover returned output that is not JSON.' };
  }
  const r = raw as Record<string, unknown>;
  if (typeof r.error === 'string') return { ok: false, error: r.error };
  if (
    typeof r.valid_from !== 'number' ||
    typeof r.expires !== 'number' ||
    typeof r.max_cache_ttl !== 'number' ||
    !Array.isArray(r.verified_rrs)
  ) {
    return { ok: false, error: 'dnssec-prover returned an unexpected result.' };
  }
  return {
    ok: true,
    validFrom: r.valid_from,
    expires: r.expires,
    maxCacheTtl: r.max_cache_ttl,
    records: r.verified_rrs as VerifiedRecord[]
  };
}

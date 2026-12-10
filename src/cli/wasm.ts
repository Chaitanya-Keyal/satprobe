/** Loads the dnssec-prover WASM next to this file (src/wasm in development, dist/wasm when installed). */
import { readFile } from 'node:fs/promises';
import init, * as wasm from '../wasm/dnssec_prover_wasm.js';
import type { DnssecWasm } from '../core/dnssec/prover.js';

let ready: Promise<DnssecWasm> | undefined;

export function loadWasm(): Promise<DnssecWasm> {
  ready ??= (async () => {
    const bytes = await readFile(new URL('../wasm/dnssec_prover_wasm_bg.wasm', import.meta.url));
    await init({ module_or_path: bytes });
    return wasm;
  })();
  return ready;
}

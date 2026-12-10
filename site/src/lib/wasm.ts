import init, * as prover from '../../../src/wasm/dnssec_prover_wasm.js';
import wasmUrl from '../../../src/wasm/dnssec_prover_wasm_bg.wasm?url';
import type { DnssecWasm } from './core.js';

let ready: Promise<DnssecWasm> | undefined;

/** Loads dnssec-prover once, on first use. */
export function loadWasm(): Promise<DnssecWasm> {
  ready ??= init({ module_or_path: wasmUrl }).then(() => prover as unknown as DnssecWasm);
  return ready;
}

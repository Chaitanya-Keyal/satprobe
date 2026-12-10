// Copies the WASM build into dist/ after `tsc`, so the published package can load it.
import { cp, access } from 'node:fs/promises';

const from = new URL('../src/wasm/', import.meta.url);
try {
  await access(new URL('dnssec_prover_wasm_bg.wasm', from));
} catch {
  console.error('src/wasm is empty. Run `bun run build:wasm` first.');
  process.exit(1);
}
await cp(from, new URL('../dist/wasm/', import.meta.url), { recursive: true });

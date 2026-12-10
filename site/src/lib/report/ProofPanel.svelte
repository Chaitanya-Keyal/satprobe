<script lang="ts">
  import { Download } from '@lucide/svelte';
  import { Button } from '$lib/components/ui/button/index.js';
  import CopyButton from './CopyButton.svelte';

  /** `name` is user@domain without the ₿, as the PSBT field carries it. */
  let { proof, name }: { proof: Uint8Array; name: string } = $props();

  const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  const b64 = (b: Uint8Array) => btoa(Array.from(b, (x) => String.fromCharCode(x)).join(''));

  const proofHex = $derived(hex(proof));
  const proofB64 = $derived(b64(proof));
  // PSBT_OUT_DNSSEC_PROOF (BIP 353): key type 0x35, no key data; value is the
  // length-prefixed name followed by the RFC 9102 proof.
  const psbtValue = $derived.by(() => {
    const n = new TextEncoder().encode(name);
    const v = new Uint8Array(1 + n.length + proof.length);
    v[0] = n.length;
    v.set(n, 1);
    v.set(proof, 1 + n.length);
    return hex(v);
  });

  function download() {
    const url = URL.createObjectURL(
      new Blob([proof.slice()], { type: 'application/octet-stream' })
    );
    const a = Object.assign(document.createElement('a'), {
      href: url,
      download: `${name.replace(/[^a-z0-9.@_-]/gi, '_')}.dnssec-proof`
    });
    a.click();
    URL.revokeObjectURL(url);
  }
</script>

<section class="mt-4 rounded-lg border bg-card p-4" aria-labelledby="proof-heading">
  <h3 id="proof-heading" class="text-sm font-medium">Proof</h3>
  <p class="mt-1 text-sm text-muted-foreground">
    The signed records a wallet needs to check this name offline, in RFC 9102 format ({proof.length}
    bytes).
  </p>
  <div class="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
    <Button variant="outline" onclick={download}><Download aria-hidden="true" />Download</Button>
    <span class="inline-flex items-center gap-1">
      Hex <CopyButton text={proofHex} label="Copy proof as hex" />
    </span>
    <span class="inline-flex items-center gap-1">
      Base64 <CopyButton text={proofB64} label="Copy proof as base64" />
    </span>
    <span class="inline-flex items-center gap-1">
      PSBT field (0x35) <CopyButton text={psbtValue} label="Copy PSBT field value as hex" />
    </span>
  </div>
</section>

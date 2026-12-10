<script lang="ts">
  import { ReceiptText, Zap, LoaderCircle } from '@lucide/svelte';
  import { Button } from '$lib/components/ui/button/index.js';
  import { Input } from '$lib/components/ui/input/index.js';
  import { Label } from '$lib/components/ui/label/index.js';
  import {
    fetchInvoice,
    fetchZapInvoice,
    lnaddrUrl,
    type Check,
    type PayRequest
  } from '../core.js';
  import CheckList from './CheckList.svelte';

  let {
    pay,
    user,
    domain,
    recipient
  }: { pay: PayRequest; user: string; domain: string; recipient?: string | undefined } = $props();

  const minSats = $derived((pay.minSendable + 999n) / 1000n);
  const maxSats = $derived(pay.maxSendable / 1000n);
  let amount = $state('');
  let busy = $state<'' | 'invoice' | 'zap'>('');
  let checks = $state<Check[]>([]);
  let error = $state('');

  const zapKey = $derived(recipient ?? pay.nostrPubkey);

  function amountMsat(): bigint | undefined {
    const raw = amount.trim() || String(minSats);
    if (!/^\d{1,12}$/.test(raw)) {
      error = 'Enter a whole number of sats.';
      return undefined;
    }
    error = '';
    return BigInt(raw) * 1000n;
  }

  async function run(kind: 'invoice' | 'zap') {
    const msat = amountMsat();
    if (msat === undefined) return;
    busy = kind;
    checks = [];
    try {
      const r =
        kind === 'invoice'
          ? await fetchInvoice(pay, msat)
          : await fetchZapInvoice(pay, msat, zapKey!, { lnurl: lnaddrUrl(user, domain) });
      checks = r.checks;
    } finally {
      busy = '';
    }
  }
</script>

<section class="mt-4 rounded-lg border bg-card p-4" aria-labelledby="invoice-heading">
  <h4 id="invoice-heading" class="text-sm font-medium">Fetch an invoice</h4>
  <p class="mt-1 text-sm text-muted-foreground">
    Asks the server for an invoice the way a wallet does before paying. Nothing is paid, but the
    invoice may show up as unpaid in the owner&rsquo;s wallet until it expires.
  </p>
  <div class="mt-3 flex flex-wrap items-end gap-2">
    <div class="grid gap-1">
      <Label for="invoice-amount" class="text-xs text-muted-foreground">
        Amount in sats ({minSats}&ndash;{maxSats})
      </Label>
      <Input
        id="invoice-amount"
        class="w-36 font-mono"
        inputmode="numeric"
        autocomplete="off"
        placeholder={String(minSats)}
        bind:value={amount}
        aria-invalid={error ? 'true' : undefined}
        aria-describedby={error ? 'invoice-error' : undefined}
      />
    </div>
    <Button variant="outline" disabled={busy !== ''} onclick={() => run('invoice')}>
      {#if busy === 'invoice'}<LoaderCircle
          class="animate-spin"
          aria-hidden="true"
        />{:else}<ReceiptText aria-hidden="true" />{/if}
      Fetch an invoice
    </Button>
    {#if pay.allowsNostr && zapKey}
      <Button variant="outline" disabled={busy !== ''} onclick={() => run('zap')}>
        {#if busy === 'zap'}<LoaderCircle class="animate-spin" aria-hidden="true" />{:else}<Zap
            aria-hidden="true"
          />{/if}
        Fetch a zap invoice
      </Button>
    {/if}
  </div>
  {#if error}<p id="invoice-error" class="mt-2 text-sm text-fail">{error}</p>{/if}
  {#if pay.allowsNostr && zapKey}
    <p class="mt-2 text-xs text-muted-foreground">
      A zap invoice request is signed with a Nostr key made for that one request and never stored.
      Nothing is posted to Nostr.
    </p>
  {/if}
  {#if checks.length}
    <div class="mt-2" aria-live="polite"><CheckList {checks} /></div>
  {/if}
</section>

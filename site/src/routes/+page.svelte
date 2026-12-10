<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { replaceState } from '$app/navigation';
  import {
    CircleCheck,
    TriangleAlert,
    CircleX,
    CircleMinus,
    LoaderCircle,
    ChevronRight,
    Search
  } from '@lucide/svelte';
  import { Button } from '$lib/components/ui/button/index.js';
  import { Input } from '$lib/components/ui/input/index.js';
  import {
    probe,
    parseName,
    nameChecks,
    decodeAny,
    DecodeError,
    type Check,
    type ParsedName,
    type ProbeResult,
    type Scheme,
    type SchemeStatus,
    type SchemeSummary
  } from '$lib/core.js';
  import { loadWasm } from '$lib/wasm.js';
  import { settings } from '$lib/settings.svelte.js';
  import Settings from '$lib/Settings.svelte';
  import CheckList from '$lib/report/CheckList.svelte';
  import RecordName from '$lib/report/RecordName.svelte';
  import InvoicePanel from '$lib/report/InvoicePanel.svelte';
  import ProofPanel from '$lib/report/ProofPanel.svelte';
  import { GROUP_HINT, GROUP_TITLE, STATUS_LABEL } from '$lib/report/labels.js';

  const SCHEMES: Scheme[] = ['bip353', 'lnaddr', 'nostr'];

  let input = $state('');
  let inputEl = $state<HTMLInputElement | null>(null);
  let inputError = $state('');

  /** What is on screen: a lookup, a decoded string, or nothing yet. */
  type View =
    | { kind: 'none' }
    | { kind: 'decode'; checks: Check[] }
    | {
        kind: 'lookup';
        name: ParsedName;
        resolver: string;
        rows: Record<Scheme, { summary?: SchemeSummary; checks: Check[] }>;
        result?: ProbeResult;
        error?: string;
      };
  let view = $state<View>({ kind: 'none' });
  let running = $state(false);
  /** The button stays off until the page's scripts run; a plain form submit would do nothing. */
  let ready = $state(false);
  let announce = $state('');
  let run = 0;

  /** Live preview of the DNS name, while typing. */
  const preview = $derived.by(() => {
    const raw = input.trim();
    if (!looksLikeName(raw)) return undefined;
    try {
      return parseName(raw);
    } catch {
      return undefined;
    }
  });

  function looksLikeName(s: string): boolean {
    return s.includes('@') && !/^(bitcoin|lightning):/i.test(s);
  }

  async function submit(event?: SubmitEvent) {
    event?.preventDefault();
    const raw = input.trim();
    if (!raw) {
      inputError = 'Enter a name like alice@example.com, or a string to decode.';
      inputEl?.focus();
      return;
    }
    inputError = '';

    if (!looksLikeName(raw)) {
      view = { kind: 'decode', checks: decodeAny(raw) };
      announce = 'Decoded.';
      return;
    }

    let name: ParsedName;
    try {
      name = parseName(raw);
    } catch (e) {
      inputError = e instanceof DecodeError ? e.message : 'That is not a name satprobe can read.';
      inputEl?.focus();
      return;
    }

    replaceState(`#${raw.replace(/^₿/, '')}`, {});
    const id = ++run;
    running = true;
    announce = `Checking ${raw}.`;
    view = {
      kind: 'lookup',
      name,
      resolver: settings.resolver,
      rows: { bip353: { checks: [] }, lnaddr: { checks: [] }, nostr: { checks: [] } }
    };
    const current = view;

    try {
      const wasm = await loadWasm();
      const result = await probe(raw, {
        wasm,
        resolver: settings.resolver,
        web: settings.web,
        inBrowser: true,
        onScheme: (summary, checks) => {
          if (id === run) current.rows[summary.scheme] = { summary, checks };
        }
      });
      if (id !== run) return;
      current.result = result;
      for (const s of result.report.summary) current.rows[s.scheme].summary = s;
      announce = result.report.summary
        .map((s) => `${GROUP_TITLE[s.scheme]}: ${STATUS_LABEL[s.status].toLowerCase()}`)
        .join('. ');
    } catch (e) {
      if (id !== run) return;
      current.error = e instanceof Error ? e.message : String(e);
      announce = current.error;
    } finally {
      if (id === run) running = false;
    }
  }

  onMount(() => {
    ready = true;
    const fromHash = decodeURIComponent(location.hash.slice(1));
    if (fromHash) {
      input = fromHash;
      void tick().then(() => submit());
    }
  });

  const STATUS_ICON = {
    works: CircleCheck,
    broken: TriangleAlert,
    missing: CircleX,
    'not-checked': CircleMinus
  };
  const STATUS_COLOR: Record<SchemeStatus, string> = {
    works: 'text-pass',
    broken: 'text-warn',
    missing: 'text-muted-foreground',
    'not-checked': 'text-muted-foreground'
  };
</script>

<svelte:head>
  <title>satprobe: check a Bitcoin payment name</title>
  <meta
    name="description"
    content="Check what a ₿user@domain name pays to, and why it fails if it does. Also checks the Lightning Address and Nostr name."
  />
</svelte:head>

<section class="pt-8 sm:pt-14">
  <h1 class="text-2xl font-semibold tracking-tight text-balance sm:text-3xl">
    Check a Bitcoin payment name
  </h1>
  <p class="mt-2 max-w-prose text-muted-foreground">
    See what <span class="font-mono text-foreground">₿user@domain</span> pays to, and which part is broken
    when it doesn&rsquo;t work. The Lightning Address and Nostr name at the same address are checked too.
  </p>

  <form class="mt-6" onsubmit={submit} novalidate>
    <label for="name" class="sr-only">Name or string to decode</label>
    <div class="flex gap-2">
      <Input
        id="name"
        bind:ref={inputEl}
        bind:value={input}
        class="h-11 flex-1 font-mono text-base"
        placeholder="alice@example.com"
        autocomplete="off"
        autocapitalize="off"
        spellcheck="false"
        enterkeyhint="search"
        aria-invalid={inputError ? 'true' : undefined}
        aria-describedby={inputError ? 'name-error' : 'name-hint'}
      />
      <Button type="submit" class="h-11 px-4" disabled={running || !ready}>
        {#if running}<LoaderCircle class="animate-spin" aria-hidden="true" />{:else}<Search
            aria-hidden="true"
          />{/if}
        Check
      </Button>
    </div>
    <div class="mt-2 min-h-5">
      {#if inputError}
        <p id="name-error" class="text-sm text-fail">{inputError}</p>
      {:else if preview}
        <div id="name-hint"><RecordName user={preview.user} domain={preview.domain} /></div>
      {:else}
        <p id="name-hint" class="text-sm text-muted-foreground">
          You can also paste an offer, invoice, Silent Payments address, bitcoin: link, LNURL or
          npub to decode it.
        </p>
      {/if}
    </div>
  </form>

  <Settings />
</section>

<p role="status" class="sr-only">{announce}</p>

{#if view.kind === 'decode'}
  <section class="mt-10" aria-labelledby="decoded-heading">
    <h2 id="decoded-heading" class="text-lg font-semibold">Decoded</h2>
    <CheckList checks={view.checks} />
  </section>
{:else if view.kind === 'lookup'}
  {@const v = view}
  <section class="mt-10" aria-labelledby="overview-heading">
    <h2 id="overview-heading" class="sr-only">Results</h2>
    {#if v.error}
      <p class="rounded-md border border-fail/40 px-4 py-3 text-sm">
        <span class="font-medium text-fail">The lookup stopped.</span>
        {v.error}
      </p>
    {/if}

    <div class="rounded-lg border bg-card">
      {#each SCHEMES as scheme, i (scheme)}
        {@const row = v.rows[scheme]}
        {@const status = row.summary?.status}
        <details
          class="group {i > 0 ? 'border-t' : ''}"
          open={status === 'broken' ? true : undefined}
        >
          <summary
            class="flex cursor-pointer list-none items-start gap-3 px-4 py-3.5 [&::-webkit-details-marker]:hidden"
          >
            <span class="pt-0.5">
              {#if status}
                {@const Icon = STATUS_ICON[status]}
                <Icon class="size-5 {STATUS_COLOR[status]}" aria-hidden="true" />
              {:else}
                <LoaderCircle
                  class="size-5 animate-spin text-muted-foreground"
                  aria-hidden="true"
                />
              {/if}
            </span>
            <span class="min-w-0 flex-1">
              <span class="flex flex-wrap items-baseline gap-x-2">
                <span class="font-medium">{GROUP_TITLE[scheme]}</span>
                <span class="text-sm {status ? STATUS_COLOR[status] : 'text-muted-foreground'}">
                  {STATUS_LABEL[status ?? 'checking']}
                </span>
              </span>
              <span class="mt-0.5 block text-sm text-muted-foreground">
                {row.summary?.firstFailure ?? GROUP_HINT[scheme]}
              </span>
            </span>
            {#if row.checks.length}
              <ChevronRight
                class="mt-1 size-4 shrink-0 text-muted-foreground transition-transform group-open:rotate-90"
                aria-hidden="true"
              />
            {/if}
          </summary>
          {#if row.checks.length}
            <div class="border-t px-4 pb-4">
              <CheckList checks={row.checks} />
              {#if scheme === 'bip353' && v.result?.proof && row.checks.some((c) => c.id === 'dnssec.verified' && c.level === 'pass')}
                <ProofPanel proof={v.result.proof} name="{v.name.user}@{v.name.domain}" />
              {/if}
              {#if scheme === 'lnaddr' && v.result?.lnaddr?.payRequest}
                <InvoicePanel
                  pay={v.result.lnaddr.payRequest}
                  user={v.name.user}
                  domain={v.name.domain}
                  recipient={v.result.nostr?.pubkey}
                />
              {/if}
            </div>
          {/if}
        </details>
      {/each}
    </div>

    <details class="group mt-4">
      <summary
        class="inline-flex cursor-pointer list-none items-center gap-1 text-sm text-muted-foreground hover:text-foreground [&::-webkit-details-marker]:hidden"
      >
        <ChevronRight class="size-4 transition-transform group-open:rotate-90" aria-hidden="true" />
        How the name was read
      </summary>
      <div class="mt-2">
        <RecordName user={v.name.user} domain={v.name.domain} />
        <CheckList checks={nameChecks(v.name)} />
        <p class="text-xs text-muted-foreground">
          Resolver: {v.result?.report.resolver ?? v.resolver}
        </p>
      </div>
    </details>
  </section>
{/if}

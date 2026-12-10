<script lang="ts">
  import { COMMANDS, FLAGS, EXIT_CODES } from '$lib/cli.js';
  import CopyButton from '$lib/report/CopyButton.svelte';

  const examples = [
    { cmd: 'npx satprobe alice@example.com', text: 'Check all three schemes' },
    { cmd: 'npx satprobe alice@example.com --no-web', text: 'DNS only' },
    { cmd: 'npx satprobe alice@example.com --json', text: 'The full report as JSON' },
    { cmd: 'npx satprobe alice@example.com --proof alice.proof', text: 'Save the DNSSEC proof' },
    {
      cmd: 'npx satprobe alice@example.com --fetch-invoice --amount 100',
      text: 'Ask for a 100 sat invoice'
    },
    { cmd: 'npx satprobe decode lno1…', text: 'Decode an offer' }
  ];
</script>

<svelte:head><title>Command line · satprobe</title></svelte:head>

<div class="max-w-prose pt-8 sm:pt-14">
  <h1 class="text-2xl font-semibold tracking-tight">Command line</h1>
  <p class="mt-2 text-muted-foreground">
    The same checks from a terminal, with the same requests. Needs Node.js 20.16 or later.
  </p>

  <div class="mt-6 flex items-center gap-2 rounded-lg border bg-card px-4 py-3">
    <code class="flex-1 font-mono text-sm">npx satprobe alice@example.com</code>
    <CopyButton text="npx satprobe alice@example.com" label="Copy command" />
  </div>

  <h2 class="mt-10 font-semibold">Examples</h2>
  <dl class="mt-3 grid gap-x-6 gap-y-3 text-sm">
    {#each examples as e (e.cmd)}
      <div>
        <dt class="text-muted-foreground">{e.text}</dt>
        <dd class="mt-0.5 font-mono">
          {#each e.cmd.split(' ') as word, i (i)}<span class="whitespace-nowrap">
              {word}
            </span>{' '}{/each}
        </dd>
      </div>
    {/each}
  </dl>

  <h2 class="mt-10 font-semibold">Commands</h2>
  <dl class="mt-3 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[13rem_1fr]">
    {#each COMMANDS as c (c.usage)}
      <dt class="font-mono">{c.usage}</dt>
      <dd class="mb-2 text-muted-foreground sm:mb-0">{c.text}</dd>
    {/each}
  </dl>

  <h2 class="mt-10 font-semibold">Options</h2>
  <dl class="mt-3 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[13rem_1fr]">
    {#each FLAGS as f (f.flag)}
      <dt class="font-mono">{f.flag}</dt>
      <dd class="mb-2 text-muted-foreground sm:mb-0">{f.text}</dd>
    {/each}
  </dl>

  <h2 class="mt-10 font-semibold">Exit codes</h2>
  <dl class="mt-3 grid grid-cols-[2rem_1fr] gap-x-4 gap-y-2 text-sm">
    {#each EXIT_CODES as e (e.code)}
      <dt class="font-mono">{e.code}</dt>
      <dd class="text-muted-foreground">{e.text}</dd>
    {/each}
  </dl>

  <h2 class="mt-10 font-semibold">JSON output</h2>
  <p class="mt-2 text-sm leading-relaxed">
    <code class="font-mono">--json</code> prints the same report this site shows: one entry per
    check with its id, level, message and details, plus a summary row for each scheme. Check ids are
    stable and each has a <a href="/docs" class="underline">docs page</a>.
  </p>
</div>

<script lang="ts">
  import { CHECK_DOCS, GLOSSARY } from '$lib/core.js';
  import { GROUP_TITLE } from '$lib/report/labels.js';

  const GROUPS: Array<{ title: string; prefixes: string[] }> = [
    { title: GROUP_TITLE.name, prefixes: ['name'] },
    { title: GROUP_TITLE.bip353, prefixes: ['txt', 'dnssec', 'ttl', 'uri', 'offer', 'sp'] },
    { title: GROUP_TITLE.lnaddr, prefixes: ['lnaddr', 'invoice', 'zap'] },
    { title: GROUP_TITLE.nostr, prefixes: ['nostr'] }
  ];
  const entries = Object.entries(CHECK_DOCS);
</script>

<svelte:head><title>Docs · satprobe</title></svelte:head>

<div class="pt-8 sm:pt-14">
  <h1 class="text-2xl font-semibold tracking-tight">Checks</h1>
  <p class="mt-2 max-w-prose text-muted-foreground">
    Every check satprobe runs, what it looks at and where the rule comes from.
  </p>

  {#each GROUPS as group (group.title)}
    <section class="mt-8" aria-labelledby="g-{group.prefixes[0]}">
      <h2 id="g-{group.prefixes[0]}" class="font-semibold">{group.title}</h2>
      <ul class="mt-2 divide-y rounded-lg border bg-card">
        {#each entries.filter( ([id]) => group.prefixes.includes(id.split('.')[0] ?? '') ) as [id, doc] (id)}
          <li>
            <a
              href="/docs/{id}"
              class="flex flex-wrap items-baseline justify-between gap-x-4 px-4 py-2.5 hover:bg-muted"
            >
              <span>{doc.title}</span>
              <span class="font-mono text-xs text-muted-foreground">{id}</span>
            </a>
          </li>
        {/each}
      </ul>
    </section>
  {/each}

  <section class="mt-10" aria-labelledby="glossary">
    <h2 id="glossary" class="font-semibold">Words used in reports</h2>
    <dl class="mt-2 grid gap-x-6 gap-y-2 text-[0.9375rem] sm:grid-cols-[10rem_1fr]">
      {#each Object.entries(GLOSSARY) as [term, meaning] (term)}
        <dt class="font-medium">{term}</dt>
        <dd class="text-muted-foreground">{meaning}</dd>
      {/each}
    </dl>
  </section>
</div>

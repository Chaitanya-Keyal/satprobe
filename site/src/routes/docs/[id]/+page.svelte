<script lang="ts">
  import { ExternalLink } from '@lucide/svelte';
  let { data } = $props();
</script>

<svelte:head><title>{data.doc.title} · satprobe</title></svelte:head>

<article class="max-w-prose pt-8 sm:pt-14">
  <a href="/docs" class="text-sm text-muted-foreground hover:text-foreground">All checks</a>
  <h1 class="mt-3 text-2xl font-semibold tracking-tight">{data.doc.title}</h1>
  <p class="mt-1 font-mono text-sm text-muted-foreground">{data.id}</p>
  {#each data.doc.body as para, i (i)}
    <p class="mt-4 text-[0.9375rem] leading-relaxed">{para}</p>
  {/each}
  {#if data.doc.source}
    <p class="mt-6 text-sm">
      <a href={data.doc.source.url} class="inline-flex items-center gap-1 underline">
        {data.doc.source.label}<ExternalLink class="size-3.5" aria-hidden="true" />
      </a>
    </p>
  {/if}
</article>

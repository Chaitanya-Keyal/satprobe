<script lang="ts">
  import CopyButton from './CopyButton.svelte';

  /** Long values are cut in the middle visually; the full text stays in the page for copy and find. */
  let { value, label }: { value: string; label: string } = $props();

  const TAIL = 10;
  const long = $derived(value.length > 28);
</script>

<span class="flex min-w-0 items-center gap-1">
  {#if long}
    <span class="flex min-w-0 font-mono text-[0.8125rem]" title={value}>
      <span class="truncate">{value.slice(0, -TAIL)}</span><span class="shrink-0">
        {value.slice(-TAIL)}
      </span>
    </span>
    <CopyButton text={value} label="Copy {label}" />
  {:else}
    <span class="font-mono text-[0.8125rem] break-all">{value}</span>
  {/if}
</span>

<script lang="ts">
  import { BookOpen } from '@lucide/svelte';
  import { CHECK_DOCS, type Check } from '../core.js';
  import LevelIcon from './LevelIcon.svelte';
  import LongValue from './LongValue.svelte';

  let { checks }: { checks: Check[] } = $props();
</script>

<ul class="divide-y divide-border">
  {#each checks as check, i (i)}
    <li class="grid grid-cols-[1rem_1fr] gap-x-3 py-3">
      <span class="pt-0.5"><LevelIcon level={check.level} /></span>
      <div class="min-w-0">
        <p class="text-[0.9375rem] leading-snug">{check.message}</p>
        {#if check.details?.length}
          <dl
            class="mt-2 grid grid-cols-1 gap-x-4 gap-y-1 text-sm sm:grid-cols-[minmax(7rem,auto)_1fr]"
          >
            {#each check.details as d, j (j)}
              <dt class="text-muted-foreground">{d.label}</dt>
              <dd class="mb-1 min-w-0 sm:mb-0">
                {#if d.mono}
                  <LongValue value={d.value} label={d.label} />
                {:else}
                  <span class="break-words">{d.value}</span>
                {/if}
              </dd>
            {/each}
          </dl>
        {/if}
        {#if check.fix}
          <p class="mt-2 rounded-md bg-muted px-3 py-2 text-sm">
            <span class="font-medium">Fix:</span>
            {check.fix}
          </p>
        {/if}
        {#if CHECK_DOCS[check.id]}
          <a
            href="/docs/{check.id}"
            class="mt-1.5 inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
          >
            <BookOpen class="size-3" aria-hidden="true" />
            <span class="font-mono">{check.id}</span>
          </a>
        {/if}
      </div>
    </li>
  {/each}
</ul>

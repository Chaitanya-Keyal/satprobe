<script lang="ts">
  import { CircleCheck, TriangleAlert, CircleX, Info, CircleMinus } from '@lucide/svelte';
  import type { Level } from '../core.js';
  import { LEVEL_LABEL } from './labels.js';

  let { level }: { level: Level } = $props();

  const ICON = {
    pass: CircleCheck,
    warn: TriangleAlert,
    fail: CircleX,
    info: Info,
    skip: CircleMinus
  };
  const COLOR = {
    pass: 'text-pass',
    warn: 'text-warn',
    fail: 'text-fail',
    info: 'text-info',
    skip: 'text-skip'
  };
  const Icon = $derived(ICON[level]);
</script>

<span class="inline-flex shrink-0 items-center {COLOR[level]}">
  <Icon class="size-4" aria-hidden="true" />
  <span class="sr-only">{LEVEL_LABEL[level]}:</span>
</span>

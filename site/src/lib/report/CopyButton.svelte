<script lang="ts">
  import { Copy, Check } from '@lucide/svelte';

  /** `label` names what is copied, e.g. "Copy offer". */
  let { text, label }: { text: string; label: string } = $props();

  let status = $state<'idle' | 'copied' | 'failed'>('idle');
  let message = $state('');
  let timer: ReturnType<typeof setTimeout> | undefined;
  let last = '';

  async function copy() {
    let ok = true;
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      ok = false;
    }
    clearTimeout(timer);
    status = ok ? 'copied' : 'failed';
    let next = ok ? 'Copied' : 'Copy failed';
    // VoiceOver skips a message identical to the previous one.
    if (next === last) next += ' ';
    last = next;
    message = '';
    requestAnimationFrame(() => (message = next));
    timer = setTimeout(() => {
      status = 'idle';
      message = '';
    }, 2000);
  }
</script>

<span class="relative inline-flex">
  <button
    type="button"
    class="inline-flex min-h-7 min-w-7 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground"
    aria-label={label}
    onclick={copy}
  >
    {#if status === 'copied'}
      <Check class="size-3.5 text-pass" aria-hidden="true" />
    {:else}
      <Copy class="size-3.5" aria-hidden="true" />
    {/if}
  </button>
  <span
    role="status"
    class="pointer-events-none absolute end-0 bottom-full mb-1 rounded bg-popover px-1.5 py-0.5 text-xs whitespace-nowrap text-popover-foreground transition-opacity {message
      ? 'opacity-100'
      : 'opacity-0'}"
  >
    {message}
  </span>
</span>

<script lang="ts">
  import { ChevronRight } from '@lucide/svelte';
  import * as RadioGroup from '$lib/components/ui/radio-group/index.js';
  import { Switch } from '$lib/components/ui/switch/index.js';
  import { Label } from '$lib/components/ui/label/index.js';
  import { Input } from '$lib/components/ui/input/index.js';
  import { resolverUrl } from '$lib/core.js';
  import { settings, saveSettings } from '$lib/settings.svelte.js';

  const presets = ['google', 'cloudflare'];
  let choice = $state(presets.includes(settings.resolver) ? settings.resolver : 'custom');
  let custom = $state(presets.includes(settings.resolver) ? '' : settings.resolver);
  let customError = $state('');

  function apply() {
    if (choice !== 'custom') {
      settings.resolver = choice;
      customError = '';
      saveSettings();
      return;
    }
    try {
      resolverUrl(custom.trim());
      settings.resolver = custom.trim();
      customError = '';
      saveSettings();
    } catch (e) {
      customError = e instanceof Error ? e.message : 'Enter an https URL.';
    }
  }
</script>

<details class="group mt-4">
  <summary
    class="inline-flex cursor-pointer list-none items-center gap-1 text-sm text-muted-foreground hover:text-foreground [&::-webkit-details-marker]:hidden"
  >
    <ChevronRight class="size-4 transition-transform group-open:rotate-90" aria-hidden="true" />
    Settings
  </summary>
  <div class="mt-3 grid gap-5 rounded-lg border bg-card p-4 text-sm">
    <fieldset>
      <legend class="font-medium">DNS resolver</legend>
      <p class="mt-1 text-muted-foreground">
        Sees the names you look up. It can&rsquo;t change the result, because the signatures are
        checked in your browser.
      </p>
      <RadioGroup.Root bind:value={choice} onValueChange={apply} class="mt-3 grid gap-2.5">
        <div class="flex items-center gap-2">
          <RadioGroup.Item value="google" id="r-google" />
          <Label for="r-google" class="font-normal">Google</Label>
        </div>
        <div class="flex items-center gap-2">
          <RadioGroup.Item value="cloudflare" id="r-cloudflare" />
          <Label for="r-cloudflare" class="font-normal">Cloudflare</Label>
        </div>
        <div class="flex items-center gap-2">
          <RadioGroup.Item value="custom" id="r-custom" />
          <Label for="r-custom" class="font-normal">Another DNS-over-HTTPS URL</Label>
        </div>
      </RadioGroup.Root>
      {#if choice === 'custom'}
        <Input
          class="mt-2 font-mono"
          type="url"
          placeholder="https://dns.example/dns-query"
          aria-label="DNS-over-HTTPS URL"
          bind:value={custom}
          onchange={apply}
          aria-invalid={customError ? 'true' : undefined}
          aria-describedby={customError ? 'custom-error' : undefined}
        />
        {#if customError}<p id="custom-error" class="mt-1 text-fail">{customError}</p>{/if}
      {/if}
    </fieldset>

    <div class="flex items-start justify-between gap-4">
      <div>
        <Label for="web-checks" class="font-medium">Lightning Address and Nostr checks</Label>
        <p class="mt-1 text-muted-foreground">
          These contact the domain&rsquo;s web server, which sees your IP address. Turn off to check
          DNS only.
        </p>
      </div>
      <Switch id="web-checks" bind:checked={settings.web} onCheckedChange={saveSettings} />
    </div>

    <p class="text-xs text-muted-foreground">
      Settings are kept in this browser only. <a href="/privacy" class="underline">Privacy</a>
    </p>
  </div>
</details>

<script lang="ts">
  import { Button } from '$lib/components/ui/button/index.js';
  import { clearSettings, hasStoredSettings } from '$lib/settings.svelte.js';
  import { onMount } from 'svelte';

  let stored = $state(false);
  let cleared = $state('');
  onMount(() => (stored = hasStoredSettings()));

  function clear() {
    clearSettings();
    stored = false;
    cleared = 'Settings cleared.';
  }
</script>

<svelte:head><title>Privacy · satprobe</title></svelte:head>

<article
  class="max-w-prose pt-8 sm:pt-14 [&_h2]:mt-8 [&_h2]:font-semibold [&_p]:mt-2 [&_p]:text-[0.9375rem] [&_p]:leading-relaxed [&_a]:underline"
>
  <h1 class="text-2xl font-semibold tracking-tight">Privacy</h1>
  <p class="text-muted-foreground">What satprobe sends, and who can see it.</p>

  <h2>No server</h2>
  <p>
    satprobe has no server of its own, no accounts, no analytics and no cookies. Every check runs in
    your browser. GitHub Pages hosts the files and sees the usual details of any page visit, such as
    your IP address and browser. It never sees the name you check: in a link like
    <span class="font-mono break-all">satprobe.okaybro.dev/#alice@example.com</span>, browsers keep
    everything after the <span class="font-mono">#</span> to themselves.
  </p>

  <h2>Your DNS resolver</h2>
  <p>
    The BIP 353 check asks a DNS resolver for the records, over HTTPS. The resolver sees each name
    you look up and your IP address. Google is the default (<a
      href="https://developers.google.com/speed/public-dns/privacy"
    >
      Google Public DNS privacy
    </a>); you can switch to Cloudflare (<a
      href="https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/"
    >
      Cloudflare 1.1.1.1 privacy
    </a>) or your own resolver in the settings on the main page. The resolver can&rsquo;t change the
    result, because satprobe checks the signatures itself.
  </p>

  <h2>The domain you check</h2>
  <p>
    The Lightning Address and Nostr checks contact the web server of the domain you check, which
    sees your IP address, the same as when you visit that site or pay the address. You can turn
    these checks off in the settings.
  </p>

  <h2>Fetching an invoice</h2>
  <p>
    Only happens when you press the button. It creates an unpaid invoice in the owner&rsquo;s
    wallet, which then expires. A zap invoice request is signed with a Nostr key made for that one
    request; the key is never stored and nothing is posted to Nostr.
  </p>

  <h2>Storage</h2>
  <p>
    Only your settings (resolver and web checks), in this browser&rsquo;s local storage, and only
    when they differ from the defaults.
  </p>
  <div class="mt-3 flex items-center gap-3">
    <Button variant="outline" onclick={clear} disabled={!stored}>Clear settings</Button>
    <span role="status" class="text-sm text-muted-foreground">
      {cleared || (stored ? '' : 'Nothing is stored.')}
    </span>
  </div>

  <h2>The command-line tool</h2>
  <p>The CLI sends the same requests as this site, and nothing else.</p>
</article>

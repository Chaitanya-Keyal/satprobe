<script lang="ts">
  /** The DNS name BIP 353 looks up, split into its labels so each part is easy to compare. */
  let { user, domain }: { user: string; domain: string } = $props();
</script>

<!-- <wbr> lets narrow screens wrap at the dots instead of inside a label. -->
<p class="font-mono text-sm break-normal text-muted-foreground">
  <span class="sr-only">Looks up </span><span class="text-foreground">{user}</span><wbr
  />.user<wbr />._bitcoin-payment<wbr /><span class="text-foreground">.{domain}</span>
</p>

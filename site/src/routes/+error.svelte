<script lang="ts">
  import { page } from '$app/state';
</script>

<svelte:head>
  <title>{page.status === 404 ? 'Page not found' : 'Error'} · satprobe</title>
</svelte:head>

<div class="pt-14">
  <h1 class="text-2xl font-semibold">
    {page.status === 404 ? 'Page not found' : 'Something broke'}
  </h1>
  <p class="mt-2 text-muted-foreground">{page.error?.message}</p>
  <p class="mt-4"><a href="/" class="underline">Back to the lookup</a></p>
</div>

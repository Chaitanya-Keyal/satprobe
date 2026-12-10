<script lang="ts">
  import '../app.css';
  import { page } from '$app/state';

  let { children } = $props();

  const nav = [
    { href: '/docs', label: 'Docs' },
    { href: '/privacy', label: 'Privacy' }
  ];
</script>

<div class="mx-auto flex min-h-dvh max-w-3xl flex-col px-4 sm:px-6">
  <a
    href="#main"
    class="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:rounded focus:bg-card focus:px-3 focus:py-2"
  >
    Skip to content
  </a>
  <header class="flex items-center justify-between py-5">
    <a href="/" class="text-[1.0625rem] font-semibold tracking-tight">satprobe</a>
    <nav aria-label="Site">
      <ul class="flex items-center gap-5 text-sm text-muted-foreground">
        {#each nav as item (item.href)}
          <li>
            <a
              href={item.href}
              class="hover:text-foreground aria-[current=page]:text-foreground"
              aria-current={page.url.pathname.startsWith(item.href) ? 'page' : undefined}
            >
              {item.label}
            </a>
          </li>
        {/each}
        <li>
          <a href="https://github.com/Chaitanya-Keyal/satprobe" class="hover:text-foreground">
            Source
          </a>
        </li>
      </ul>
    </nav>
  </header>

  <main id="main" class="flex-1 pb-16">
    {@render children()}
  </main>

  <footer class="border-t py-6 text-xs text-muted-foreground">
    Runs in your browser. No accounts, no tracking. MIT licensed.
  </footer>
</div>

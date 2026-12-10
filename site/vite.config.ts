import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [tailwindcss(), sveltekit()],
  // The core library and the WASM live one level up, outside the site folder.
  server: { fs: { allow: ['..'] } },
  build: { target: 'es2022' }
});

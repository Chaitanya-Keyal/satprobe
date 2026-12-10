/** @type {import("prettier").Config} */
const config = {
  // Two spaces: GitHub renders a tab eight columns wide.
  useTabs: false,
  tabWidth: 2,
  singleQuote: true,
  trailingComma: 'none',
  printWidth: 100,
  plugins: ['prettier-plugin-svelte'],
  overrides: [{ files: '*.svelte', options: { parser: 'svelte' } }]
};

export default config;

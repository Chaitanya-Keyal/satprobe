# satprobe

Check everything at an address like `alice@example.com`: the Bitcoin payment name (BIP 353), the Lightning Address and the Nostr name. See what each one points to and, when something fails, why and how to fix it.

> Not released yet. The design is in [docs/SPEC.md](docs/SPEC.md).

- **BIP 353:** looks up the DNS record, verifies the DNSSEC signatures on your machine with [dnssec-prover](https://git.bitcoin.ninja/index.cgi?p=dnssec-prover), and decodes the BOLT12 offer, Silent Payments address and on-chain address. When a name fails, it names the broken step: for example a missing DS record at the registrar, with the exact DS value to add.
- **Lightning Address:** checks the `/.well-known/lnurlp` endpoint, and can fetch an invoice (never paid) to confirm it commits to the right description.
- **Nostr (NIP-05):** checks the `/.well-known/nostr.json` entry and the zap setup.

There is no server. The website runs every check in your browser; the CLI sends the same requests from your machine.

## Use

```sh
npx satprobe alice@example.com                 # all three checks
npx satprobe alice@example.com --no-web        # DNS only
npx satprobe alice@example.com --json          # the full report as JSON
npx satprobe alice@example.com --proof a.bin   # save the DNSSEC proof (RFC 9102)
npx satprobe alice@example.com --fetch-invoice --amount 100
npx satprobe decode lno1...                    # offers, invoices, sp1..., bitcoin: links, LNURL, npub
```

Exit codes: 0 passed, 1 failed (or warned, with `--strict`), 2 bad arguments, 3 network error.

Every check has a page explaining it: https://satprobe.okaybro.dev/docs.

The website is at https://satprobe.okaybro.dev.

## Develop

Needs [Bun](https://bun.sh) and, for the DNSSEC verifier, Rust with the WASM target:

```sh
rustup target add wasm32-unknown-unknown
bun install
bun run build:wasm   # builds dnssec-prover from a pinned release into src/wasm/
bun run test

cd site && bun install && bun run dev   # the website
```

Run test files one at a time (`bun test test/bolt12.test.ts`) if memory is tight.

## License

MIT. See [THIRD_PARTY.md](THIRD_PARTY.md) for the software satprobe builds on.

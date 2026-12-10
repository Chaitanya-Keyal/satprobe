# satprobe: spec

Check everything that lives at an address like `alice@example.com`: the Bitcoin payment name (BIP 353), the Lightning Address and the Nostr name. You see exactly what each one points to and, when something fails, why and how to fix it.

You paste a name. satprobe:

- resolves the BIP 353 record and checks its DNSSEC signatures on your machine;
- decodes what the record points to: the BOLT12 offer, the Silent Payments address and any on-chain address;
- if you turn it on, also checks the domain's Lightning Address and Nostr setup.

The result is one report. Each check passes, warns or fails, and says why.

Other tools (satsto.me, bip353-rs, the resolvers built into wallets) only say "works" or "failed". satprobe also shows what's inside a working name, and for a broken one it names the exact step that broke. That makes it useful to people paying a name and just as useful to people publishing one.

## Words used here

- **BIP 353:** payment names like `₿alice@example.com`. They are stored as a DNS TXT record at `alice.user._bitcoin-payment.example.com`, and the record holds a `bitcoin:` URI.
- **Lightning Address:** the older `alice@example.com` scheme. Your wallet asks the domain's web server for a fresh invoice. It is defined in LUD-16 (the LNURL specs are numbered documents called "LUDs").
- **NIP-05:** Nostr's version of `alice@example.com`. The domain's web server says which Nostr public key the name belongs to.
- **Zaps (NIP-57):** Lightning payments sent from Nostr apps through a Lightning Address. After you pay, the server publishes a signed receipt to Nostr.
- **DNSSEC:** signatures on DNS records. They prove a record came from the domain owner and wasn't swapped on the way to you. BIP 353 requires them. The chain of trust runs root → `.com` → `example.com` → the record.
- **DS record:** the link in that chain held by the parent zone, for example `.com` vouching for `example.com`'s key. Your registrar publishes it. A missing or outdated DS is the most common reason a name fails.
- **RRSIG:** the signature on a set of records. It has a start and an end date.
- **TTL:** how long resolvers and wallets may cache a record before they must look it up again.
- **DoH (DNS over HTTPS):** asking a DNS server a question through an ordinary HTTPS request. It is the only way a web page can look up DNS records. Google, Cloudflare and others offer it publicly.
- **Proof (RFC 9102):** every record and signature from the root down to your record, bundled together so anyone can check the name offline, for example a hardware wallet.
- **BOLT12 offer (`lno1…`):** a reusable Lightning "pay me" code. It doesn't expire after one use the way an invoice does.
- **BOLT11 invoice (`lnbc…`):** a one-time Lightning payment request.
- **Silent Payments address (`sp1…`, BIP 352):** a fixed on-chain address that the receiver's wallet makes from the receiver's two public keys. Each payer's wallet turns it into a fresh one-time on-chain address, so payments can't be linked together.
- **Punycode:** how domain names with non-English letters are stored in DNS, for example `münchen.de` becomes `xn--mnchen-3ya.de`.
- **Lookalike (homograph) characters:** letters from other alphabets that look the same as English ones, such as a Cyrillic `а` next to a Latin `a`. They can make a fake name look like a known one.

## 1. Surfaces

The website, the CLI and the library share one core, so a check gives the same result everywhere.

- **Web:** a static site hosted on GitHub Pages at `satprobe.okaybro.dev`. All lookups and checks run in your browser. GitHub only serves the page files.
- **CLI:** the npm package `satprobe`, run as `npx satprobe ₿user@domain`. It needs Node ≥ 20 and also runs on Bun. It has stable exit codes, so it works in cron and CI.
- **Library:** the same package exports `probe(name, options) → Report`, for wallets and services that want these checks built in.

## 2. Input

Accepted:

- `₿user@domain` or `user@domain`;
- a `bitcoin:` URI, BOLT12 offer, BOLT11 invoice, SP address, `lnurl1…` or `npub1…`, which are decoded only, not looked up.

How names are handled:

- A leading `₿` is dropped.
- The name needs exactly one `@`, a user part and a domain.
- Non-English letters are allowed, but they are made obvious:
  - The report shows the name as typed next to the form DNS actually uses (punycode).
  - Every non-English character is highlighted with its alphabet ("Cyrillic а").
  - Mixing alphabets inside one label raises a warning.
  - BIP 353 asks wallets to avoid such names, so the report says that too.
- The DNS name that gets looked up (`user.user._bitcoin-payment.domain`) is shown.
- **Shareable links:** `satprobe.okaybro.dev/#user@domain`. Browsers don't send the part after `#` when they load a page, so GitHub never sees or logs which name you looked up.

## 3. Checks

Each check has:

- an id, used in the JSON output and as a link to its docs;
- a level: pass, info, warn, fail or skip;
- a one-line message;
- details;
- a **how to fix** line, but only when we can say exactly what to change.

### Example fixes

- **Missing DS:** `example.com` is signed, but `.com` has no DS for it. If you enabled DNSSEC in the last day or two, wait. Otherwise add this DS at your registrar: `2371 13 2 9F1C…E04A`. satprobe works this value out from your domain's current key.
- **Outdated DS:** the DS at `.com` (key 40112) doesn't match any key `example.com` uses now. Replace it with `2371 13 2 9F1C…E04A`.
- **Wrong name:** your record is at `alice._bitcoin-payment.example.com`. It must be at `alice.user._bitcoin-payment.example.com`.
- **Two records:** two `bitcoin:` records exist at this name. Delete one; both are shown.
- **Stray quotes:** the record value starts and ends with `"`. Remove the quotes.
- **TTL too long for the offer:** your offer expires on 2027-01-05, but wallets may cache the record for 7 days. Lower the TTL below 2 days, or use an offer without an expiry.
- **Expired signature:** the signature on your record ended on 2026-12-01. Your DNS host's signing has stopped; contact them, or turn DNSSEC off and on again.

When we can't say exactly what to change, the check just says what's wrong.

### 3.1 Name (`name.*`)

- `name.parse`: the input is well formed.
- `name.scripts`: lists any non-English characters and warns about mixed alphabets.
- `name.lnaddr-charset`: info. Whether this user part would also work as a Lightning Address, which allows fewer characters (`a-z 0-9 - _ . +`).

### 3.2 The TXT record (`txt.*`)

- `txt.present`: a TXT record starting with `bitcoin:` exists at the right name. If it doesn't, satprobe checks the common wrong names (`user._bitcoin-payment.domain`, `_bitcoin-payment.domain`, `user.domain`) and says which one it found.
- `txt.single`: there is exactly one `bitcoin:` record. More than one makes the name invalid. Other TXT records at that name are listed as ignored.
- `txt.strings`: DNS stores long text in pieces of up to 255 bytes. Each piece is shown with its length, then the joined value.
- `txt.hygiene`: catches pasted quotes, stray spaces or line breaks, and a second `bitcoin:` partway through the value (two records pasted into one).

### 3.3 Signatures (`dnssec.*`)

**The verdict** comes from dnssec-prover, the Rust library by BIP 353's author, compiled to WASM and run on your machine. It fetches every record from the root down over DoH, builds a proof and checks it. satprobe never relies on a DNS server's own "verified" flag, because BIP 353 forbids that.

**The explanation.** dnssec-prover only answers valid, invalid or unsupported algorithm. To explain _why_ a name failed, satprobe also fetches the raw records. It asks the DNS server to return them even when they don't verify, then walks the chain one step at a time and reports the first broken link:

- `dnssec.zone-signed`: the domain has DNSSEC keys and the record is signed.
- `dnssec.ds-present`: the parent zone has a DS for the domain.
- `dnssec.ds-matches`: the DS matches one of the domain's current keys.
- `dnssec.algorithms`: no SHA-1 signatures and no RSA keys under 1024 bits, both banned by BIP 353.
- `dnssec.rrsig-window`: every signature is between its start and end date. If the dates are only off by about as much as your computer's clock is wrong, it says to check your clock.
- `dnssec.cname-chain`: if the name redirects through CNAME or DNAME records, every hop and the final target are signed. The hops are listed.
- `dnssec.wildcard`: info. The record came from a catch-all `*` entry.
- `dnssec.verified`: dnssec-prover's verdict. Only this check can say the name is safe to pay.

If the walk finds nothing wrong but dnssec-prover still says invalid, the report says exactly that and offers the proof for a bug report. It doesn't guess.

### 3.4 Caching (`ttl.*`)

- `ttl.chain`: how long the name may be cached. That's the shortest TTL anywhere in the chain.
- `ttl.long`: warns when that's over a day, because mistakes take long to fix and on-chain addresses can't be rotated quickly.

### 3.5 The URI (`uri.*`)

- `uri.parse`: the address part (may be empty) and each parameter.
- `uri.known-method`: at least one method wallets know: an offer (`lno`), an SP address (`sp`), an on-chain address or a `lightning` invoice.
- `uri.req-params`: an unknown parameter starting with `req-` means wallets must refuse the URI, so this fails.
- `uri.onchain`: the on-chain address decodes and is on mainnet. It warns that a fixed address in DNS gets reused for every payment, and suggests an offer or SP address instead.
- `uri.lightning-bolt11`: a BOLT11 invoice in a fixed record expires and can only be paid once, so this warns.
- `uri.network`: every method is on the same network.

### 3.6 The offer (`offer.*`)

- `offer.decode`: the decoded fields:
  - description, issuer, and amount (or "any amount") with its currency;
  - expiry, chains and quantity limit;
  - the node id, or the blinded paths it routes through (entry node and hop count);
  - features.
- `offer.valid`: no unknown required fields, a description if there's an amount, and either a node id or at least one path.
- `offer.chain`: the offer is for mainnet.
- `offer.expiry-vs-ttl`: the offer doesn't expire while wallets may still have the record cached (3.4). BIP 353 requires this.
- `offer.currency`: info, when the amount is in a fiat currency.

### 3.7 Silent Payments (`sp.*`)

- `sp.decode`: the address decodes as bech32m, is version 0, and both its keys (scan and spend) are valid secp256k1 points.

### 3.8 Lightning Address (`lnaddr.*`)

Part of the web checks (3.10).

- `lnaddr.reachable`: `https://domain/.well-known/lnurlp/user` answers. A browser can't tell a missing CORS header from a server that's down, so the site says "unreachable or blocking browsers" and points to the CLI, which can tell them apart. CORS is the header that lets web wallets talk to the server; LUD-01 requires it.
- `lnaddr.cors`: the CORS header is present. CLI only.
- `lnaddr.shape`: the reply has a payRequest tag, an https callback, a minimum and maximum amount where the minimum isn't above the maximum, and a description.
- `lnaddr.identifier`: the description names this address, as LUD-16 requires.
- `lnaddr.extras`: info. Comments (LUD-12) and payer details (LUD-18).
- `lnaddr.zaps`: whether zaps are supported (`allowsNostr`), and that the server's zap signing key (`nostrPubkey`) is a valid Nostr key.

### 3.9 Nostr (`nostr.*`)

Part of the web checks (3.10).

- `nostr.reachable`: `https://domain/.well-known/nostr.json?name=user` answers, with the CORS header NIP-05 requires (the CLI checks the header itself).
- `nostr.shape`: the reply maps the name to a 64-character hex public key, shown as an `npub`.
- `nostr.relays`: info. The relays listed for that key, if any.

### 3.10 Web checks

BIP 353 only needs DNS. The Lightning Address and Nostr checks contact the domain's own web server, which then sees your IP address. That's the same thing that happens whenever you visit the domain or pay a Lightning Address, so these checks run by default. The privacy page explains this (§10), and a setting in the UI (or `--no-web` in the CLI) turns them off.

### 3.11 Overview

The report starts with one row per scheme at the address: BIP 353, Lightning Address and Nostr.

- Each row has an icon and a short status:
  - **works:** a check icon;
  - **set up but broken:** a warning icon, plus the first failing check;
  - **not set up:** a cross icon. This means the record or endpoint doesn't exist at all.
- A row expands into that scheme's full checks.
- With web checks off, the Lightning Address and Nostr rows say "not checked" instead of showing a cross.

## 4. Fetch an invoice

This isn't a check. It's a button shown with the Lightning Address results, plus a `--fetch-invoice` flag in the CLI. Nothing is ever paid; the invoice just expires. The button says it may show up as unpaid in the owner's wallet.

- **Fetch an invoice:** asks the server for an invoice for an amount you pick (the minimum by default), then shows it decoded:
  - network, amount, creation time, expiry;
  - payment hash;
  - the node that would be paid;
  - whether its description hash matches the Lightning Address description. LUD-06 dropped this rule in 2023, but older wallets still refuse invoices that miss it, so a mismatch is a warning. This is often broken on self-hosted setups.
- **Fetch a zap invoice** (only when zaps are supported): sends a zap request signed with a throwaway Nostr key made for this one request, and shows whether the invoice commits to that zap request, as NIP-57 requires. Receipts can't be tested, because they only exist after a payment.

## 5. Proof export

Once `dnssec.verified` passes, you can download the proof:

- as an RFC 9102 file, hex or base64;
- as the PSBT field (`PSBT_OUT_DNSSEC_PROOF`, 0x35), so a hardware wallet such as SeedSigner can check the name offline;
- as a QR code, when it fits in one.

## 6. CLI

```
satprobe <name>                 look up and check a name
  --no-web                      skip the Lightning Address and Nostr checks (DNS only)
  --fetch-invoice [sats]        fetch (never pay) an invoice
  --fetch-zap-invoice [sats]    fetch (never pay) a zap invoice
  --resolver google|cloudflare|<https url>   where DNS questions go (default: google)
  --json                        machine-readable report
  --proof <file>                save the proof
  --strict                      warnings count as failures
satprobe decode <lno…|lnbc…|sp1…|bitcoin:…|lnurl…|npub…>
```

Exit codes:

- `0`: everything passed.
- `1`: something failed, or warned under `--strict`.
- `2`: bad arguments.
- `3`: the network failed before any verdict.

Output is a checklist with coloured pass/warn/fail labels on a terminal, and plain text otherwise or when `NO_COLOR` is set.

## 7. Resolvers

Google by default. You can pick Cloudflare or any DoH URL in the site's settings, or with `--resolver`.

The resolver never changes what counts as valid, because the proof is always checked on your machine. It only changes who sees the names you look up, and the report shows which resolver was used.

## 8. Architecture

```
src/core/      plain TypeScript with no browser- or Node-specific APIs (fetch and WASM are passed in)
  dns/         DNS message reading and writing, DoH client, the step-by-step signature walk
  dnssec/      dnssec-prover WASM wrapper (verdict + proof)
  encoding/    bech32/bech32m, base58check, TLV, BOLT11, BOLT12, SP, bitcoin: URIs, npub
  web/         Lightning Address, NIP-05, invoice and zap invoice fetching
  checks/      one module per check group
  probe.ts     runs everything and builds the Report
src/cli/       arguments, terminal output, exit codes
site/          SvelteKit (Svelte 5), built as a static site
vendor/dnssec-prover/   pinned release tag + build script for the WASM
```

**Site stack:**

- SvelteKit is the framework only; it ships no UI components.
- The components come from **shadcn-svelte**, which copies polished, accessible components into the repo. They are built on bits-ui, which handles keyboard use and screen readers. Styling is Tailwind.
- Icons come from **Lucide**.
- All of this is compiled into the site at build time; nothing loads from a CDN.

**Dependencies:**

- Keep them few, because everything from DNS or the web is attacker-controlled and npm has had worm attacks recently.
- At runtime the core uses only `@noble/curves` and `@noble/hashes`. Both are audited, have no dependencies of their own, and are pinned to exact versions.
- The DNS, bech32, base58, TLV, BOLT11 and BOLT12 code is written here and tested against the official vectors.

**WASM build:**

- The WASM isn't committed. CI builds it from a pinned dnssec-prover release tag (currently 0.6.11) with pinned Rust and wasm-bindgen versions, and the npm package and the site ship that exact build.
- Locally, `bun run build:wasm` builds it (needs Rust; the README explains).

## 9. Copy and UI

**Copy:**

- Write plainly and specifically: "The DS at .com doesn't match your key", not "Something went wrong with your DNSSEC configuration".
- No filler and no hype. Never "real", "seamless", "powerful", "robust", "simply" or "just".
- No exclamation marks and no emoji.
- Say what was checked, what was found and what to change, with exact values (record names, key tags, dates).
- Glossary terms get a short tooltip or footnote the first time they show up in a report.

**UI:**

- Simple, minimal and clean: one input, then the overview (3.11), then the detailed report for each scheme.
- Pages: the lookup page, a privacy page (§10), and a docs page per check id.
- Status uses Lucide icons with text labels, never colour alone and never ASCII stand-ins.
- Long values (offers, keys, proofs) are monospace and truncated in the middle, with a copy button.
- Responsive from phone to desktop. Light and dark themes follow the system setting.
- Accessible: proper form controls, keyboard support, visible focus, and reduced-motion support.
- The report fills in as checks finish, without layout jumps.

## 10. Security and privacy

- **Untrusted data:** anything from DNS or a web server is shown as text only, never inserted as HTML.
- **Content Security Policy:**
  - the site's own scripts and WASM only;
  - https connections only (the web checks can reach any domain, so a fixed list of allowed hosts isn't possible);
  - no third-party scripts, fonts or analytics.
- **Web requests:** 10-second timeout, 64 KB size limit, https only, no redirects to http, and a limit on JSON nesting.
- **Throwaway zap key:** made in memory for one request and never stored.
- **What others see:** the resolver sees the names you look up. The web checks contact the domain. Invoice fetches only happen when you press the button.
- **Storage:** only your settings, in the browser.

**Privacy page** (`/privacy`): short and plain. It covers:

- **No server.** satprobe has no server, no accounts, no analytics and no cookies. GitHub Pages serves the files and sees the usual request data (your IP address, browser), but never the name you look up, because that name sits after the `#`.
- **Your DNS resolver** (Google by default) sees each name you look up and your IP address. The page links to the resolver's privacy policy and explains how to switch resolvers.
- **The domain you check** sees your IP address when the Lightning Address and Nostr checks contact its web server. Turning off web checks stops this.
- **Fetching an invoice** creates an unpaid invoice in the owner's wallet. A zap invoice is signed with a throwaway key that is never stored.
- **Storage:** only your settings, in the browser's local storage, with a button to clear them.
- **The CLI** sends the same requests as the site and nothing else.

## 11. Testing

- **Official vectors:**
  - bech32 / bech32m (BIP 173, BIP 350);
  - Silent Payments (BIP 352);
  - BOLT11 and BOLT12 (lightning/bolts);
  - NIP-19 (npub);
  - BIP 353's proof vectors.
- **Recorded broken setups:** one per failure in 3.2–3.3, each asserting exactly which check fails first and what fix is shown:
  - unsigned domain;
  - missing DS;
  - outdated DS;
  - expired signature;
  - SHA-1 signature;
  - two `bitcoin:` records;
  - wrong name;
  - oversized piece;
  - catch-all record;
  - redirect chain.
- **Lightning Address and Nostr fixtures:** including a bad description hash and a zap invoice that ignores the zap request.
- **Live tests** against public names, run on demand only (`bun run test:live`).
- **CI on GitHub Actions:**
  - lint, type checks, tests and the WASM build;
  - actions pinned to commit SHAs;
  - each job gets only the permissions it needs, and only the deploy job can publish the site.

## 12. Release

- **npm:** the `satprobe` package, published with provenance (a public record that this build came from this repo).
- **Site:** GitHub Pages, deployed from Actions, at `satprobe.okaybro.dev`. You add that DNS record in the okaybro.dev zone.
- **License:** MIT. `THIRD_PARTY.md` credits dnssec-prover (MIT / Apache-2.0), noble, shadcn-svelte, bits-ui and Lucide.

## 13. Not doing

- Paying anything.
- Running a server.
- Storing anything about the user.

## 14. Milestones

1. **Scaffold:** repo, tooling, CI, and the WASM building and running in Node and the browser.
2. **Decoders:** bech32/m, base58, BOLT12, BOLT11, SP, `bitcoin:` URIs and npub, all passing their official vectors.
3. **Lookups:** DoH client, record and caching checks, and the dnssec-prover verdict. The CLI works end to end.
4. **Explanations:** the step-by-step signature walk, DS values computed for fixes, and all the broken-setup fixtures.
5. **Web checks:** Lightning Address, Nostr, and invoice and zap invoice fetching.
6. **Site:** lookup page, overview and report, shareable links, proof export and the privacy page.
7. **Release:** docs for every check, npm publish, and the site live on the custom domain.

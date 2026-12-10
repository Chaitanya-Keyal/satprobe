# Third-party software

| Project                                                                                      | Used for                                                                                                           | License           |
| -------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ | ----------------- |
| [dnssec-prover](https://git.bitcoin.ninja/index.cgi?p=dnssec-prover) v0.6.11 by Matt Corallo | Building and verifying DNSSEC proofs (compiled to WASM from the pinned release by `vendor/dnssec-prover/build.sh`) | MIT or Apache-2.0 |
| [wasm-bindgen](https://github.com/rustwasm/wasm-bindgen)                                     | JavaScript bindings for the WASM build                                                                             | MIT or Apache-2.0 |
| [@noble/curves](https://github.com/paulmillr/noble-curves)                                   | secp256k1: invoice signatures, Silent Payments keys                                                                | MIT               |
| [@noble/hashes](https://github.com/paulmillr/noble-hashes)                                   | SHA-1, SHA-256, SHA-384                                                                                            | MIT               |

## Test vectors

`test/vectors/` holds copies of official test vectors and the spec texts they are read from, unchanged:

- BIP 21, 77, 173, 321 and 350 texts and the BIP 352 vectors, from [bitcoin/bips](https://github.com/bitcoin/bips) (each BIP states its own license).
- `base58_encode_decode.json`, `key_io_valid.json` and `key_io_invalid.json`, from [Bitcoin Core](https://github.com/bitcoin/bitcoin) (MIT).
- BOLT 1 text and the BOLT 11 and BOLT 12 vectors, from [lightning/bolts](https://github.com/lightning/bolts) (CC-BY 4.0).
- `dns/`: DNS answers recorded for the tests.

# Forager Wallet

**Offline payout-address and key generation for 95 cryptocurrencies.** No pool, no GPU, no network.

```sh
cargo install forager-wallet

forager-wallet list                              # supported coins
forager-wallet new --coin btc                    # mint an address + secret
forager-wallet new --hd --coin btc               # BIP39 mnemonic, native SegWit (m/84')
forager-wallet new --hd --all --purpose taproot  # every HD coin at m/86'
forager-wallet restore <secret-or-wif> --coin btc # re-derive from a key you hold
forager-wallet restore --mnemonic "<12–24 words>" --coin btc
```

---

## Verify the address before you mine to it

**A wrong address means unspendable funds, and no software can undo that.**

Every address family here is clean-room — re-derived from the published standard — and locked by a
known-answer test. The exceptions are Parano1d (`noid`) and Nockchain (`nock`), which have no
standard to re-derive from: their constants are copied from the projects' reference code (see
[`NOTICE`](NOTICE)). Parano1d's known-answer vectors were captured from that node's own key
store; Nockchain's are the reference's own Hoon test vectors plus mnemonic-to-address vectors
captured from the official `nockchain-wallet`. Xelis (`xel`), Neural Engine Byte (`neb`), Tari (`xtm`) and Zano (`zano`) also
follow their reference code rather than a standard; their vectors were produced by running that code. That proves the *scheme*. It does not prove *your* address. Only an independent re-derivation does
that.

1. Generate an address and back up the secret. It is printed once and never stored.
2. Re-derive the same address in software that is not this tool — any standard WIF importer for a
   single key, any standard BIP39 wallet for an `--hd` mnemonic, the official Parano1d wallet for a
   `noid` master secret, the official `nockchain-wallet` (`import-keys --seedphrase --version 1`) for
   a `nock` mnemonic. A Nockchain address has no checksum, so a mistyped one is still valid. For
   `xel`, the official Xelis wallet's `recover_private_key` command, from the 64-hex key. For
   `neb`, the official `neb-wallet` (`--wallet wallet.txt import <64-hex>`, then `address`). For
   `xtm`, a Tari wallet's restore from the 24 seed words; it may show the `14…` form of the
   address, which has the same keys as the `12…` one printed here. For `zano`, the official Zano
   wallet's restore from the 26-word seed phrase.
   (`forager-wallet restore` re-derives
   it too, from either the hex, the WIF, or the mnemonic — useful as a first check, but it is not
   independent of this tool.)
3. Confirm the two match character for character.
4. Only then point a miner at it.

Run `cargo test` to check the known-answer vectors yourself.

## Offline by construction

The dependency list is `k256`, `bip32`, `zeroize`, `sha2`, `pbkdf2`, `unicode-normalization`,
`blake2b_simd`, `getrandom`, `num-bigint`, `num-traits`, `ml-dsa`, `qp-poseidon-core`, `curve25519-dalek`, `argon2`, `chacha20`, `crc32fast`, `shake`, `blake3`. **None of them can open a socket.** You can
confirm the no-network claim by reading `Cargo.toml`, without reading a line of code.

Private keys and seeds are zeroed on drop. Both crates are `#![forbid(unsafe_code)]`.

## If you downloaded a binary

Everything above is checkable by someone holding the source. A downloaded executable needs its own
evidence, so each release artifact carries three things:

```sh
# 1. This archive was built by this repository's release workflow, from a commit in this repository.
gh attestation verify forager-wallet-<version>-<target>.tar.gz --repo foragerminer/forager-wallet

# 2. The archive is the one that was signed.
sha256sum -c forager-wallet-<version>-<target>.tar.gz.sha256

# 3. The dependency list embedded in the binary at build time carries no known advisories.
cargo install cargo-audit && cargo audit bin forager-wallet
```

Step 3 works because the binary is built with [`cargo auditable`][auditable], which writes the
resolved dependency graph into the executable itself — so you are auditing the thing you have, not a
lockfile someone hands you alongside it.

**These builds are not reproducible bit-for-bit, and the attestation does not claim they are.** It
records who built the artifact and from which source; it does not let you rebuild and compare bytes.
Two clean release builds of this workspace on one machine, one toolchain and one set of flags
produce two different digests. See the header of
[`.github/workflows/release.yml`](.github/workflows/release.yml) for the full statement of what is
and is not covered.

Building from source with `cargo install forager-wallet` needs none of this.

[auditable]: https://github.com/rust-secure-code/cargo-auditable

## The two crates

| Crate | What it does |
|---|---|
| [`forager-wallet`](crates/wallet) | Key generation: curves, BIP39/BIP44, the address families, and the CLI binary. |
| [`forager-addr`](crates/addr) | Address **classification** only: decode an address, report its family. No key material, no entropy source, no curve arithmetic. |

The split is the point. The closed-source Forager miner links `forager-addr` and **only**
`forager-addr`, so it can warn a user whose configured payout address belongs to a different family
than the one the pool pays out in — while containing no key-generation code at all: no mnemonic
wordlist, no address minting, and no path that handles a private key.

Read that narrowly, because it is the honest version. The miner does link a curve and an entropy
source — one of its proof-of-work algorithms needs secp256k1 point arithmetic, which pulls a
transitive `getrandom`. What is absent is key generation itself.

That is not a promise you have to trust. It is checkable from the miner's dependency list, and
`forager-addr`'s own `tests/hygiene.rs` fails the build if a curve, entropy or mnemonic crate is
ever added to it.

## Why this is open and the miner is not

The miner's value is its optimized kernels. This tool's value is that you can read it.

Key generation is the one thing a user should never run closed-source: a backdoored entropy source
is undetectable from the outside and would steal every coin ever mined to the resulting address.
Nothing here is proprietary — BIP32/39/44, secp256k1, Ed25519, bech32/bech32m, base58check
(with Groestlcoin's Groestl-512 checksum), CashAddr and EIP-55 are public standards, and the Parano1d, Nockchain, Xelis, Neural Engine Byte, Tari and Zano address schemes are
open-source reference code — so publishing costs nothing and buys a claim that can actually be verified.

## Supported coins

95 coins across twenty-seven address families: Taproot (bech32m), SegWit v0 (bech32), P2PKH
(base58check), Ethereum (EIP-55), CryptoNote/Monero, Kaspa-family (CashAddr), Ergo, Alephium, XDAG,
Warthog, Epic Cash epicbox, Conflux Core Space (CIP-37), Parano1d, Quantus (SS58), Nockchain
(base58 of a Tip5 digest), Xelis (bech32 `xel:`), Neural Engine Byte (bech32m `neb1…`), Tari (base58 dual address), Zano (`Zx…`), QRL (`Q…`, XMSS), Decred (base58check under a BLAKE-256 checksum), Nexa (CashAddr `nexa:`), Proxima (`a/` and a BLAKE2b-256 hash), Snap Coin (base-36 public key), Iron Fish (a Jubjub point as hex), Core (`cb…`, Ed448 with an ICAN checksum) and Midstate (72 hex: a BLAKE3 script hash and checksum). Three curves, secp256k1, Ed25519 and Ed448, carry all
of them but Jubjub (Iron Fish), Parano1d, whose address is a Poseidon2b hash of the secret itself, Quantus, whose
address hashes an ML-DSA-87 public key, Nockchain, whose key lives on the Cheetah curve over a
degree-6 extension of the Goldilocks field, Xelis and Tari, whose keys are Ristretto255 points, and QRL, whose address is the root of an XMSS
hash tree (no curve). For `noid`
the printed secret is the wallet master secret the official Parano1d wallet imports. For `quan` it
is the 32-byte ML-DSA-87 seed. For `nock` it is a 24-word BIP39 mnemonic, restored with `restore
--mnemonic`. For `xel` it is the 64-hex private key the official Xelis wallet restores with
`recover_private_key`. For `neb` it is the 64-hex Ed25519 seed the official `neb-wallet` imports. For `xtm` it is a 24-word Tari CipherSeed (not BIP39), restored with
`restore --mnemonic`. For `zano` it is the 26-word Zano seed phrase the official wallet restores
from, restored here with `restore --mnemonic`. For `qrl` it is the 102-hex-character hexseed the
official QRL wallets open. For `dcr` it is a `Pm…` WIF, and `--hd` is refused because
Decred wallets seed from a 33-word list, not BIP39. For `iron` it is the 64-hex spending key, for `xcb` the 114-hex Ed448 private key, and for `snap` and `prox` the 32-byte Ed25519 seed. Snap, Proxima and Iron Fish addresses have no checksum, so a mistyped one is still well-formed. **XMSS keys are stateful: import a QRL hexseed into one wallet only and
never sign from two copies of it.**

**[crates/wallet/COINS.md](crates/wallet/COINS.md)** documents every coin with its address form and
HD path, the three HD purposes (BIP44 / BIP84 / BIP86), and how to generate for a coin that is not
in the table yet — the `--coin family:params` token grammar, how to read the parameters out of a
coin's `chainparams.cpp`, worked examples for Dash, DigiByte, Neoxa and others, and the cases where
a custom token will *not* work.

Run `forager-wallet list` for the live table.

### HD derivation

`--hd` derives from a BIP39 mnemonic. A phrase this tool mints is always 24 words (256-bit entropy,
the strongest length BIP39 defines); a phrase you supply for restore may be any legal length — 12,
15, 18, 21 or 24 words — and the BIP39 passphrase may be any Unicode string, NFKD-normalized as the
specification requires. Each coin defaults to the purpose whose address type matches its single-key
output, so `new --coin btc` and `new --hd --coin btc` give the same kind of address:

| `--purpose` | Path | Address |
|---|---|---|
| `bip44` (`legacy`) | `m/44'` | base58check P2PKH, or EIP-55 for Ethereum-family |
| `bip84` (`segwit`) | `m/84'` | native SegWit v0 — the default for BTC, LTC, VTC |
| `bip86` (`taproot`) | `m/86'` | Taproot key-path |

## License

[Apache License, Version 2.0](LICENSE).

Section 4(b) asks you to mark modified files as changed. Please keep [`NOTICE`](NOTICE) intact when
you redistribute.

**Trademark.** Apache-2.0 §6 grants no trademark rights. Forager is a trademark; this license does
not permit publishing a fork under the Forager name.

# Supported coins, address forms and custom coins

Run `forager-wallet list` for the live table — this file documents it, and a test
(`tests/docs_coverage.rs`) fails the build if the two drift apart.

> **Verify before you mine.** Whatever you generate here — a listed coin or a custom token —
> re-derive the address independently before pointing a miner at it. `forager-wallet inspect
> <secret-hex> --coin <ticker>` re-derives from the secret; for `--hd`, any standard BIP39 wallet
> reproduces the address from the mnemonic at the printed path. A wrong address means unspendable
> funds, and no software can undo that.

## Address families

| Family | Encoding | Curve |
|---|---|---|
| Taproot | bech32m, witness v1, BIP340/341/350 key-path | secp256k1 |
| SegWit v0 | bech32, witness v0 P2WPKH (Groestlcoin: legacy form and WIF under a double-Groestl-512 base58check) | secp256k1 |
| P2PKH | base58check(version ‖ HASH160(pubkey)) | secp256k1 |
| Ethereum | EIP-55 checksummed keccak160 of the uncompressed pubkey (Quai: only Cyprus1, Quai-ledger addresses) | secp256k1 |
| CryptoNote | dual spend/view keys, varint network prefix, 25-word seed | ed25519 |
| Kaspa-family | CashAddr-style `<prefix>:<payload><8-char checksum>`, x-only pubkey, no tweak | secp256k1 |
| Ergo P2PK | base58(prefix ‖ compressed pubkey ‖ Blake2b256[..4]) | secp256k1 |
| Alephium | base58(0x00 ‖ Blake2b256(compressed pubkey)), no checksum | secp256k1 |
| XDAG | base58check(HASH160(pubkey)) with **no** version byte | secp256k1 |
| Warthog | hex(HASH160(pubkey) ‖ SHA256(HASH160)[..4]) — single SHA-256, no version byte | secp256k1 |
| Epic Cash | base58check([0x01, 0x00] ‖ compressed pubkey) + `@epicbox.epiccash.com` | secp256k1 |
| Parano1d | bech32m("o", Poseidon2b(spend secret)), no witness version; spend secret 0 derived from a master secret | none |
| Quantus | SS58 (prefix 189) of Poseidon2(ML-DSA-87 public key) | ML-DSA-87 (FIPS 204) |
| Nockchain | base58 of the Tip5 digest of the master public key (v1 payee hash), no version byte, **no checksum** | Cheetah over Fp^6 (Goldilocks) |
| Xelis | bech32 (classic checksum, not bech32m) with a `:` separator: `xel:` + (compressed `s^-1 * H` ‖ type `0x00`) | Ristretto255 |
| Neural Engine Byte | bech32m("neb", BLAKE3(Ed25519 public key)), no witness version; key is a 32-byte RFC 8032 seed | ed25519 |
| Tari | base58(network) ‖ base58(features) ‖ base58(view key ‖ spend key ‖ DammSum), keys from a 24-word CipherSeed | Ristretto255 |
| Zano | CryptoNote block-base58 of varint(0xc5) ‖ spend key ‖ view key ‖ Keccak-256[..4]; keys from a 32-byte seed and a 26-word phrase | ed25519 |
| QRL | `Q` + hex(descriptor ‖ SHA256(descriptor ‖ XMSS root ‖ public seed) ‖ checksum[4]); the root of an XMSS tree from a 51-byte hexseed | none (hash-based, XMSS) |
| Decred | base58check(0x073f ‖ RIPEMD160(BLAKE256(pubkey))) with a double BLAKE-256 checksum; WIF `Pm…` | secp256k1 |

## The coin table

`Default address` is the leading part of what `new --coin <ticker>` produces; the `…` stands for the
key-dependent remainder. The column is checked, not asserted: `tests/docs_coverage.rs` mints every
row from the fixed key `0000…0001` and fails the build if the address does not start with the
prefix written here. `HD` is the path `new --hd` uses by default; coins with no registered SLIP-44
coin type have no HD row, because inventing one would produce a path no other wallet reproduces.

**How far to trust a prefix.** An unmarked cell means **every** key mints it — not most keys, and
not the one key the test happens to use. That is proved, not sampled. For a bech32 or CashAddr row
the prefix is a constant the encoder emits before any key-dependent character. For a base58 row the
test encodes both ends of the space the variable part of the payload can occupy and checks that the
two ends agree on the characters written here; if they do, everything between them does too. A cell
may carry exactly one of two markers, and a marker is the only way a row can claim less:

- **`(most keys)`** — the prefix is known *not* to hold for every key. The test holds a private key
  that mints something else and fails if it stops doing so. `firo` and `ftc` are the only such rows.
- **`(sampled)`** — no argument in the test decides the row either way, so the prefix is swept over
  1024 distinct keys, which can refute it but can never establish it. No row currently needs this
  marker; it exists so that a future one cannot pass by saying nothing.

| Ticker | Coin | Family | Default address | HD path (`--hd`) |
|---|---|---|---|---|
| `pearl` | Pearl | Taproot | `prl1p…` | — |
| `btc` | Bitcoin | SegWit v0 | `bc1q…` | `m/84'/0'` |
| `ltc` | Litecoin | SegWit v0 | `ltc1q…` | `m/84'/2'` |
| `vtc` | Vertcoin | SegWit v0 | `vtc1q…` | `m/84'/28'` |
| `scash` | Scash | SegWit v0 | `scash1q…` | — |
| `alpha` | Unicity Alpha | SegWit v0 | `alpha1q…` | — |
| `qtc` | Qubitcoin | SegWit v0 | `bc1q…` | — |
| `kcn` | Kylacoin | SegWit v0 | `kc1q…` | `m/84'/942'` |
| `rin` | Rincoin | SegWit v0 | `rin1q…` | `m/84'/9555'` |
| `lpepe` | LuckyPepe | SegWit v0 | `lpep1q…` | — |
| `grs` | Groestlcoin | SegWit v0 | `grs1q…` | `m/84'/17'` |
| `doge` | Dogecoin | P2PKH | `D…` | `m/44'/3'` |
| `rvn` | Ravencoin | P2PKH | `R…` | `m/44'/175'` |
| `firo` | Firo | P2PKH | `a…` (most keys) | `m/44'/136'` |
| `mewc` | Meowcoin | P2PKH | `M…` | `m/44'/1669'` |
| `evr` | Evrmore | P2PKH | `E…` | — |
| `kad` | Kadikama | P2PKH | `K…` | — |
| `tls` | Telestai | P2PKH | `T…` | — |
| `rtm` | Raptoreum | P2PKH | `R…` | — |
| `xvg` | Verge | P2PKH | `D…` | `m/44'/77'` |
| `vrsc` | Verus | P2PKH | `R…` | — |
| `zny` | BitZeny | P2PKH | `Z…` | `m/44'/123'` |
| `ytn` | Yenten | P2PKH | `Y…` | `m/44'/9981'` |
| `avn` | Avian | P2PKH | `R…` | `m/44'/921'` |
| `lcc` | Litecoin Cash | P2PKH | `C…` | `m/44'/192'` |
| `ftc` | Feathercoin | P2PKH | `6…` (most keys) | `m/44'/8'` |
| `btx` | Bitcore | P2PKH | `2…` | `m/44'/160'` |
| `dnr` | Denarius | P2PKH | `D…` | `m/44'/116'` |
| `scc` | StakeCubeCoin | P2PKH | `s…` | `m/44'/522'` |
| `grlc` | Garlicoin | P2PKH | `G…` | `m/44'/69420'` |
| `xmg` | Magi | P2PKH | `9…` | — |
| `xbtx` | Bitcoin Subsidium | P2PKH | `R…` | — |
| `zec` | Zcash (transparent) | P2PKH | `t1…` | `m/44'/133'` |
| `btg` | Bitcoin Gold | P2PKH | `G…` | `m/44'/156'` |
| `kmd` | Komodo | P2PKH | `R…` | `m/44'/141'` |
| `btcz` | BitcoinZ | P2PKH | `t1…` | `m/44'/177'` |
| `zer` | Zero | P2PKH | `t1…` | `m/44'/323'` |
| `yec` | Ycash | P2PKH | `s1…` | `m/44'/347'` |
| `zcl` | Zclassic | P2PKH | `t1…` | `m/44'/147'` |
| `glink` | Gemlink | P2PKH | `s1…` | — |
| `ltz` | LitecoinZ | P2PKH | `L1…` | `m/44'/221'` |
| `eth` | Ethereum | Ethereum | `0x…` | `m/44'/60'` |
| `etc` | Ethereum Classic | Ethereum | `0x…` | `m/44'/61'` |
| `ubq` | Ubiq | Ethereum | `0x…` | `m/44'/108'` |
| `ethw` | EthereumPoW | Ethereum | `0x…` | — |
| `octa` | OctaSpace | Ethereum | `0x…` | — |
| `plx` | Parallax | Ethereum | `0x…` | — |
| `qu` | Quinvium | Ethereum | `0x…` | — |
| `pinch` | Pinch | Ethereum | `0x…` | — |
| `quai` | Quai | Ethereum | `0x00…` | `m/44'/994'` |
| `cfx` | Conflux | Conflux Core Space (CIP-37) | `cfx:aa…` | — |
| `xmr` | Monero | CryptoNote | `4…` | — |
| `zeph` | Zephyr | CryptoNote | `ZEPHYR…` | — |
| `sal` | Salvium | CryptoNote | `SC1…` | — |
| `opca` | Opacra | CryptoNote | `Pa…` | — |
| `kas` | Kaspa | Kaspa-family | `kaspa:…` | — |
| `kls` | Karlsen | Kaspa-family | `karlsen:…` | — |
| `spr` | Spectre | Kaspa-family | `spectre:…` | — |
| `erg` | Ergo | Ergo P2PK | `9…` | — |
| `alph` | Alephium | Alephium | `1…` | — |
| `xdag` | XDAG | XDAG | no fixed prefix | — |
| `wart` | Warthog | Warthog | no fixed prefix | — |
| `epic` | Epic Cash | Epic Cash | `es…` | — |
| `noid` | Parano1d | Parano1d | `o1…` | — |
| `quan` | Quantus | Quantus | `qz…` | — |
| `nock` | Nockchain | Nockchain | no fixed prefix | — |
| `xel` | Xelis | Xelis | `xel:…` | — |
| `neb` | Neural Engine Byte | Neural Engine Byte | `neb1…` | — |
| `xtm` | Tari | Tari | `12…` | — |
| `zano` | Zano | Zano | `Zx…` | — |
| `qrl` | QRL | QRL | `Q010500…` | — |
| `dcr` | Decred | Decred | `Ds…` | — |
| `nexa` | Nexa | Nexa (P2PKT, CashAddr) | `nexa:nqtsq5g5…` | — |
| `prox` | Proxima | Proxima (a/ holder id) | `a/…` | — |
| `snap` | Snap Coin | Snap (base-36 key) | no fixed prefix | — |
| `iron` | Iron Fish | Iron Fish (Jubjub, 64 hex) | no fixed prefix | — |
| `xcb` | Core | Core (Ed448, ICAN) | `cb…` | — |
| `mds` | Midstate | Midstate (MSS, BLAKE3) | no fixed prefix | — |
| `sugar` | Sugarchain | SegWit v0 | `sugar1q…` | — |
| `advc` | AdventureCoin | SegWit v0 | `advc1q…` | — |
| `mgpc` | Magpiecoin | SegWit v0 | `mgpc1q…` | — |
| `mwc` | MinersWorldCoin | SegWit v0 | `mwc1q…` | — |
| `cpu` | CPUchain | SegWit v0 | `cpu1q…` | — |
| `lync` | Lyncoin | SegWit v0 | `lc1q…` | — |
| `mbc` | MicroBitcoin | SegWit v0 | `mbc1q…` | — |
| `bcbo` | BitcoBoost | SegWit v0 | `bb1q…` | — |
| `urx` | UraniumX | P2PKH | `U…` | — |
| `krgn` | Kerrigan | P2PKH | `K…` | — |
| `vips` | VIPSTARCOIN | P2PKH | `V…` | — |
| `pepew` | Pepepow | P2PKH | `P…` | — |
| `juno` | Juno (transparent) | P2PKH | `t1…` | — |
| `yda` | YadaCoin | P2PKH | `1…` | — |
| `ryo` | Ryo Currency | CryptoNote | `RYoL…` | — |
| `arq` | Arqma | CryptoNote | `ar…` | — |
| `c64` | C64 Chain | CryptoNote | `Wo…` | — |

These rows need a word of explanation:

- **`pearl`** — the key prints as a WIF (`K…`/`L…`, Bitcoin's byte `0x80`), the only form Pearl's
  wallet imports: `prlctl --wallet importprivkey <WIF> imported true` against a running `oyster`,
  or Security → "Import private key (WIF)" in `oystercli`. The label must be `imported`, and Oyster
  makes exactly this BIP86 `prl1p…` address from the key. Releases up to and including 0.5.2
  printed raw hex only; `restore <hex> --coin pearl` still reads it, and a WIF made from it with
  byte `0x80` and the compression flag imports the same key.
- **`scash`** — Scash kept Bitcoin's base58 bytes (P2PKH `0x00`, WIF `0x80`) but has its own bech32
  prefix, `scash1q…` (testnet `tscash1q…`). Scash Core's source also carries Bitcoin's own chain
  parameters, with the `bc` prefix, and releases of this tool up to and including 0.5.2 read those
  and minted `bc1q…` for `scash`. Scash pools refuse that form. The key is unchanged: re-encode the
  same witness program under `scash`, or run `restore <wif> --coin scash`, to get the `scash1q…`
  address. `--legacy` still gives the `1…` form, which is byte-identical to Bitcoin's.
- **`sal`** — Salvium pools pay only Carrot addresses (`SC1…`) since the Carrot hard fork at block
  334,750, so `sal` mints the Carrot main address. `--legacy` prints the pre-fork `SaLv…` address of
  the same key. Both come from one spend secret, and the 25 words restore both: Carrot keys are
  derived from the legacy spend secret (`salvium/salvium` `src/carrot_core/account.cpp`,
  `set_carrot_keys`), so `salvium-wallet-cli --restore-deterministic-wallet` shows the same `SC1…`
  address in `wallet_info` as `Carrot Address:`. Releases up to and including 0.5.2 printed only the
  `SaLv…` form; `restore <spend-hex> --coin sal` on the same secret now prints the `SC1…` one. The
  printed view key is the legacy one: it watches the `SaLv…` address and cannot see Carrot
  payments. Mainnet only.
- **`qrl`** — **XMSS keys are stateful.** Every QRL signature uses up a one-time key index, and an
  index used twice makes the address unsafe. Open the hexseed in ONE wallet and sign only from it;
  never sign from two wallets, or two copies of one wallet, that hold the same seed. This tool only
  derives the address and never signs. `new` mints the web wallet's default tree: SHAKE128, height
  10 (1,024 signatures), descriptor `010500`. The secret is the 102-hex-character hexseed, which
  the web wallet (wallet.theqrl.org, "Open wallet") and the node CLI (`qrl wallet_recover
  --seed-type hexseed`) open; `restore <hexseed> --coin qrl` re-derives the address from any
  XMSS descriptor up to height 18. The derivation is clean-room from `theQRL/qrllib` and matches
  six of its and the QRL node's published vectors, heights 4 to 10. QRL's 34-word mnemonic is not
  printed; the web wallet shows it after opening the hexseed.
- **`xdag`** — an XDAG address is `base58check(HASH160(pubkey))` with **no** version byte, so
  nothing constrains its leading characters, or even its length: privkey `0000…0001` mints
  `BgGZ9tcN4rm9KBzDn7KprQz87SZ1k5oUs` (33 characters) and `0000…0002` mints
  `cMh228HTCiwS8ZsaakH8A8wze1FZeuap` (32). There is no prefix to document, and printing one would be
  a lie.
- **`wart`** — a Warthog address is the same 20-byte HASH160 payload as XDAG, but rendered as bare
  hex with a **single**-SHA-256 checksum instead of base58check's double. Hex is fixed-width and
  positional, so every address is exactly 48 characters — but the first of them is the high nibble
  of a key-dependent hash byte, so it ranges over `0`–`f` and no prefix exists to document.
- **`epic`** — an epicbox address is `base58check([0x01, 0x00] ‖ compressed pubkey)`, 52
  characters beginning `es`, printed as `<52 chars>@epicbox.epiccash.com` (the default relay, no
  port: the pool accepts only an absent port or 443). The key is a random secp256k1 key.
  **epic-wallet derives its own epicbox key from the wallet seed, so this address is NOT
  restorable from an Epic wallet seed.** It is format-valid and owned by whoever holds the printed
  secret, but Epic payouts are interactive Mimblewimble slates exchanged through epicbox, so
  receiving needs software that holds that key and speaks epicbox. Check with the pool before
  mining to it. Mainnet only: `--testnet` is refused.
- **`noid`** — the secret is a Parano1d wallet **master** secret, not a private key on a curve.
  Parano1d has no curve and no public key: the address is a Poseidon2b hash of a spend secret, and
  the wallet derives spend secret `n` from its one 32-byte master secret. The official wallet
  imports only that master secret, as 64 hex characters, through "Restore from existing key" in the
  GUI or `parano1d --import-wallet-secret` on stdin. The printed address is index 0, the one the
  wallet shows first after an import. Any 32 bytes are a valid master secret, so `restore` takes the
  hex form only (no WIF), with whitespace ignored as the official import ignores it. The address is
  60 characters, `o1` plus 58 key-dependent characters, and is the same on every network. Source:
  `ignotusnemo/parano1d@52938433` (Apache-2.0), `noid_node/src/wallet/keystore.rs` and
  `noid_poseidon2b/src/primitives.rs`.
- **`quan`** — Quantus Network (HeroMiners lists it as QUANTUS). The address is the SS58 string,
  network prefix 189, of `Poseidon2(ML-DSA-87 public key)`; the two prefix bytes `6f 40` make every
  address open `qz`. The printed secret is the 32-byte ML-DSA-87 seed (FIPS 204 `xi`), as 64 hex
  characters, not a mnemonic, and `restore` takes that hex form only. Key generation uses RustCrypto
  `ml-dsa`, not Quantus's GPL-3.0 crate. The known-answer test reproduces quantus-cli's published
  no-derivation address for its test mnemonic (BIP-39 seed, first 32 bytes as `xi`), which pins the
  whole chain from seed to address. **Unverified:** importing a raw seed into any Quantus wallet.
  quantus-cli only imports mnemonics, so a seed printed here cannot be re-imported there; keep it,
  and give pools only the address. The address is the same on every network. Sources:
  `Quantus-Network/chain` `primitives/dilithium-crypto`, `Quantus-Network/qp-poseidon` (MIT-0) and
  `Quantus-Network/quantus-cli` `src/cli/address_format.rs`, `src/wallet/mod.rs`.
- **`nock`** — Nockchain (LuckyPool and f2pool pay it as the merge-mined half of a Pearl account). The
  address is the v1 "payee hash": the Tip5 digest of the master Cheetah public key, written as the
  base58 digits of one integer, `a + b p + c p^2 + d p^3 + e p^4` over the five digest limbs and the
  Goldilocks prime `p = 2^64 - 2^32 + 1`. It is 54 or 55 characters in practice (pools accept 40 to
  55) and has **no prefix, no version byte and no checksum**: a mistyped address is still a valid
  address, funds sent to it are lost, and a transaction id or block id looks identical. Paste it,
  never retype it, and compare it with what the official wallet shows. The secret is a BIP39
  mnemonic, 24 words when this tool mints it, with an empty passphrase: the master key is
  `HMAC-SHA512("Nockchain seed", seed)`, and the address is the master public key's hash (no child
  key). `nockchain-wallet` conditions its own entropy through Argon2 before it forms a phrase, which
  only conditions entropy, so a phrase minted here imports there with `import-keys --seedphrase
  --version 1`. `restore --mnemonic "<words>" --coin nock` re-derives the address from a phrase
  (any BIP39 length), and `restore <64 hex> --coin nock` from the master secret key the phrase
  derives (which no wallet imports on its own). The legacy v0 address, the base58 of the 97-byte
  public key that wallets made before about October 2025 print, is not produced. `new --hd` does not
  apply: Nockchain is not a BIP44 coin. The address is the same on every network. Source:
  `zorp-corp/nockchain@ed1edfcc` (MIT OR Apache-2.0), `hoon/common/slip10.hoon`,
  `hoon/common/ztd/three.hoon` and `hoon/common/tx-engine-0.hoon`. The known-answer tests are the
  reference's own Hoon vectors for Tip5, the Cheetah curve and the master key of a phrase, and four
  mnemonic-to-address vectors captured from `nockchain-wallet` built from that commit. **Not
  checked:** pool payout (no live payout was made), and re-verification after a Nockchain protocol
  fork: re-run the vectors against the then-current wallet before a release.
- **`xel`** — Xelis. The private key is a curve25519 scalar, and its 64 hex characters are the
  scalar's **little-endian** bytes, which is how Xelis writes it. So `0000…0001`, the key the table
  is tested with, is the scalar `2^248` here, and the scalar 1 is `0100…0000`. A key must be below
  the group order and not zero; `restore` refuses any other key rather than reducing it. The public
  key is `s^-1 * H`, where `H` is the Pedersen blinding generator, as a compressed Ristretto255
  point. The address is that key and a type byte `0x00`, encoded as classic bech32 (checksum
  constant 1, not bech32m) under the HRP `xel`, with `:` where BIP173 puts `1`. It is always 63
  characters. `--testnet` gives the `xet:` form of the same key. The official Xelis wallet restores
  the printed key with `recover_private_key`, which asks for exactly these 64 hex characters; the
  25-word Xelis seed is not produced. `new --hd` does not apply. Source:
  `xelis-project/xelis-blockchain@db59b5c2` (BSD-3-Clause), `xelis_common/src/crypto/address.rs`,
  `bech32.rs`, `elgamal/key.rs`, `proofs/mod.rs` and `xelis_common/src/config.rs`. The known-answer
  vectors (four keys, both networks) were produced by running that code. **Not checked:** a restore
  in the official wallet and a pool payout.
- **`neb`** — Neural Engine Byte. The secret is a 32-byte Ed25519 seed (RFC 8032), shown as 64
  lowercase hex characters. Any 32 bytes are a valid seed, the all-zero one included, so `restore`
  applies no range check and reads the hex form only (no WIF), ignoring whitespace. The public key
  is the standard RFC 8032 one. The lock is `BLAKE3(public key)`, and the address is the lock as
  bech32m (BIP350 constant) under the HRP `neb`, with no witness-version byte, so it is not a SegWit
  address. It is always 62 characters, `neb1` plus 58 key-dependent characters, and is the same on
  every network: `--testnet` mints the same address. The official wallet restores the printed seed:
  `neb-wallet --wallet wallet.txt import <64-hex>`, then `neb-wallet --wallet wallet.txt address`.
  `new --hd` does not apply. Source: `SilasEigen/neb@v1.0.9` (Apache-2.0), `spec/node.md` section
  5.2 and `node/crates/neb-wallet/src/{wallet,address}.rs`. The five known-answer vectors were
  captured by running the official `neb-wallet` v1.0.9 built from source; two of them are RFC 8032
  section 7.1 tests 1 and 2, which pins the Ed25519 step on its own. **Not checked:** a pool payout.
- **`xtm`** — Tari. The secret is a 24-word Tari **CipherSeed**, which is not BIP39 although it
  uses the same 2048 English words: the words carry 33 enciphered bytes (version 2, a birthday,
  16 bytes of entropy, a MAC, a salt and a CRC-32), sealed with Argon2d and ChaCha20 under Tari's
  default passphrase. Only the entropy reaches the keys: the view and spend private keys are
  Blake2b-512 domain-separated hashes of it (branches `data encryption` and `comms`), reduced
  modulo the Ristretto255 group order. The address is the mainnet dual address: network byte
  `0x00`, features `0x01` (one-sided, the form a coinbase pays), both public keys and a one-byte
  DammSum, written as the base58 of the first byte, then of the second, then of the rest. It opens
  `12` and is 91 characters for almost every key. A Tari wallet may show the default form, features
  `0x03`, which opens `14`: same keys, same funds. `new` also prints the entropy as 32 hex
  characters; `restore <entropy-hex> --coin xtm` re-derives the address from it, but no Tari wallet
  imports it, so back up the words. `restore --mnemonic "<24 words>" --coin xtm` deciphers the words
  (it checks the CRC and the MAC, and runs Argon2 over 46 MiB once). A seed protected by a user
  passphrase (CipherSeed version 3) is refused. Mainnet only; `new --hd` does not apply. In the
  table the key `0000…0001` stands for the entropy `0000…0001` (its low 16 bytes). Source:
  `tari-project/tari@ae2296bc` (BSD-3-Clause), `base_layer/common_types/src/seeds/cipher_seed.rs`,
  `seeds/mnemonic.rs`, `tari_address/dual_address.rs`, `dammsum.rs` and
  `base_layer/transaction_components/src/key_manager/wallet_types.rs`. The known-answer vectors
  (two seeds: words, entropy, both keys, both address forms) were produced by running that code,
  and words this tool enciphers were decoded by its `CipherSeed::from_mnemonic`. **Not checked:**
  a restore in a Tari wallet app and a pool payout.
- **`grs`** — Groestlcoin. HASH160 and bech32 are Bitcoin's, so the default `grs1q…` address is
  the Bitcoin construction under the HRP `grs`. Groestlcoin changed base58check itself: the
  checksum is the first four bytes of `Groestl512(Groestl512(payload))`, not double SHA-256, so the
  `--legacy` address (version 36, `F…`) and the WIF (byte 128) differ from Bitcoin's in their last
  characters, and a Bitcoin WIF for the same key is refused by `restore`. `--testnet` gives
  `tgrs1q…`, version 111 and WIF byte 239. `--hd` derives at `m/84'/17'`, the path Groestlcoin
  Core's descriptor wallet uses; `--purpose bip44` gives the `F…` form at `m/44'/17'`, and no
  Taproot form is offered. Import the WIF with Groestlcoin Core's `importprivkey` or into
  Electrum-GRS. Source: `Groestlcoin/groestlcoin@17a57752` (MIT), `src/kernel/chainparams.cpp`,
  `src/base58.cpp`, `src/groestlcoin.h`, `src/groestlcoin-hash.cpp` and
  `src/wallet/walletutil.cpp`. The known-answer vectors are the `groestlcoinjs-lib` fixtures for
  two keys, and a recent coinbase payee (`Fr5m2irs…`, block 6355250) decodes under the row's
  version byte and checksum. **Not checked:** an import into a Groestlcoin wallet and a pool
  payout.
- **`quai`** — Quai. The key and the address are Ethereum's (EIP-55 over `Keccak256(pubkey)[12..]`),
  but Quai reads the first two address bytes as routing: byte 0 is the shard (`0x00` is Cyprus1)
  and the top bit of byte 1 selects the ledger (clear for Quai, set for Qi). A Cyprus1 Quai pool
  pays only an address with first byte `0x00` and second byte below `0x80`, about one key in 512,
  so `new` redraws random keys until one qualifies and prints its `0x`-hex private key, the form
  Pelagus imports. `restore` of a key outside that scope is an error that names the address, not
  an address. `new --hd` follows quais.js `getNextAddress(account, Zone.Cyprus1)`: it derives at
  `m/44'/994'/<account>'/0/<index>` from `--index` (default 0) upwards and prints the first index
  that qualifies, which a Quai HD wallet reaches the same way. Ethereum's key `0000…0001` mints
  `0x7E5F…`, outside every Quai zone, so in the table this row is minted from the quais.js vector
  key at index 139 of the 12-word `abandon … about` phrase. Detection reports the Ethereum family.
  Sources: `dominant-strategies/go-quai@6561a9f8` (GPL-3.0; nothing taken but the two rules)
  `common/address.go`; quais.js `@87e02f08` (MIT) `src/wallet/bip44/bip44.ts`,
  `src/wallet/utils.ts`, `src/wallet/quai-hdwallet.ts`, `src/constants/zones.ts`. The known-answer
  vectors are quais.js's own output (indices 139 and 918, and the index-139 private key), and two
  coinbase addresses of Cyprus1 block 6070247 are checked against the scope rule. **Not checked:**
  an import into Pelagus and a pool payout.
- **`zano`** — Zano. The secret is a 26-word Zano **seed phrase** from Zano's own 1626-word list,
  which is neither Monero's list nor BIP39. Words 1 to 24 carry a 32-byte seed, word 25 the week
  the wallet was made (weeks since 2018-12-01; a restoring wallet scans from it), and word 26 a
  checksum over the seed and that week. The spend key is the seed and its Keccak-256 reduced
  modulo the ed25519 group order as one 64-byte integer, the view key is the Keccak-256 of the
  spend key reduced the same way, and the address is the CryptoNote block-base58 of prefix `0xc5`,
  both public keys and a Keccak-256 checksum: 97 characters, `Zx…`. The official wallet restores
  the phrase (`simplewallet --restore-wallet`, or restore from seed phrase in the GUI) and nothing
  else. `restore --mnemonic "<26 words>" --coin zano` checks the checksum word and re-derives the
  address; a phrase whose last word sets the auditable flag restores the auditable `aZx…` address,
  as the wallet does, and the old 25-word form (no checksum word) is accepted as the wallet accepts
  it. A phrase made with a seed password is refused. `new` also prints the seed as 64 hex
  characters, which `restore <hex> --coin zano` reads but no Zano wallet imports, so back up the
  words. In the table the key `0000…0001` stands for that seed. Mainnet only; `new --hd` does not
  apply (SLIP-44 registers 1018, but Zano wallets derive no BIP44 path). Detection reports `Zx…`
  and `aZx…` as Zano, never as CryptoNote. Source: `hyle-team/zano@d49f34aa` (MIT; the word list
  is BSD-3-Clause, see [`THIRD-PARTY.md`](../../THIRD-PARTY.md)), `src/crypto/crypto.cpp`,
  `src/currency_core/account.cpp`, `currency_format_utils.cpp`, `currency_config.h` and
  `src/common/mnemonic-encoding.cpp`. The checksum follows the C++, which writes a checksum of
  813 as 0; `zano-utils-js` does not. The known-answer vectors are the C++ unit test's own phrase
  and keys (`tests/unit_tests/wallet_seed_test.cpp`), the `zano-utils-js` spend-key-to-address
  vector, and a generated phrase from an independent Python oracle. **Not checked:** a restore in
  the official wallet and a pool payout.
- **`dcr`** — Decred, mainnet only. The address is `Base58(0x073f ‖ RIPEMD160(BLAKE256(compressed
  pubkey)) ‖ checksum)`, 35 characters opening `Ds`, where the checksum is the first four bytes of
  a **double BLAKE-256** (the 14-round SHA-3 finalist, written out in `forager-addr`, not Bitcoin's
  SHA-256). The printed secret is a WIF opening `Pm`: `0x22de ‖ 0x00 ‖ key ‖ checksum`, where the
  `0x00` is the ECDSA-secp256k1 signature type and the checksum is a **single** BLAKE-256. `restore`
  takes the 64-hex key or that WIF. A Bitcoin-style WIF, a testnet one, and a Decred Ed25519 or
  Schnorr one are refused. `new --hd` is refused with a message: Decred wallets (`dcrwallet`) seed
  from a 33-word PGP-wordlist seed, not a BIP39 mnemonic, so this tool cannot honestly produce a
  Decred HD wallet, and the key printed here belongs to no seed. Testnet (`Ts`) is not modelled.
  Sources, facts and test vectors only, code written clean-room (ISC): `decred/dcrd`
  `chaincfg/mainnetparams.go` (`PubKeyHashAddrID`, `PrivateKeyID`), `dcrutil/wif.go`,
  `dcrutil/hash160.go`, `txscript/stdaddr`, `crypto/blake256`, and `decred/base58`
  `base58check.go`. Known-answer tests: BLAKE-256 against the BLAKE specification and
  `crypto/blake256` vectors; base58check against `base58check_test.go`; the WIF against
  `wif_test.go`; the address encoder against `stdaddr/address_test.go`; and key to address
  end to end against the `Ds` addresses `hdkeychain/example_test.go` prints for a hard-coded `dprv`.
  **Not checked:** importing a printed WIF into `dcrwallet`, and a live pool payout.
- **`sugar`, `advc`, `mgpc`, `mwc`, `cpu`, `lync`, `mbc`, `bcbo`, `urx`, `krgn`, `vips`, `pepew`,
  `juno`, `yda`** — Bitcoin-family rows, mainnet only, each with the version bytes read from the
  coin's own `chainparams.cpp` (the commit and lines are in `crates/addr/src/coins.rs`) and
  checked by decoding an address the chain issued (`validate.rs`). The derivation vectors for
  `sugar` and `juno` are the (WIF, address) pairs of those repositories' own `key_tests.cpp`. The
  rest have no published key pair, because their `key_tests.cpp` still holds Bitcoin, Dash or
  Qtum data, so for those the version bytes and the HRP rest on the chainparams and the on-chain
  address, and the key-to-address step rests on the shared P2PKH and SegWit encoders. Notes:
  `pepew` is a Dash fork (`P…`, WIF `0xcc`), not Kaspa-derived; `kerrigan`'s own tests keep Dash's
  address byte, so they were not used; `juno` is the transparent `t1…` form only, because Juno pays
  shielded Orchard addresses after the miner moves its coins; `yda` is Bitcoin's bytes exactly
  (YadaCoin's licence, the YOSL, was read for facts only, no code was taken); `mwc` is
  MinersWorldCoin, not MimbleWimbleCoin; `cpu` is CPUchain; `vips` is nearly idle (about 550 H/s
  network hashrate on 2026-12-05); `mbc`'s only address vector is a documentation example of
  the official ApiServer. **Not checked:** an import of a printed WIF into any of these wallets,
  and a live pool payout.
- **`nexa`** — Nexa, mainnet only, single-key form. The address is the CashAddr encoding (Kaspa's
  checksum, the `nexa` prefix) of `0x98 ‖ 0x17 ‖ 0x00 ‖ 0x51 ‖ 0x14 ‖ HASH160(0x21 ‖ compressed
  pubkey)`: the hash covers the one-byte push opcode as well as the key, which is why a Bitcoin
  HASH160 of the bare key gives a different address. Every address is 53 characters opening
  `nexa:nqtsq5g5`. The printed secret is a WIF (version 35, opening `6`). Other Nexa address types,
  such as the script vault, are valid Nexa addresses but are not claimed by detection. A Nexa
  wallet seeds from a BIP39 phrase, which this key is not part of, and `new --hd` does not apply.
  Sources, facts and vectors only (MIT): `gitlab.com/nexa/nexa@11bfbf90` `src/chainparams.cpp` and
  `src/cashaddrenc.h`, and the known-answer tests of `nexa/libnexa-ts@5cbf6a3f` (a WIF and a public
  key, each with its address). **Not checked:** importing a printed WIF into a Nexa wallet, and a
  live pool payout.
- **`prox`** — Proxima. The address is `a/` and the 64 lowercase hex characters of
  `BLAKE2b-256(0x00 ‖ Ed25519 public key)` (the holder id of a signature lock, `0x00` being the
  Ed25519 type byte), 66 characters with **no checksum**: a mistyped address is still well-formed
  and its funds are lost. The secret is the 32-byte RFC 8032 seed; `restore` also reads the 64-byte
  `seed ‖ public key` form Proxima's key store writes, and refuses one whose second half is not the
  seed's public key. Network-agnostic. Source, facts and vectors only (MIT):
  `lunfardo314/proxima@5c1817c6` `ledger/lock_signature.go`, `ledger/base/tx_signature.go` and
  `ledger/constraints_serde.go`. The known answers are a public key and holder id that the
  repository's own tutorial prints, and RFC 8032 test 1 for the seed-to-key step. Liveness: the
  repository was active on 2026-12-02, but no explorer or pool was reachable, so the chain is not
  independently confirmed. **Not checked:** importing a printed seed into a Proxima wallet.
- **`snap`** — Snap Coin. The address is the 32-byte Ed25519 public key read as a big-endian integer
  and written in lowercase base 36, with no prefix and **no checksum**: a mistyped address is still
  well-formed and its funds are lost. It is 49 or 50 characters for all but about one key in
  thirty, which is why no leading character is documented. The secret is the 32-byte RFC 8032
  seed, shown as hex and as the base-36 text Snap prints; `restore` reads either. Detection is
  the weakest arm of the classifier (shape only), so it runs last. Network-agnostic. Source, facts
  and vectors only (`MIT OR Apache-2.0`): `snap-coin/snap-coin@b4e68eec` `src/crypto/keys.rs` and
  `src/core/economics.rs`. The known answer is the `DEV_WALLET` public key and the address the
  README prints for it, plus RFC 8032 test 1 for the seed-to-key step. Liveness is only weakly
  shown: a pool lists the coin, and the reference crate was last updated 2026-03-29. **Not
  checked:** importing a printed key into a Snap wallet, and a live pool payout.
- **`iron`** — Iron Fish. Keys are Sapling-style Jubjub keys with Iron Fish's own personalization
  strings (BLAKE2b-512 `Iron Fish Money `, BLAKE2s-256 `Zcashivk`). The address is the 32-byte
  Jubjub encoding of `ivk · P` as 64 lowercase hex characters, with no diversifier, no prefix and
  **no checksum**: a mistyped address is still well-formed and its funds are lost. The secret is
  the 32-byte spending key as 64 hex. Detection is shape only (`forager-addr` carries no curve
  arithmetic), and a 64-hex private key pasted in place of an address has the same shape. The
  point arithmetic is this crate's own `num-bigint` code, variable-time and run once per key; the
  generators `G`, `H` and `P` are written as coordinates and BLAKE2s is written out in full, with no
  new dependency. Source, facts and vectors only (the reference repository is MPL-2.0, so no code was
  taken): `iron-fish/ironfish@c5c3c22b` `ironfish-rust/src/keys`, `ironfish-zkp/src/constants.rs`,
  and the two spending-key and address pairs of
  `ironfish/src/wallet/exporter/encoders/json.test.ts`. Liveness is uncertain: the repository was
  active on 2026-10-30, and Kryptex announced it would drop IRON on 2026-11-10. **Not checked:**
  importing a printed key into the official wallet, a mnemonic phrase, and a live pool payout.
- **`xcb`** — Core. Keys are Ed448 (RFC 8032) keys, with a clean-room `num-bigint` Edwards448 and
  SHAKE256 from the `shake` crate. The address is `cb`, two ICAN (ISO 13616) check digits and the
  last 20 bytes of the FIPS 202 SHA3-256 of the 57-byte public key, 44 lowercase hex characters;
  a wrong digit is refused. The secret is the 57-byte private key as 114 hex characters, so
  `Wallet::privkey` (32 bytes) is zero and `secret_hex` holds the key. Mainnet only. The one
  address vector is `go-core`'s `crypto/crypto_test.go`, which pins the check-digit rule and the
  hash; the Ed448 step is pinned by RFC 8032's first Ed448 vector, and the vector key's public key
  was also cross-checked against OpenSSL (Python `cryptography`). Source, facts and vectors only:
  the repository's CORE License was not met by taking code, and its GPL Ed448 package was not
  consulted. Liveness: Core mainnet was producing blocks when researched, but no explorer was
  re-queried at the end. **Not checked:** importing a printed key into a Core wallet, and a second
  independent address vector.
- **`mds`** — Midstate. The address is a reusable MSS (Merkle signature scheme) address, the first tree
  (index 0) of the official wallet's HD wallet at its default height of 10, so 1024 one-time
  signatures. It is 72 lowercase hex characters: the BLAKE3 hash of a pay-to-public-key script over
  the tree's root, then four bytes of the BLAKE3 hash of that hash; a wrong character is refused.
  The secret is the 24-word BIP39 phrase (empty passphrase), which the official wallet restores;
  `Wallet::privkey` holds its 32 bytes of entropy and `secret_hex` the same as hex. `restore`
  takes that hex, with an optional `@<height>` (1 to 20) for a tree of another height, or
  `--mnemonic`. **MSS is stateful.** A spend uses a leaf once and never again, so the wallet that
  spends must keep the leaf counter. This tool only makes the address, and the official wallet
  (`midstate wallet restore`, which rediscovers trees 0 to 3 of height 10) must own the key. Restore
  and spend only on a fully synced node: before each signature the wallet asks its node for the
  leaves the chain and mempool already used, and it does not sign without one. Keep one live copy,
  retire the old copy before a restore, and never sign from two copies. The network does not yet
  reject a reused leaf (`REUSE_ENFORCE_ACTIVATION_HEIGHT` is `u64::MAX` at the pinned commit). Building the height-10 tree is 1.2 billion BLAKE3 steps, spread
  over the cores: seconds to a few minutes. BLAKE3 is a clean-room single-chunk implementation in
  `forager-addr` (no new crate), checked against the official crate. Source, facts and vectors only
  (`ciphernom/midstate@68514c84`, GPL-3.0, no code taken): the derivation was pinned by vectors from
  a container build of the official wallet, eight tree seeds at heights 1 to 5, four phrase to seed
  vectors and one phrase to address vector at height 10 (an ignored test, run in release). The
  address of a real wallet minted by the official wallet was re-derived from its phrase. **Not
  checked:** a pool payout (the pool dialect is the miner's concern), and a spend.
- **`qu`, `pinch`** — Ethereum's address and key, unchanged (plain EIP-55, no chain-specific
  checksum). Quinvium is chain id 52401 and Pinch is 5261646; neither is a parameter here, because
  an Ethereum address is the same on every chain. The vectors are Ethereum's own (privkey 1 gives
  `0x7E5F…5Bdf`) and contract addresses read from each chain's repository or RPC, whose EIP-55
  checksum `validate.rs` verifies. Pinch has no public repository: its patch to core-geth was read
  for facts only.
- **`ryo`, `arq`, `c64`** — CryptoNote rows (prefixes `0x2ce192`, `0x2cca` and `0x1032`), standard
  address only. The view key follows Monero's rule (`keccak(spend)`, reduced), which is how a
  legacy Ryo, Arqma or C64 wallet derives it. A current Ryo wallet derives spend and view
  independently from a 16-byte seed, so a key made here restores in a Ryo wallet only as a spend
  and view key pair, not as a seed. The Ryo vector is the reference unit test's key pair and
  address (`tests/unit_tests/base58.cpp`). Arqma has no key-pair vector, so its prefix rests on
  the dev-fund addresses in `cryptonote_config.h`. C64's source embeds the dev-fund public keys
  and the matching address string; that address is also Wownero's donation address, so check it
  before trusting a C64 payout to a copy of it.
- **`firo`** — one of the two `(most keys)` rows. Version byte `0x52` puts the 25-byte payload
  astride the base58 boundary between digit 32 (`Z`) and digit 33 (`a`): the interval the payload
  can occupy lies 1.222% below that boundary and 98.778% above it, so 98.8% of keys render `a…` and
  1.2% render `Z…`. `restore 0000…003e --coin firo` mints `ZzzAu2nHnHNxMea5vbLyeD4nejtXDW57wY`, and
  `0x3e` = 62 is the *smallest* private key that does — every key from 1 to 61 renders `a…`, which
  is why minting from `0000…0001` alone never showed this. Both forms are ordinary Firo addresses.
- **`ftc`** — the other `(most keys)` row. Version byte `0x0e` puts the payload astride the base58
  boundary between `6` and `7`: about 91.1% of keys render `6…` and 8.9% render `7…`.
  `restore 0000…0012 --coin ftc` mints `71hVNf2AEEEgM1RPzGVnRDr2eF6DpC4VPe`. Both forms are ordinary
  Feathercoin addresses. Every other base58 row's version bytes pin the leading characters for
  every possible key.

**Testnet.** `--testnet` works where the coin defines one. `--legacy` renders the base58 form for a
SegWit-default coin (`btc`, `ltc`, `vtc`, `qtc`, `kcn`, `rin`, `lpepe`, `grs`, `scash`, `alpha`, `sugar`, `advc`, `mgpc`, `mwc`, `cpu`, `lync`, `mbc`, `bcbo`).

**Evrmore has no SLIP-44 coin type, so it has no `--hd` path.** Evrmore is a Ravencoin fork that
changed only the address version byte (33, rendering `E…`) and kept Ravencoin's WIF byte. SLIP-44
registers Ravencoin as 175 and Meowcoin as 1669 but lists no Evrmore row, so there is no standard
derivation path to offer. A single key is generated and printed as a WIF, like any other P2PKH row.

**Conflux has two address spaces, and this is the mining one.** A Conflux key has both a Core Space
address, `cfx:aa…`, and an eSpace address, `0x…`, and the two are different payout targets. Mining
rewards are paid in Core Space, and a Conflux pool rejects the eSpace spelling of the same key, so
`cfx` generates and detects only the Core Space form. The derivation is Ethereum's keccak160 with
the leading four bits forced to `0001`, which is how Conflux marks a user address as distinct from
a contract or a builtin; the encoding is the CashAddr checksum under CIP-37's own base32 alphabet.
The network prefix is part of the checksum, so a mainnet address does not decode as a testnet one.

**Kadikama runs SegWit, but pays out in base58.** Kadikama Core activates SegWit at height 0 and
Taproot from genesis, so a `kad1…` address is valid on the chain. `kad` is nonetheless registered
as P2PKH, because the `K…` form is what the network issues: Kadikama's own site names
"K-addresses" as a defining property of the chain, and every miner address on the official pool
decodes to version 45. Generate the form a pool will credit. This tool does not produce `kad1…`,
and `forager-addr` reports one as unrecognized rather than guessing.

**Some rows share another coin's address bytes.** A chain that copied its parent's version and WIF
bytes mints the same address for the same key, and no encoding can tell the two apart:

- `qtc` is Bitcoin's (`bc1q…` and `1…`), and so is `scash --legacy` (`1…`).
- `rtm`, `avn` and `xbtx` are Ravencoin's (`R…`, WIF `0x80`).
- `vrsc`, and `rin --legacy`, are Komodo's (`R…`, WIF `0xbc`).
- `xvg` and `dnr` are Dogecoin's (`D…`, WIF `0x9e`).
- `zcl` is Zcash's, BitcoinZ's and Zero's (`t1…`).
- `yec` and `glink` are each other's (`s1…`).
- `lpepe --legacy` is Litecoin's (`L…`, WIF `0xb0`).

The address is valid on both chains, and only the chain you send on decides which one pays. Check
which chain you are paying before you paste one. `forager-addr` reports the family, never the coin.

**Several rows run SegWit but pay out in base58.** Feathercoin (`ftc`), Bitcore (`btx`), Garlicoin
(`grlc`), Yenten (`ytn`), Avian (`avn`), Litecoin Cash (`lcc`), LitecoinZ (`ltz`) and Verge (`xvg`)
each set a `bech32_hrp` in their chain parameters, but every coinbase and pool payout found on their
chains is the base58 form. These rows are P2PKH for the reason given for Kadikama above. Kylacoin
(`kcn`) and Rincoin (`rin`) pay out in both forms, and Qubitcoin (`qtc`) and LuckyPepe (`lpepe`)
mostly in bech32, so those four are SegWit v0 rows with a `--legacy` form.

**Two SLIP-44 numbers are left out on purpose.** SLIP-44 registers Raptoreum as 10226, but
Raptoreum Core derives at coin type 200, so `rtm` has no `--hd` path: neither number restores in
both places. Gemlink's source sets coin type 407, which SLIP-44 registers to HDDCash, so `glink`
has none either.

## HD purposes

`--hd` derives from a BIP39 mnemonic at `m/<purpose>'/<slip44>'/<account>'/0/<index>`.

A **freshly generated** phrase is always 24 words (256 bits of entropy — the strongest length BIP39
defines). A phrase you **supply** for restore may be any length BIP39 defines: 12, 15, 18, 21 or 24
words. Generate strong, accept anything the spec allows. A BIP39 `--passphrase` may be any Unicode
string; it is NFKD-normalized as the spec requires, so a non-ASCII passphrase derives the same
address here as in any other standard wallet.

| `--purpose` | Aliases | Path | Address | Applies to |
|---|---|---|---|---|
| `bip44` | `44`, `legacy`, `p2pkh` | `m/44'` | base58check P2PKH, or EIP-55 for Ethereum-family | every HD coin |
| `bip84` | `84`, `segwit`, `p2wpkh` | `m/84'` | native SegWit v0 | SegWit-family coins |
| `bip86` | `86`, `taproot`, `p2tr` | `m/86'` | Taproot key-path | SegWit- and Taproot-family coins |

Without `--purpose`, each coin uses the purpose whose address type matches its single-key output —
so `new --coin btc` and `new --hd --coin btc` return the same **kind** of address.

```sh
forager-wallet new --hd --coin btc                    # m/84'/0'/0'/0/0  → bc1q…
forager-wallet new --hd --coin btc --purpose taproot  # m/86'/0'/0'/0/0  → bc1p…
forager-wallet new --hd --coin btc --purpose legacy   # m/44'/0'/0'/0/0  → 1…
forager-wallet new --hd --all --account 1 --index 5   # every HD coin, one mnemonic
```

Asking for a purpose a coin's family cannot encode is an error, never a wrong address:

```
$ forager-wallet new --hd --coin doge --purpose bip84
error: coin 'doge' has no bip84 address form
```

## Generating an address from a key or mnemonic you already have

`restore` re-derives an address from a secret you hold. It never invents key material and prints no
secret you did not supply.

```sh
# From the raw 64-character hex private key
forager-wallet restore 0000…0001 --coin btc

# From the WIF this tool prints — the same string, read back
forager-wallet restore KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn --coin btc

# From a BIP39 mnemonic, at the standard path (12, 15, 18, 21 or 24 words)
forager-wallet restore --mnemonic "<your mnemonic>" --coin btc
forager-wallet restore --mnemonic "<your mnemonic>" --coin btc --purpose taproot
forager-wallet restore --mnemonic "<your mnemonic>" --all --account 1 --index 5
```

A rejected mnemonic says what is actually wrong with it — which word, at which position, or which
illegal word count — rather than a blanket verdict on the whole phrase:

```
$ forager-wallet restore --mnemonic "abandon abandon abandon abandon abandon abandom abandon abandon abandon abandon abandon about" --coin btc
error: invalid BIP39 mnemonic: word 6 ("abandom") is not in the BIP-39 English word list (words are lowercase, and only these 2048 are valid)
```

All three accept `--testnet` and `--legacy` where the coin supports them, and work with a custom
`--coin family:params` token too. `inspect` and `address` are older names for the single-key form
and still work.

This is also how you check a generated address: mint one, then restore from the secret and confirm
the two addresses match.

## Coins not in the table: custom tokens

`--coin <family>:<params>` builds an address with a KAT-gated encoder and **your** parameters. Use
it for any coin whose address scheme is one of the families above.

> **A custom token is UNVERIFIED.** No known-answer test covers your parameters, so nothing checks
> that you read them correctly. The tool prints a warning and you must verify the address before
> mining to it.

A token sets **bytes, not hashes.** `p2pkh:` always hashes the pubkey with Bitcoin's HASH160 and
checksums with Bitcoin's SHA256d — right for a Bitcoin-derived chain, wrong for Groestlcoin, whose
base58check checksum is a double Groestl-512 (`Groestlcoin/groestlcoin`, `src/groestlcoin-hash.cpp`
and `src/hash.h`). That substitution sits *inside* base58check, below the address layer, so the WIF
comes out as wrong as the address and no `ver=` repairs either. Use the `grs` row instead. Decred is not expressible at all: it
hashes with BLAKE-256 and its address version is two bytes where `ver=` takes one, so it has its
own family: use `--coin dcr` or `decred:`. The `segwit:`
token's `--legacy` form and its WIF inherit the same assumption.

### Grammar

```
--coin p2pkh:ver=<byte>,wif=<byte>[,uncompressed]
--coin segwit:hrp=<str>,wif=<byte>[,ver=<byte>]
--coin taproot:hrp=<str>
--coin cryptonote:net=<int>[,net_test=<int>]
--coin kaspa:prefix=<str>
--coin ethereum:
--coin conflux:prefix=<str>
--coin ergo:
--coin alephium:
--coin xdag:
--coin warthog:
--coin epic:
--coin noid:
--coin quantus:
--coin nock:
--coin xelis:
--coin neb:
--coin tari:
--coin groestlcoin:
--coin quai:
--coin zano:
--coin decred:
```

Integers are decimal or `0x`-prefixed hex. An unrecognised parameter is rejected rather than
ignored:

```
$ forager-wallet new --coin p2pkh:ver=0x4c,bogus=1
error: bad coin token: family 'p2pkh' has no 'bogus=' parameter
```

### Finding the parameters

For any Bitcoin-derived coin, read them from the project's own `chainparams.cpp` — never from a
block explorer or a forum post:

```
base58Prefixes[PUBKEY_ADDRESS] → ver=   (the P2PKH version byte)
base58Prefixes[SECRET_KEY]     → wif=   (the WIF byte)
bech32_hrp                     → hrp=   (SegWit / Taproot human-readable part)
```

Modern Bitcoin Core forks moved these to `src/kernel/chainparams.cpp`. Read the **mainnet** class
(`CMainParams`), not testnet.

### Worked examples

Each address below is for the test key
`0000000000000000000000000000000000000000000000000000000000000001` and was produced by the command
shown, so you can reproduce them exactly.

**Dash** — `PUBKEY_ADDRESS=76 (0x4c)`, `SECRET_KEY=204 (0xcc)`, `dashpay/dash`:

```sh
$ forager-wallet inspect 0000…0001 --coin p2pkh:ver=0x4c,wif=0xcc
XmN7PQYWKn5MJFna5fRYgP6mxT2F7xpekE
```

**DigiByte** — `bech32_hrp="dgb"`, `SECRET_KEY=128 (0x80)`, `PUBKEY_ADDRESS=30 (0x1e)`,
`DigiByte-Core/digibyte` (`src/kernel/chainparams.cpp`):

```sh
$ forager-wallet inspect 0000…0001 --coin segwit:hrp=dgb,wif=0x80,ver=0x1e
dgb1qw508d6qejxtdg4y5r3zarvary0c5xw7kmudfnm
```

**Neoxa** — `PUBKEY_ADDRESS=38 (0x26)`, `SECRET_KEY=112 (0x70)`, `NeoxaChain/Neoxa`:

```sh
$ forager-wallet inspect 0000…0001 --coin p2pkh:ver=0x26,wif=0x70
GUXByHDZLvU4DnVH9imSFckt3HEQ5cFgE5
```

**A CryptoNote fork** — the network prefix is `CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX` in the
project's `cryptonote_config.h` (Wownero's is 4146, `wownero-project/wownero`
`src/cryptonote_config.h`). The token keeps Monero's keys and 25-word seed, so it fits a fork
that kept them, and not Zano, whose prefix 197 renders the same `Zx…` over different keys: use
`--coin zano`.

```sh
$ forager-wallet inspect 0000…0001 --coin cryptonote:net=4146
Wo3LCzLgz9UfjxvvnypP2e8LU1ibmAxDkKYti8jNkuseccSWJnHcz3jSh5gFDmazLoSxLuKU6G8pr6WL4cJDTrAk1cmFW5utL
```

**Bitcoin Taproot** — the `taproot:` family with Bitcoin's HRP:

```sh
$ forager-wallet inspect 0000…0001 --coin taproot:hrp=bc
bc1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5sspknck9
```

### When a custom token will NOT work

A token reuses an existing family's **framing**, not just its alphabet. If the coin's address
construction differs in any way beyond the parameters above, the token produces a well-formed
string that is not a valid address for that chain.

- **Nexa** looks CashAddr-like, but its payload framing differs from the Kaspa family, so
  `kaspa:prefix=nexa` yields a valid-looking address that Nexa will not credit.
- **Radiant** uses a scheme no family here models. **Iron Fish** is not supported at all; see
  [Not supported, and why](#not-supported-and-why).
- **Quai** scopes addresses to a shard and a ledger, so an EIP-55 address from `ethereum:` lands
  in the wrong zone 511 times in 512. Use `--coin quai` or `quai:`, which only print a Cyprus1
  Quai-ledger address.
- A coin whose legacy P2PKH parameters equal Bitcoin's (Radiant is `ver=0`, `wif=128`) produces
  addresses indistinguishable from Bitcoin's, which also defeats the payout-address pre-flight
  check in the Forager miner.

For those, the address family has to be implemented and KAT-gated. Open an issue rather than
guessing a token.

## Not supported, and why

These coins have been asked for and are deliberately **not** in the coin table, so `list` does not
show them and no `--coin` value or custom token reaches them. Generate their addresses with the
official wallet named here, not with this tool.

| Coin | Why not | Use instead |
|---|---|---|
| Abelian (ABEL) | Its addresses are post-quantum lattice keys, and no licensed, audited implementation of its key scheme exists outside the project's own wallet. Reimplementing it here would be the only check of itself. | Abelian Desktop Wallet Pro, or `abewalletmlp` |
| Iron Fish (IRON) | The network went into maintenance mode in April 2026 ([Iron Fish Foundation, 2026-04-20](https://ironfish.network/learn/blog/2026-04-20)), and on 2026-10-30 an inflation vulnerability was disclosed, after which support for the network ended. New payout addresses on that chain are not something to encourage. | The official Iron Fish wallet, if you must |
| Ryo (RYO) | It is CryptoNote-framed, but its key scheme is not Monero's, so neither the `cryptonote:` token nor any row here derives its keys or its seed correctly. | The official Ryo wallet |
| Luxcoin (LUX) | The chain is inactive: there is no live network to pay out on. | — |

A coin listed here can move into the table only the way every row did: from the coin's own source
at a named commit, with known-answer vectors from its reference code, and a live address that the
row decodes.

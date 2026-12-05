//! Static coin registry: the address-family parameters for every coin Forager can generate a
//! payout address for.
//!
//! A row carries only [`FamilyParams`]; the high-level [`Family`] is *derived* from it by
//! [`FamilyParams::family`]. Storing both would let a copy-pasted row claim one family while
//! encoding another — a mislabel that reaches the pool-payout warning in
//! `forager::wallet_preflight` — so the discriminant has exactly one source.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

/// High-level address family — one variant per address construction algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// Bitcoin-style P2PKH: `BASE58CHECK(version ‖ HASH160(compressed_or_uncompressed_pubkey))`.
    /// Detection also answers this family for a Groestlcoin P2PKH address, whose base58check
    /// checksum is double Groestl-512 instead of double SHA-256 (see [`FamilyParams::Groestlcoin`]).
    P2pkh,
    /// Bitcoin-style SegWit v0 P2WPKH (bech32) with an optional P2PKH legacy path. Groestlcoin
    /// ([`FamilyParams::Groestlcoin`]) is in this family too: its bech32 address is Bitcoin's
    /// construction, and only its legacy path and WIF change the base58check hash.
    SegwitV0,
    /// Bitcoin-style Taproot P2TR (bech32m key-path only, BIP340/341/350).
    Taproot,
    /// Ethereum-family: EIP-55 checksummed `0x`-prefixed 20-byte address derived from the
    /// uncompressed pubkey via keccak256. Quai ([`FamilyParams::Quai`]) is in this family: its
    /// address is the same string, and only its shard and ledger rules differ.
    Ethereum,
    /// CryptoNote (Monero / XMR): curve25519 + dual spend/view keys.
    CryptoNote,
    /// Kaspa-family (Kaspa, Karlsen, …): raw BIP340 x-only pubkey (no Taproot tweak) encoded with
    /// the CashAddr-style scheme from `kaspa-addresses` (`<prefix>:<payload><8-char checksum>`).
    KaspaAddr,
    /// Ergo P2PK: `Base58(prefix_byte ‖ compressed_pubkey ‖ Blake2b256(..)[..4])`.
    Ergo,
    /// Alephium P2PKH: `Base58(0x00 ‖ Blake2b256(compressed_pubkey))` — no checksum, network-agnostic.
    Alephium,
    /// XDAG modern account address: `Base58Check(HASH160(compressed_pubkey))` — Bitcoin's hash160
    /// + Base58Check but with NO version byte, network-agnostic.
    Xdag,
    /// Warthog (WART): `HEX(HASH160(compressed_pubkey) ‖ SHA256(HASH160(..))[0..4])` — the same
    /// hash160 payload as [`Family::Xdag`], rendered as bare lowercase hex under a **single**
    /// SHA-256 checksum instead of Base58Check's double. No version byte, no prefix,
    /// network-agnostic; always 48 characters.
    Warthog,
    /// Epic Cash epicbox address: `Base58Check([0x01, 0x00] ‖ compressed_pubkey)` followed by
    /// `@<relay domain>`. Mainnet only here; the base58 part is 52 characters and begins `es`.
    Epic,
    /// Conflux Core Space (CIP-37): the keccak160 of the uncompressed pubkey with its leading four
    /// bits forced to `type.user`, encoded with the CashAddr checksum under CIP-37's own base32
    /// alphabet as `<prefix>:<payload><8-char checksum>`.
    ///
    /// Not [`Family::Ethereum`], although the key and the hash are the same. Conflux has two
    /// address spaces: eSpace takes the `0x…` form, and Core Space — the one mining pays out to —
    /// takes this one. A pool that wants a Core Space address rejects the eSpace spelling of the
    /// same key, so the two cannot share a family.
    Conflux,
    /// Parano1d (NOID): `bech32m("o", H)`, where `H` is a 32-byte Poseidon2b digest of the spend
    /// secret over GF(2^128). No curve, no public key and no version byte: the address is a hash of
    /// the secret itself, and ownership is proved in zero knowledge rather than by a signature.
    /// Always 60 characters, `o1…`, network-agnostic.
    Noid,
    /// Quantus Network: SS58 with network prefix 189, over `Poseidon2(ML-DSA-87 public key)`. No
    /// curve in the classical sense and no checksum byte beyond SS58's own two. Always 49 or 50
    /// characters, `qz…`, network-agnostic.
    Quantus,
    /// Nockchain (NOCK): the v1 payee hash, `base58(a + b p + c p^2 + d p^3 + e p^4)` of the Tip5
    /// digest of the Cheetah public key, over the Goldilocks prime `p`. 40 to 55 characters,
    /// network-agnostic, and **no checksum**: see [`crate::codec::nock`]. The legacy v0 form, the
    /// base58 of the 97-byte public key, is not modelled.
    Nock,
    /// Xelis (XEL): classic bech32 (not bech32m) with `:` in place of the `1` separator, over
    /// `compressed_ristretto(s^-1 * H) ‖ type`, where `s` is the curve25519 private scalar and `H`
    /// the Pedersen blinding generator. Type `0x00` is a normal address (63 characters, `xel:` on
    /// mainnet, `xet:` on testnet); type `0x01` carries extra data after it.
    Xelis,
    /// Neural Engine Byte (NEB): `bech32m("neb", BLAKE3(ed25519 public key))`, with a 32-byte
    /// payload and **no** witness version. 62 characters, `neb1…`, network-agnostic.
    Neb,
    /// Tari (XTM): the dual address `network ‖ features ‖ view key ‖ spend key ‖ [payment id] ‖
    /// DammSum`, both keys compressed Ristretto255 points, written as three separately base58-encoded
    /// parts (the network byte, the features byte, the rest). See [`crate::codec::tari`]. A mainnet
    /// one-sided address is 91 characters and opens `12`; the default (interactive and one-sided)
    /// form opens `14`.
    Tari,
    /// Zano (ZANO): CryptoNote block-base58 of `varint(prefix) ‖ spend public ‖ view public [‖
    /// flags] ‖ Keccak-256[..4]` over ed25519 keys, with prefix [`ZANO_ADDRESS_PREFIX`] (`Zx…`, no
    /// flags byte) or [`ZANO_AUDITABLE_ADDRESS_PREFIX`] (`aZx…`, flags `0x01`). The layout is
    /// CryptoNote's, but the keys come from a seed and a 26-word phrase no CryptoNote wallet reads,
    /// so it is its own family: a Monero address is not a Zano payout.
    Zano,
    /// QRL (Quantum Resistant Ledger): `Q` and 78 hex characters encoding `descriptor(3) ‖
    /// SHA256(descriptor ‖ XMSS root ‖ public seed) ‖ checksum(4)`, where the checksum is the last
    /// four bytes of SHA-256 over the 35 bytes before it (`theQRL/qrllib` `src/qrl/qrlHelper.h`).
    Qrl,
    /// Decred (DCR): `Base58([0x07, 0x3f] ‖ RIPEMD160(BLAKE256(compressed_pubkey)) ‖
    /// BLAKE256(BLAKE256(..))[..4])`, a 26-byte string beginning `Ds`. The hash is BLAKE-256 (14
    /// rounds), the version is two bytes, and only the mainnet ECDSA-secp256k1 pay-to-pubkey-hash
    /// form is modelled.
    Decred,
    /// Nexa (NEXA): a CashAddr-style `nexa:` address (the Kaspa checksum, bech32's alphabet) whose
    /// payload is the script-template form of a pay-to-public-key-template output,
    /// `0x98 ‖ 0x17 ‖ 0x00 ‖ 0x51 ‖ 0x14 ‖ HASH160(0x21 ‖ compressed_pubkey)`. 53 characters
    /// opening `nexa:nqtsq5g5`. Only that single-key form is modelled.
    Nexa,
    /// Proxima (PROX): `a/` and the 64 lowercase hex characters of `BLAKE2b-256(0x00 ‖ ed25519
    /// public key)`, the holder id of a signature lock. No checksum and no network prefix, 66
    /// characters in all.
    Proxima,
    /// Snap Coin (SNAP): the 32-byte Ed25519 public key as a lowercase base-36 integer, 49 or 50
    /// characters for all but about one key in thirty. No prefix and **no checksum**.
    Snap,
    /// Iron Fish (IRON): the 32-byte Jubjub encoding of `ivk · P` as 64 lowercase hex characters.
    /// No diversifier, no prefix and **no checksum**.
    IronFish,
    /// Core Coin (XCB): `cb`, two ICAN check digits and the last 20 bytes of the SHA3-256 of an
    /// Ed448 public key, 44 lowercase hex characters in all.
    Core,
    /// Midstate (MDS): the BLAKE3 hash of a spending script and a four-byte BLAKE3 checksum, 72
    /// lowercase hex characters. The payout wallet is a reusable MSS address.
    Midstate,
}

/// Zano's normal-address network prefix, `0xc5` (`Zx…`): `CURRENCY_PUBLIC_ADDRESS_BASE58_PREFIX`
/// in `hyle-team/zano@d49f34aa` `src/currency_core/currency_config.h` L28.
pub const ZANO_ADDRESS_PREFIX: u64 = 0xc5;

/// Zano's auditable-address network prefix, `0x98c8` (`aZx…`):
/// `CURRENCY_PUBLIC_AUDITABLE_ADDRESS_BASE58_PREFIX`, the same file L31.
pub const ZANO_AUDITABLE_ADDRESS_PREFIX: u64 = 0x98c8;

/// Groestlcoin's bech32 HRP on mainnet, `grs`. Source: `Groestlcoin/groestlcoin@17a57752`
/// `src/kernel/chainparams.cpp` L182 (`bech32_hrp`).
pub const GROESTLCOIN_HRP: &str = "grs";

/// Groestlcoin's bech32 HRP on testnet, `tgrs`: the same file, L273.
pub const GROESTLCOIN_HRP_TESTNET: &str = "tgrs";

/// Groestlcoin's mainnet P2PKH version byte, 36 (`F…`): the same file, L176
/// (`base58Prefixes[PUBKEY_ADDRESS]`).
pub const GROESTLCOIN_P2PKH_VERSION: u8 = 36;

/// Groestlcoin's testnet P2PKH version byte, 111 (`m…`/`n…`): the same file, L267.
pub const GROESTLCOIN_P2PKH_VERSION_TESTNET: u8 = 111;

/// Groestlcoin's mainnet WIF byte, 128: the same file, L178 (`base58Prefixes[SECRET_KEY]`).
pub const GROESTLCOIN_WIF: u8 = 0x80;

/// Groestlcoin's testnet WIF byte, 239: the same file, L269.
pub const GROESTLCOIN_WIF_TESTNET: u8 = 0xef;

/// The first byte of a Quai address in the Cyprus1 zone: region 0 in the high nibble, zone 0 in the
/// low one. Source: `dominant-strategies/go-quai@6561a9f8` `common/address.go`
/// (`AddressBytes.Location`), and quais.js `src/constants/zones.ts` (`Zone.Cyprus1 = '0x00'`).
pub const QUAI_ZONE_CYPRUS1: u8 = 0x00;

/// The second byte of a Quai-ledger address is at most this value; above it the address is in the
/// Qi (UTXO) ledger. Source: the same `common/address.go`, `IsInQuaiLedgerScope` (`a[1] <= 127`).
pub const QUAI_LEDGER_MAX_SECOND_BYTE: u8 = 0x7f;

/// Whether a 20-byte Quai address can take a mining payout from this tool: Cyprus1 zone and the
/// Quai ledger. Any other address is a valid Quai address in another shard or ledger, which a
/// Cyprus1 pool cannot pay.
pub fn quai_payout_scope(addr: &[u8; 20]) -> bool {
    addr[0] == QUAI_ZONE_CYPRUS1 && addr[1] <= QUAI_LEDGER_MAX_SECOND_BYTE
}

/// Human-readable part of a mainnet Xelis address. Source: `xelis-project/xelis-blockchain@db59b5c2`
/// `xelis_common/src/config.rs` (`PREFIX_ADDRESS`).
pub const XELIS_HRP: &str = "xel";

/// Human-readable part of every non-mainnet Xelis address: `TESTNET_PREFIX_ADDRESS` in the same
/// file. `Address::from_string` accepts exactly these two HRPs.
pub const XELIS_HRP_TESTNET: &str = "xet";

/// The character between a Xelis address's HRP and its data: `SEPARATOR` in
/// `xelis_common/src/crypto/bech32.rs`. BIP173 uses `1`.
pub const XELIS_SEPARATOR: char = ':';

/// Network byte of a mainnet Tari address: `Network::MainNet.as_byte()` in
/// `tari-project/tari@ae2296bc` `common/src/configuration/network.rs`. Only mainnet is modelled.
pub const TARI_NETWORK_MAINNET: u8 = 0x00;

/// SS58 network prefix of a Quantus address: `Ss58AddressFormat::custom(189)` in quantus-cli
/// `src/cli/address_format.rs`. 189 is above 63, so SS58 spells it as two prefix bytes.
pub const QUANTUS_SS58_PREFIX: u16 = 189;

/// Version bytes of a mainnet Decred pay-to-pubkey-hash (ECDSA secp256k1) address, which spell
/// `Ds`. Source: `decred/dcrd` `chaincfg/mainnetparams.go`, `PubKeyHashAddrID`.
pub const DECRED_P2PKH_VERSION: [u8; 2] = [0x07, 0x3f];

/// Version bytes of a mainnet Decred WIF, which spell `Pm`: `PrivateKeyID` in `decred/dcrd`
/// `chaincfg/mainnetparams.go`.
pub const DECRED_WIF_VERSION: [u8; 2] = [0x22, 0xde];

/// The signature-type byte of an ECDSA secp256k1 key in a Decred WIF (`dcrec.STEcdsaSecp256k1`).
pub const DECRED_WIF_SIG_ECDSA: u8 = 0;

/// Network prefix of a Nexa mainnet address: `strNetworkID` and `cashaddrPrefix` in
/// `gitlab.com/nexa/nexa` `src/chainparams.cpp`.
pub const NEXA_PREFIX: &str = "nexa";

/// The first payload bytes of a Nexa pay-to-public-key-template address, before the 20-byte key
/// hash: the address type `0x98` (script template, `19 << 3`), the length `0x17` of the
/// serialised template script, `OP_0` (no group), `OP_1` (the well-known template id of a
/// single-key spend) and the `0x14` push of the 20-byte hash. Source: `src/cashaddrenc.cpp` and
/// `src/script/standard.cpp` of the same repository, and the vectors in `nexa/libnexa-ts`.
pub const NEXA_P2PKT_HEADER: [u8; 5] = [0x98, 0x17, 0x00, 0x51, 0x14];

/// The `a/` that opens a Proxima address, the "address" form of a signature-lock holder id:
/// `lunfardo314/proxima` `ledger/constraints_serde.go`.
pub const PROXIMA_PREFIX: &str = "a/";

/// Hex characters of a Proxima holder id, a 32-byte BLAKE2b-256 digest.
pub const PROXIMA_HEX_LEN: usize = 64;

/// The two lengths of a Snap address that all but about one key in thirty has: 32 bytes written in
/// base 36 need 49 or 50 characters unless the key's leading byte is small.
pub const SNAP_ADDRESS_LENS: [usize; 2] = [49, 50];

/// Hex characters of an Iron Fish public address, a 32-byte Jubjub point encoding.
pub const IRONFISH_ADDRESS_HEX_LEN: usize = 64;

/// WIF version byte of a Nexa mainnet private key (`SECRET_KEY`, 35), which opens `6`.
pub const NEXA_WIF_VERSION: u8 = 35;

/// Human-readable part of a Parano1d (NOID) address. The reference node has exactly one, and uses it
/// on every network: `ignotusnemo/parano1d@52938433` `noid_poseidon2b/src/primitives.rs`
/// `ADDRESS_HRP`.
pub const NOID_HRP: &str = "o";

/// Version bytes of a mainnet Epic Cash epicbox address (`[0x01, 0x00]`). Source:
/// `EpicCash/epic-wallet` `libwallet/src/epicbox_address.rs` (`version_bytes`).
pub const EPICBOX_VERSION: [u8; 2] = [0x01, 0x00];

/// The epicbox relay domain appended to a printed address. The default relay, with no port: the
/// pool accepts only an absent port or 443.
pub const EPICBOX_DEFAULT_DOMAIN: &str = "epicbox.epiccash.com";

/// Payload bytes in a Parano1d (NOID) address: one Poseidon2b digest, two GF(2^128) lanes.
pub const NOID_ADDRESS_LEN: usize = 32;

/// Human-readable part of a Neural Engine Byte (NEB) address. There is one, on every network:
/// `SilasEigen/neb@v1.0.9` `node/crates/neb-wallet/src/address.rs`.
pub const NEB_HRP: &str = "neb";

/// Payload bytes in a NEB address: the lock, `BLAKE3(public key)`.
pub const NEB_ADDRESS_LEN: usize = 32;

/// Per-coin parameters that parameterise the address-derivation algorithm.
///
/// The base58 version prefix is a **byte slice**, not a single byte: Bitcoin-family coins use one
/// byte, and Zcash-family transparent addresses use two (e.g. `0x1C,0xB8` → `t1…`).
#[derive(Debug, Clone, Copy)]
pub enum FamilyParams {
    /// P2PKH parameters.
    ///
    /// A row carries the *bytes* only.  The two hash primitives are fixed by the encoder and are
    /// not expressible here: `families::p2pkh` hashes the pubkey with HASH160 (SHA-256 then
    /// RIPEMD-160), and [`crate::codec::base58::encode_check`] checksums with the first four bytes
    /// of double-SHA-256.  Every coin in [`COINS`] is a Bitcoin derivative that keeps both, so no
    /// row here is wrong — but the pair is an *assumption*, and it is the one thing a
    /// [`parse_token`] `p2pkh:` token cannot restate.  Two shipping chains break it:
    ///   - **Groestlcoin** keeps HASH160 unchanged (`src/hash.h`, `CHash160` = SHA-256 +
    ///     RIPEMD-160) but replaces the base58check checksum: `src/base58.cpp`'s
    ///     `EncodeBase58Check` calls `XCoin::HashForAddress`, which `src/groestlcoin.h` aliases to
    ///     `HashGroestl` — Groestl-512 applied twice, the first 32 bytes of the second digest
    ///     (`src/groestlcoin-hash.cpp`).  The patch is in base58 itself, so every base58check
    ///     string differs, address and WIF alike.  Its `PUBKEY_ADDRESS` is 36 and `SECRET_KEY` 128
    ///     (`src/kernel/chainparams.cpp`), which is exactly why `p2pkh:ver=0x24,wif=0x80` looks
    ///     plausible.  Source: `Groestlcoin/groestlcoin`.
    ///   - **Decred** changes both: `Hash160` is `ripemd160(blake256(·))` (`decred/dcrd`
    ///     `dcrutil/hash160.go` over `chaincfg/chainhash/hashfuncs.go`'s `HashB`), and the
    ///     checksum is double-BLAKE-256 over a *two*-byte version (`decred/base58`
    ///     `base58check.go`, `CheckEncode(input []byte, version [2]byte)`; mainnet
    ///     `PubKeyHashAddrID` is `0x07,0x3f` → `Ds…`).  Decred has its own
    ///     family, [`FamilyParams::Decred`], because this one cannot express it.
    ///
    /// Neither can be expressed by a `P2pkh` row. Groestlcoin has its own variant,
    /// [`FamilyParams::Groestlcoin`], and its own `grs` row; Decred has its own family,
    /// [`FamilyParams::Decred`]. The defence
    /// for the runtime escape hatch is the [`TokenSyntax::caveat`] on the `p2pkh` grammar row,
    /// which the CLI prints and which points a Groestlcoin user at `grs`.
    P2pkh {
        /// Version prefix for mainnet addresses (e.g. `[0x00]` for BTC, `[0x1E]` for DOGE,
        /// `[0x1C, 0xB8]` for a Zcash-family t-address).
        version: &'static [u8],
        /// Version prefix for testnet addresses, or `None` if testnet is not supported.
        version_testnet: Option<&'static [u8]>,
        /// WIF prefix byte for mainnet private-key export.
        wif: u8,
        /// Whether to use compressed pubkeys (almost always `true` for modern coins).
        compressed: bool,
    },
    /// SegWit v0 P2WPKH parameters.  The P2PKH version bytes enable the optional legacy path.
    SegwitV0 {
        /// bech32 HRP for mainnet (e.g. `"bc"` for Bitcoin).
        hrp: &'static str,
        /// bech32 HRP for testnet, or `None` if testnet is not supported.
        hrp_testnet: Option<&'static str>,
        /// WIF prefix byte for mainnet private-key export.
        wif: u8,
        /// P2PKH version prefix for mainnet (used by `address_from_secret_kind(..., legacy=true)`).
        p2pkh_version: &'static [u8],
        /// P2PKH version prefix for testnet (used by the legacy path on testnet).
        p2pkh_version_testnet: Option<&'static [u8]>,
    },
    /// Taproot P2TR parameters (key-path spend only, BIP340/341/350).
    Taproot {
        /// bech32m HRP for mainnet (e.g. `"prl"` for Pearl, `"bc"` for Bitcoin).
        hrp: &'static str,
        /// bech32m HRP for testnet, or `None` if testnet is not supported.
        hrp_testnet: Option<&'static str>,
        /// WIF prefix byte the coin's wallet imports the key with on mainnet, or `None` to print
        /// the key as raw hex only.
        wif: Option<u8>,
        /// WIF prefix byte for testnet, or `None` to print the key as raw hex only.
        wif_testnet: Option<u8>,
    },
    /// Ethereum-family: no per-network parameters at the key level (address is network-agnostic).
    Ethereum,
    /// CryptoNote network prefix, written as an unsigned-LEB128 varint (so multi-byte fork
    /// prefixes such as Zephyr's `0x6241d18c0` encode correctly).
    CryptoNote {
        /// Network prefix (varint) for mainnet addresses.
        network_byte: u64,
        /// Network prefix for testnet addresses, or `None` if testnet is not supported.
        network_byte_testnet: Option<u64>,
    },
    /// Salvium Carrot: a CryptoNote address (same encoding, same family) whose two public keys
    /// come from the Carrot key hierarchy over the legacy spend secret, not from the Monero one.
    /// The legacy address of the same secret is still valid on chain under its own prefix, so both
    /// are recorded: detection accepts either, and the wallet's `--legacy` renders the old one.
    Carrot {
        /// Carrot network prefix (varint) for mainnet addresses (`SC1…`).
        network_byte: u64,
        /// The legacy CryptoNote prefix of the same chain (`SaLv…`).
        legacy_network_byte: u64,
    },
    /// Kaspa-family address prefix parameters.
    KaspaAddr {
        /// CashAddr-style prefix for mainnet (e.g. `"karlsen"`, `"kaspa"`).
        prefix: &'static str,
        /// Prefix for testnet, or `None` if testnet is not supported.
        prefix_testnet: Option<&'static str>,
    },
    /// Ergo has no per-coin parameters — the network/address-type bytes are protocol constants.
    Ergo,
    /// Alephium has no per-coin parameters — the address is network-agnostic.
    Alephium,
    /// XDAG has no per-coin parameters — the address is network-agnostic (no version byte).
    Xdag,
    /// Warthog has no per-coin parameters — the address is network-agnostic (no version byte, no
    /// prefix). The node uses the same encoding on testnet.
    Warthog,
    /// Epic has no per-coin parameters: the version bytes are the protocol constant
    /// [`EPICBOX_VERSION`] and only mainnet is supported.
    Epic,
    /// Conflux Core Space: the network prefix that precedes the `:`, per network.
    ///
    /// CIP-37 fixes the version byte at `0x00` for every address it defines, so the prefix is the
    /// only per-network parameter. It is part of the checksum, which is what makes a mainnet
    /// address fail to decode as a testnet one.
    Conflux {
        /// Mainnet network prefix, e.g. `cfx`.
        hrp: &'static str,
        /// Testnet network prefix, e.g. `cfxtest`.
        hrp_testnet: &'static str,
    },
    /// Parano1d has no per-coin parameters: the HRP is the protocol constant [`NOID_HRP`] on every
    /// network.
    Noid,
    /// Quantus has no per-coin parameters: the SS58 prefix is the protocol constant
    /// [`QUANTUS_SS58_PREFIX`] on every network.
    Quantus,
    /// Nockchain has no per-coin parameters: the address is the Tip5 hash of a public key on every
    /// network (see [`crate::codec::nock`]).
    Nock,
    /// Xelis has no per-coin parameters: the HRPs are the protocol constants [`XELIS_HRP`] and
    /// [`XELIS_HRP_TESTNET`].
    Xelis,
    /// NEB has no per-coin parameters: the HRP is the protocol constant [`NEB_HRP`] on every
    /// network.
    Neb,
    /// Tari has no per-coin parameters: the network byte is the protocol constant
    /// [`TARI_NETWORK_MAINNET`].
    Tari,
    /// Groestlcoin: SegWit v0 P2WPKH (bech32, HRP [`GROESTLCOIN_HRP`]) by default, with a P2PKH
    /// legacy path, exactly as [`FamilyParams::SegwitV0`] except for one primitive. Groestlcoin
    /// replaced the base58check checksum, so its P2PKH address and its WIF end in
    /// `Groestl512(Groestl512(payload))[..4]` rather than Bitcoin's double SHA-256
    /// ([`crate::codec::base58::encode_check_groestl`]). HASH160 and bech32 are Bitcoin's. A
    /// separate variant because the hash cannot be a parameter of the `SegwitV0` rows: every one of
    /// them, and every `segwit:` token, assumes SHA256d. The bytes are the protocol constants
    /// `GROESTLCOIN_*` above. Its [`Family`] is [`Family::SegwitV0`].
    Groestlcoin,
    /// Quai: Ethereum's key and address construction (EIP-55 over `Keccak256(pubkey)[12..]`), and
    /// only an address in the Cyprus1 zone and the Quai ledger is minted ([`quai_payout_scope`]).
    /// About one key in 512 qualifies, so generation grinds, and a key outside that scope is
    /// refused rather than printed. A separate variant because an `Ethereum` row accepts every key.
    /// Its [`Family`] is [`Family::Ethereum`]: the string is indistinguishable from one.
    Quai,
    /// Zano has no per-coin parameters: its prefixes are the protocol constants
    /// [`ZANO_ADDRESS_PREFIX`] and [`ZANO_AUDITABLE_ADDRESS_PREFIX`], and only mainnet is modelled.
    Zano,
    /// QRL has no per-coin parameters: the descriptor inside the address names the hash and the tree
    /// height, and the address form is the same on every network.
    Qrl,
    /// Decred has no per-coin parameters: the version bytes are the protocol constant
    /// `[0x07, 0x3f]`, and only mainnet is supported.
    Decred,
    /// Nexa has no per-coin parameters: the prefix and the template header are protocol constants
    /// ([`NEXA_PREFIX`], [`NEXA_P2PKT_HEADER`]), and only mainnet is supported.
    Nexa,
    /// Proxima has no per-coin parameters: the `a/` prefix is a protocol constant
    /// ([`PROXIMA_PREFIX`]) and the address has no network field.
    Proxima,
    /// Snap has no per-coin parameters: the address is the public key in base 36 on every network.
    Snap,
    /// Iron Fish has no per-coin parameters: one address form on every network.
    IronFish,
    /// Core has no per-coin parameters: the `cb` prefix is the mainnet network prefix, and no
    /// other network is modelled.
    Core,
    /// Midstate has no per-coin parameters: one address form on every network.
    Midstate,
}

impl FamilyParams {
    /// The [`Family`] these parameters encode.  One variant maps to exactly one family, so this is
    /// total — there is no "unknown family" case for a caller to handle.
    pub fn family(&self) -> Family {
        match self {
            FamilyParams::P2pkh { .. } => Family::P2pkh,
            // Groestlcoin is SegWit v0 with its own base58check hash; see its variant.
            FamilyParams::SegwitV0 { .. } | FamilyParams::Groestlcoin => Family::SegwitV0,
            FamilyParams::Taproot { .. } => Family::Taproot,
            FamilyParams::Ethereum | FamilyParams::Quai => Family::Ethereum,
            FamilyParams::CryptoNote { .. } | FamilyParams::Carrot { .. } => Family::CryptoNote,
            FamilyParams::KaspaAddr { .. } => Family::KaspaAddr,
            FamilyParams::Ergo => Family::Ergo,
            FamilyParams::Alephium => Family::Alephium,
            FamilyParams::Xdag => Family::Xdag,
            FamilyParams::Warthog => Family::Warthog,
            FamilyParams::Epic => Family::Epic,
            FamilyParams::Conflux { .. } => Family::Conflux,
            FamilyParams::Noid => Family::Noid,
            FamilyParams::Quantus => Family::Quantus,
            FamilyParams::Nock => Family::Nock,
            FamilyParams::Xelis => Family::Xelis,
            FamilyParams::Neb => Family::Neb,
            FamilyParams::Tari => Family::Tari,
            FamilyParams::Zano => Family::Zano,
            FamilyParams::Qrl => Family::Qrl,
            FamilyParams::Decred => Family::Decred,
            FamilyParams::Nexa => Family::Nexa,
            FamilyParams::Proxima => Family::Proxima,
            FamilyParams::Snap => Family::Snap,
            FamilyParams::IronFish => Family::IronFish,
            FamilyParams::Core => Family::Core,
            FamilyParams::Midstate => Family::Midstate,
        }
    }

    /// The `(mainnet base58 P2PKH version prefix, WIF byte)` pair, for the families that have one.
    ///
    /// `Some` for [`FamilyParams::P2pkh`] and for [`FamilyParams::SegwitV0`] (whose legacy path is
    /// P2PKH); `None` for every other family.
    pub fn p2pkh_parts(&self) -> Option<(&'static [u8], u8)> {
        match *self {
            FamilyParams::P2pkh { version, wif, .. } => Some((version, wif)),
            FamilyParams::SegwitV0 {
                p2pkh_version, wif, ..
            } => Some((p2pkh_version, wif)),
            _ => None,
        }
    }

    /// Every base58 P2PKH version prefix this row models (mainnet, then testnet if present).
    /// Used by address *detection* to match a decoded payload's leading bytes.
    pub fn p2pkh_version_prefixes(&self) -> impl Iterator<Item = &'static [u8]> {
        let (main, test) = match *self {
            FamilyParams::P2pkh {
                version,
                version_testnet,
                ..
            } => (Some(version), version_testnet),
            FamilyParams::SegwitV0 {
                p2pkh_version,
                p2pkh_version_testnet,
                ..
            } => (Some(p2pkh_version), p2pkh_version_testnet),
            _ => (None, None),
        };
        [main, test].into_iter().flatten()
    }
}

/// One row in the [`COINS`] table.
///
/// This is the **single** coin table: it feeds both the single-key generator and the BIP44 HD
/// generator in [`crate::hd`]. The two used to be separate statics that each hard-coded the version
/// and WIF bytes for BTC/LTC/DOGE/RVN, so the same four coins were written twice and could drift.
#[derive(Debug, Clone, Copy)]
pub struct CoinSpec {
    /// Lower-case ticker symbol used to look up the coin (e.g. `"btc"`, `"pearl"`).
    pub ticker: &'static str,
    /// Human-readable coin name.
    pub name: &'static str,
    /// Family-specific parameters.  The [`Family`] is derived via [`FamilyParams::family`].
    pub params: FamilyParams,
    /// `Some(coin_type)` enables BIP44 HD derivation for this row at
    /// `m/44'/<coin_type>'/<account>'/0/<index>`; the number is the SLIP-44 registered coin type
    /// from `satoshilabs/slips/slip-0044.md`.
    ///
    /// `None` means Forager does not offer `--hd` for the coin — either it has no registered coin
    /// type, or its family is not base58 P2PKH (Taproot, Ethereum, CryptoNote, Kaspa, Ergo,
    /// Alephium, XDAG). A row is HD-derivable only when this is `Some` **and**
    /// [`FamilyParams::p2pkh_parts`] is `Some`; [`crate::hd::supported`] enforces both.
    pub hd_slip44: Option<u32>,
}

impl CoinSpec {
    /// The coin's address [`Family`], derived from [`CoinSpec::params`].
    pub fn family(&self) -> Family {
        self.params.family()
    }

    /// The `(slip44, p2pkh version prefix, WIF byte)` triple when this coin supports BIP44 HD
    /// derivation, else `None`.
    pub fn hd_parts(&self) -> Option<(u32, &'static [u8], u8)> {
        let slip44 = self.hd_slip44?;
        let (version, wif) = self.params.p2pkh_parts()?;
        Some((slip44, version, wif))
    }
}

/// All coins for which Forager can derive a payout address.
///
/// Chain-param sources and KAT vectors are cited per-coin in `lib.rs` tests.
/// **Do not add a row here without a passing `#[test]` KAT in `lib.rs`.**
pub static COINS: &[CoinSpec] = &[
    // ---- Taproot family ----
    CoinSpec {
        ticker: "pearl",
        name: "Pearl",
        hd_slip44: None,
        // Pearl's wallet (Oyster) imports a key only as a WIF, `importprivkey`, and makes the
        // BIP86 P2TR address from it. PrivateKeyID 0x80 mainnet, 0xef testnet:
        // pearl-research-labs/pearl@94aaa613 node/chaincfg/params.go L461 (mainnet).
        params: FamilyParams::Taproot {
            hrp: "prl",
            hrp_testnet: Some("tprl"),
            wif: Some(0x80),
            wif_testnet: Some(0xef),
        },
    },
    // ---- SegWit v0 family ----
    // BTC: chainparams PUBKEY_ADDRESS=0, SECRET_KEY=128(0x80), bech32_hrp="bc"
    //      testnet: PUBKEY_ADDRESS=111(0x6f), bech32_hrp="tb"
    //      Source: bitcoin/src/chainparams.cpp (mainnet + testnet3)
    CoinSpec {
        ticker: "btc",
        name: "Bitcoin",
        hd_slip44: Some(0),
        params: FamilyParams::SegwitV0 {
            hrp: "bc",
            hrp_testnet: Some("tb"),
            wif: 0x80,
            p2pkh_version: &[0x00],
            p2pkh_version_testnet: Some(&[0x6f]),
        },
    },
    // LTC: chainparams PUBKEY_ADDRESS=48(0x30), SECRET_KEY=176(0xb0), bech32_hrp="ltc"
    //      testnet: PUBKEY_ADDRESS=111(0x6f), bech32_hrp="tltc"
    //      Source: litecoin-project/litecoin/src/chainparams.cpp
    CoinSpec {
        ticker: "ltc",
        name: "Litecoin",
        hd_slip44: Some(2),
        params: FamilyParams::SegwitV0 {
            hrp: "ltc",
            hrp_testnet: Some("tltc"),
            wif: 0xb0,
            p2pkh_version: &[0x30],
            p2pkh_version_testnet: Some(&[0x6f]),
        },
    },
    // VTC: chainparams PUBKEY_ADDRESS=71(0x47), SECRET_KEY=128(0x80), bech32_hrp="vtc"
    //      testnet: PUBKEY_ADDRESS=74(0x4a), bech32_hrp="tvtc"
    //      Source: vertcoin-project/vertcoin-core/src/chainparams.cpp
    //      SegWit has been active on Vertcoin for years, so `vtc1q…` is the default and
    //      `--legacy` renders the `V…` form, matching how BTC and LTC are handled above.
    CoinSpec {
        ticker: "vtc",
        name: "Vertcoin",
        hd_slip44: Some(28),
        params: FamilyParams::SegwitV0 {
            hrp: "vtc",
            hrp_testnet: Some("tvtc"),
            wif: 0x80,
            p2pkh_version: &[0x47],
            p2pkh_version_testnet: Some(&[0x4a]),
        },
    },
    // QTC (Qubitcoin, qhash): address bytes BYTE-IDENTICAL to Bitcoin —
    //      PUBKEY_ADDRESS=0, SECRET_KEY=128(0x80), bech32_hrp="bc", SegwitHeight=1.
    //      Source: super-quantum/qubitcoin@6c4f95a4c9b8975526fc7cb2eb32c721ab178cde
    //      src/kernel/chainparams.cpp L183 (PUBKEY_ADDRESS), L185 (SECRET_KEY), L189 (bech32_hrp).
    //      A QTC address is therefore indistinguishable from a BTC one for the same key; detection
    //      answers the family (SegWit v0 / P2PKH), never the coin. The live chain agrees: block
    //      117951's payout `bc1qj6s4a20mdnzap5e8uhag3w6psvts737w89nc4f` and block 117929's
    //      `146jCcRXDZrXbgxUrxe6BKZWxL8S3nz9bY` (explorer.qverse.pro, read 2026-11-24) decode under
    //      HRP `bc` and version 0. `hd_slip44: None`: SLIP-44 189189 "QTC" is Quantus Network, a
    //      different chain, and no row names Qubitcoin. Testnet not source-verified: `None`.
    CoinSpec {
        ticker: "qtc",
        name: "Qubitcoin",
        hd_slip44: None,
        params: FamilyParams::SegwitV0 {
            hrp: "bc",
            hrp_testnet: None,
            wif: 0x80,
            p2pkh_version: &[0x00],
            p2pkh_version_testnet: None,
        },
    },
    // KCN (Kylacoin): PUBKEY_ADDRESS=28(0x1c), SECRET_KEY=65(0x41), bech32_hrp="kc",
    //      SegwitHeight=1. Source: kylacoin/kylacoin@eeeeb47b9e1c847421ba358bc80c87b7882d6999
    //      src/kernel/chainparams.cpp L155, L157, L161, L92. SegWit is active from block 1 and
    //      pools pay both `kc1q…` and `C…` (kylacoin.cedric-crispin.com, read 2026-11-24), so
    //      `kc1q…` is the default and `--legacy` renders `C…`, as for btc/ltc/vtc. SLIP-44 942 "KCN
    //      Kylacoin".
    CoinSpec {
        ticker: "kcn",
        name: "Kylacoin",
        hd_slip44: Some(942),
        params: FamilyParams::SegwitV0 {
            hrp: "kc",
            hrp_testnet: None,
            wif: 0x41,
            p2pkh_version: &[0x1c],
            p2pkh_version_testnet: None,
        },
    },
    // RIN (Rincoin): PUBKEY_ADDRESS=60(0x3c), SECRET_KEY=188(0xbc), bech32_hrp="rin",
    //      SegwitHeight=26500. Source: Rin-coin/rincoin@79e932b5dcdc3690977ca482ec77f75060ef6db9
    //      (also served as rincoin-core/rincoin at the same SHA) src/chainparams.cpp L186, L189,
    //      L193, L111. A Litecoin fork with MWEB. Coinbases pay both `rin1q…` and `R…`
    //      (rinscan.org, read 2026-11-24), so `rin1q…` is the default and `--legacy` gives `R…`.
    //      The legacy bytes equal Komodo's (0x3c / 0xbc), so a legacy RIN address and a KMD address
    //      for the same key are identical. SLIP-44 9555 "RIN Rincoin" (205 "RIN" is Ringo).
    CoinSpec {
        ticker: "rin",
        name: "Rincoin",
        hd_slip44: Some(9555),
        params: FamilyParams::SegwitV0 {
            hrp: "rin",
            hrp_testnet: None,
            wif: 0xbc,
            p2pkh_version: &[0x3c],
            p2pkh_version_testnet: None,
        },
    },
    // LPEPE (LuckyPepe): PUBKEY_ADDRESS=48(0x30), SECRET_KEY=176(0xb0), bech32_hrp="lpep",
    //      SegwitHeight=1. Source:
    //      LuckyPepeChain/luckypepe-chain@06b5fcb395066a831712d0cda72878094c605aed
    //      src/chainparams.cpp L110, L112, L116, L63. The base58 bytes are Litecoin's, so
    //      `--legacy` renders the LTC legacy address for the same key; the bech32 HRP is what
    //      differs, and every coinbase output and pool worker seen is `lpep1q…`
    //      (explorer.luckypepe.org, pool.luckypepe.org, read 2026-11-24). No SLIP-44 row:
    //      `hd_slip44: None`.
    CoinSpec {
        ticker: "lpepe",
        name: "LuckyPepe",
        hd_slip44: None,
        params: FamilyParams::SegwitV0 {
            hrp: "lpep",
            hrp_testnet: None,
            wif: 0xb0,
            p2pkh_version: &[0x30],
            p2pkh_version_testnet: None,
        },
    },
    // ---- Groestlcoin (SegWit v0, Groestl-512 base58check) ----
    // GRS: PUBKEY_ADDRESS=36 (`F…`), SECRET_KEY=128, bech32_hrp="grs"; testnet 111/239/"tgrs".
    //      Source: Groestlcoin/groestlcoin@17a57752c63bef11f316d57477f981ca6af79740
    //      src/kernel/chainparams.cpp L176-L182 (mainnet), L267-L273 (testnet); the base58check
    //      checksum is double Groestl-512 (src/base58.cpp L148/L162 → src/groestlcoin.h
    //      `HashForAddress` → src/groestlcoin-hash.cpp `HashGroestl`). SLIP-44 17 "GRS Groestlcoin",
    //      and Groestlcoin Core's own descriptor wallet derives at m/84h/17h (src/wallet/
    //      walletutil.cpp L56, L75). bech32 `grs1q…` by default, `--legacy` renders `F…`.
    CoinSpec {
        ticker: "grs",
        name: "Groestlcoin",
        hd_slip44: Some(17),
        params: FamilyParams::Groestlcoin,
    },
    // ---- P2PKH family ----
    // DOGE: chainparams PUBKEY_ADDRESS=30(0x1e), SECRET_KEY=158(0x9e)
    //       testnet: PUBKEY_ADDRESS=113(0x71)
    //       Source: dogecoin/dogecoin/src/chainparams.cpp
    CoinSpec {
        ticker: "doge",
        name: "Dogecoin",
        hd_slip44: Some(3),
        params: FamilyParams::P2pkh {
            version: &[0x1e],
            version_testnet: Some(&[0x71]),
            wif: 0x9e,
            compressed: true,
        },
    },
    // RVN: chainparams PUBKEY_ADDRESS=60(0x3c), SECRET_KEY=128(0x80)
    //      testnet: PUBKEY_ADDRESS=111(0x6f)
    //      Source: RavenProject/Ravencoin/src/chainparams.cpp
    CoinSpec {
        ticker: "rvn",
        name: "Ravencoin",
        hd_slip44: Some(175),
        params: FamilyParams::P2pkh {
            version: &[0x3c],
            version_testnet: Some(&[0x6f]),
            wif: 0x80,
            compressed: true,
        },
    },
    // FIRO: chainparams PUBKEY_ADDRESS=82(0x52), SECRET_KEY=210(0xd2), no bech32_hrp
    //       testnet: PUBKEY_ADDRESS=65(0x41)
    //       Source: firoorg/firo/src/chainparams.cpp
    //       SLIP-44 registers Firo under its former name, ZCoin/XZC, as coin type 136.
    CoinSpec {
        ticker: "firo",
        name: "Firo",
        hd_slip44: Some(136),
        params: FamilyParams::P2pkh {
            version: &[0x52],
            version_testnet: Some(&[0x41]),
            wif: 0xd2,
            compressed: true,
        },
    },
    // MEWC: chainparams PUBKEY_ADDRESS=50(0x32), SECRET_KEY=112(0x70)
    //       testnet: PUBKEY_ADDRESS=109(0x6d)
    //       Source: Meowcoin-Foundation/Meowcoin/src/kernel/chainparams.cpp
    //       The params also set bech32_hrp="mewc", but Meowcoin is a Ravencoin fork (it keeps
    //       Ravencoin's SCRIPT_ADDRESS=122) and pools pay out to the `M…` form. Registering it
    //       as P2PKH keeps payouts on the address type the network actually uses.
    CoinSpec {
        ticker: "mewc",
        name: "Meowcoin",
        hd_slip44: Some(1669),
        params: FamilyParams::P2pkh {
            version: &[0x32],
            version_testnet: Some(&[0x6d]),
            wif: 0x70,
            compressed: true,
        },
    },
    // EVR: chainparams PUBKEY_ADDRESS=33(0x21), SECRET_KEY=128(0x80)
    //      testnet: PUBKEY_ADDRESS=111(0x6f)
    //      Source: EvrmoreOrg/Evrmore src/chainparams.cpp, whose own comment on the mainnet line
    //      reads "produces 'E' as first char of address after base58 encoding".
    //      Evrmore is a Ravencoin fork and keeps Ravencoin's WIF byte; it changed only the
    //      address version. `hd_slip44` is None because EVR has no registered SLIP-44 coin type
    //      (checked against satoshilabs/slips slip-0044.md, which lists RVN 175 and MEWC 1669 but
    //      no Evrmore row), so there is no standard path to offer `--hd` at.
    CoinSpec {
        ticker: "evr",
        name: "Evrmore",
        hd_slip44: None,
        params: FamilyParams::P2pkh {
            version: &[0x21],
            version_testnet: Some(&[0x6f]),
            wif: 0x80,
            compressed: true,
        },
    },
    // KAD: chainparams PUBKEY_ADDRESS=45(0x2d), SECRET_KEY=176(0xb0)
    //      testnet: PUBKEY_ADDRESS=46(0x2e), SECRET_KEY=239(0xef)
    //      Source: kadikamateam/kadikama (MIT), src/chainparams.cpp — Kadikama Core is a Litecoin
    //      Core fork whose proof of work is RandomX 2 (`rx/kad`).
    //      Registered P2PKH, not SegWit v0, and the reason is worth stating because the chain
    //      params argue the other way: Kadikama sets bech32_hrp="kad", SegwitHeight=0 and Taproot
    //      ALWAYS_ACTIVE, so `kad1q…` is valid from genesis. What settles it is what the network
    //      pays out in. Kadikama's own front page names "K-addresses" as one of the things that
    //      make it a separate chain, and every miner address listed on the official pool
    //      (mining.kadikama.xn--6frz82g, read 2026-08-05) decodes to version 45 — five sampled,
    //      five `K…`. The same reasoning as the `mewc` row above: register the address type the
    //      network actually uses, so a generated payout address is one a pool will credit.
    //      `hd_slip44: None` — SLIP-44 registers no coin type for Kadikama, and Kadikama Core sets
    //      no `nExtCoinType`, so there is no path another wallet would reproduce.
    CoinSpec {
        ticker: "kad",
        name: "Kadikama",
        hd_slip44: None,
        params: FamilyParams::P2pkh {
            version: &[0x2d],
            version_testnet: Some(&[0x2e]),
            wif: 0xb0,
            compressed: true,
        },
    },
    // New P2PKH rows below declare no testnet form (`version_testnet: None`): their testnet bytes
    // are not source-verified here, so `--testnet` errors rather than emitting a wrong address.
    // Each cites the coin's repo at a commit, the file and the lines, plus a real address the live
    // chain issued, which `validate.rs` pins as the independent check.
    //
    // TLS (Telestai): PUBKEY_ADDRESS=66(0x42), SECRET_KEY=128(0x80). Base58 only (no bech32_hrp).
    //      Source: Telestai-Project/telestai@7594e4a4c311673c113f5d160adfa9d14634d13b
    //      src/chainparams.cpp L197, L199. The source sets `nExtCoinType = 10117` (L204), but
    //      SLIP-44 registers no Telestai row, so `hd_slip44: None`.
    CoinSpec {
        ticker: "tls",
        name: "Telestai",
        hd_slip44: None,
        params: FamilyParams::P2pkh {
            version: &[0x42],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
    },
    // RTM (Raptoreum): PUBKEY_ADDRESS=60(0x3c), SECRET_KEY=128(0x80). A Dash fork, no SegWit.
    //      Source: Raptor3um/raptoreum@900794ea94ff11023667765173295b459d32732c src/chainparams.cpp
    //      L260, L264. The bytes equal Ravencoin's, so an RTM address and an RVN address for the
    //      same key are identical. `hd_slip44: None` although SLIP-44 lists RTM as 10226: Raptoreum
    //      Core derives at `nExtCoinType = 200` (L271), so a 10226 path would not restore in the
    //      coin's own wallet, and a 200 path is not the registered one.
    CoinSpec {
        ticker: "rtm",
        name: "Raptoreum",
        hd_slip44: None,
        params: FamilyParams::P2pkh {
            version: &[0x3c],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
    },
    // XVG (Verge): PUBKEY_ADDRESS=30(0x1e), SECRET_KEY=158(0x9e). Source:
    //      vergecurrency/verge@6e9651d5ee0e19403007b8bbd83039fd3b3f8913 src/chainparams.cpp L254,
    //      L256. Byte-identical to Dogecoin's, so an XVG address equals the DOGE address for the
    //      same key. The params set bech32_hrp="vg" (L260), but no `vg1…` address was found on
    //      chain and every coinbase seen pays `D…`, so the row is P2PKH. SLIP-44 77 "XVG Verge
    //      Currency".
    CoinSpec {
        ticker: "xvg",
        name: "Verge",
        hd_slip44: Some(77),
        params: FamilyParams::P2pkh {
            version: &[0x1e],
            version_testnet: None,
            wif: 0x9e,
            compressed: true,
        },
    },
    // VRSC (Verus): PUBKEY_ADDRESS=60(0x3c), SECRET_KEY=188(0xbc). A Komodo-derived chain, and
    //      the bytes equal Komodo's, so a VRSC R-address equals the KMD address for the same key.
    //      Source: VerusCoin/VerusCoin@5ec1d83b16253aa56abda5588be76ce2d84dee8f src/chainparams.cpp
    //      L176, L181. Identity `i…` addresses (IDENTITY_ADDRESS=102) are not keys and are not
    //      minted here. No SLIP-44 row: `hd_slip44: None`.
    CoinSpec {
        ticker: "vrsc",
        name: "Verus",
        hd_slip44: None,
        params: FamilyParams::P2pkh {
            version: &[0x3c],
            version_testnet: None,
            wif: 0xbc,
            compressed: true,
        },
    },
    // ZNY (BitZeny): PUBKEY_ADDRESS=81(0x51), SECRET_KEY=128(0x80). Source:
    //      BitzenyCoreDevelopers/bitzeny@11f7e27a6a9967538b289f9918e71db37b933610 (default branch
    //      z2.0.x) src/chainparams.cpp L131, L133. No bech32_hrp on the released branch.
    //      SLIP-44 123 "ZNY BitZeny".
    CoinSpec {
        ticker: "zny",
        name: "BitZeny",
        hd_slip44: Some(123),
        params: FamilyParams::P2pkh {
            version: &[0x51],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
    },
    // YTN (Yenten): PUBKEY_ADDRESS=78(0x4e), SECRET_KEY=123(0x7b). Source:
    //      yentencoin/yenten@a0ad564692abc0814800c41f5ab7343f39134ef8 (branch yenten-6)
    //      src/chainparams.cpp L139, L141. The params set bech32_hrp="ytn" (L145), but every
    //      coinbase seen pays `Y…`, so the row is P2PKH. SLIP-44 9981 "YTN Yenten".
    CoinSpec {
        ticker: "ytn",
        name: "Yenten",
        hd_slip44: Some(9981),
        params: FamilyParams::P2pkh {
            version: &[0x4e],
            version_testnet: None,
            wif: 0x7b,
            compressed: true,
        },
    },
    // AVN (Avian): PUBKEY_ADDRESS=60(0x3c), SECRET_KEY=128(0x80). Source:
    //      AvianNetwork/Avian@f865de884c854778564d842aa2c397794e21a91f src/kernel/chainparams.cpp
    //      L199, L201. A Ravencoin fork with Ravencoin's bytes, so an AVN address equals the RVN
    //      address for the same key. bech32_hrp="avn" (L205) exists, but coinbases pay `R…`.
    //      SLIP-44 921 "AVN Avian Network".
    CoinSpec {
        ticker: "avn",
        name: "Avian",
        hd_slip44: Some(921),
        params: FamilyParams::P2pkh {
            version: &[0x3c],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
    },
    // LCC (Litecoin Cash): PUBKEY_ADDRESS=28(0x1c), SECRET_KEY=176(0xb0). Source:
    //      litecoincash-project/litecoincash@cf67257a008252ed283de4538bb5e4582036aaab
    //      src/chainparams.cpp L200, L203. bech32_hrp="lcc" (L207) exists, but the network's
    //      payouts and its p2pool take the `C…` form. SLIP-44 192 "LCC LitecoinCash".
    CoinSpec {
        ticker: "lcc",
        name: "Litecoin Cash",
        hd_slip44: Some(192),
        params: FamilyParams::P2pkh {
            version: &[0x1c],
            version_testnet: None,
            wif: 0xb0,
            compressed: true,
        },
    },
    // FTC (Feathercoin): PUBKEY_ADDRESS=14(0x0e), SECRET_KEY=142(0x8e). Source:
    //      FeatherCoin/Feathercoin@d091d80b8b8eb0ac8cf9f8915b85d5b2eaf2aaca src/chainparams.cpp
    //      L137, L139. bech32_hrp="fc" (L143) and SegwitHeight=2157120 (L79) make `fc1q…` valid,
    //      but pools pay the base58 form (the Mining-Dutch coinbase payee is `6…`) and no `fc1…`
    //      was found in ~30 recent blocks, so the row is P2PKH, as for `kad`. Version 14 renders
    //      `6` or `7` depending on the key. SLIP-44 8 "FTC Feathercoin".
    CoinSpec {
        ticker: "ftc",
        name: "Feathercoin",
        hd_slip44: Some(8),
        params: FamilyParams::P2pkh {
            version: &[0x0e],
            version_testnet: None,
            wif: 0x8e,
            compressed: true,
        },
    },
    // BTX (Bitcore): PUBKEY_ADDRESS=3(0x03), SECRET_KEY=128(0x80). Source:
    //      bitcore-btx/BitCore@04069f62c3c259220bcb8189f068d7ef69a021c2 src/chainparams.cpp L185,
    //      L190 (LIMXTEC/BitCore@73fd5abe, the older home, has the same bytes). bech32_hrp="btx"
    //      (L195) and SegWit is ALWAYS_ACTIVE, but coinbases pay `2…` and no `btx1…` was found, so
    //      the row is P2PKH. SLIP-44 160 "BTX Bitcore".
    CoinSpec {
        ticker: "btx",
        name: "Bitcore",
        hd_slip44: Some(160),
        params: FamilyParams::P2pkh {
            version: &[0x03],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
    },
    // DNR (Denarius): PUBKEY_ADDRESS=30(0x1e); the WIF byte is `128 + PUBKEY_ADDRESS` = 158(0x9e).
    //      Source: metaspartan/denarius@fac80b73e59d59a978c1ce40bd86952e95b16c11 src/base58.h L109
    //      and src/base58.cpp L351 (a PPCoin-era tree with no chainparams.cpp). Byte-identical to
    //      Dogecoin. No bech32. SLIP-44 116 "DNR Denarius" (1447 "DNR" is Dinero).
    CoinSpec {
        ticker: "dnr",
        name: "Denarius",
        hd_slip44: Some(116),
        params: FamilyParams::P2pkh {
            version: &[0x1e],
            version_testnet: None,
            wif: 0x9e,
            compressed: true,
        },
    },
    // SCC (StakeCubeCoin): PUBKEY_ADDRESS=125(0x7d), SECRET_KEY=253(0xfd). Source:
    //      stakecube/StakeCubeCoin@1542625b0b3b56b8eb2ad8846bd66aa2507d7379 (branch develop)
    //      src/chainparams.cpp L312, L316, and `nExtCoinType = 522` (L323) = SLIP-44 522
    //      "SCC StakeCubeCoin". No bech32. Version 125 is Bitcore's P2SH byte, so an SCC address
    //      opens `s` like a BTX script address; detection reports the family either way.
    CoinSpec {
        ticker: "scc",
        name: "StakeCubeCoin",
        hd_slip44: Some(522),
        params: FamilyParams::P2pkh {
            version: &[0x7d],
            version_testnet: None,
            wif: 0xfd,
            compressed: true,
        },
    },
    // GRLC (Garlicoin): PUBKEY_ADDRESS=38(0x26), SECRET_KEY=176(0xb0). Source:
    //      GarlicoinOrg/Garlicoin@31985359cf2dceec7fd3b699698f9cf0baa59968 src/chainparams.cpp
    //      L137, L139. The version byte is Bitcoin Gold's, the WIF byte Litecoin's.
    //      bech32_hrp="grlc" (L143) exists, but every coinbase seen pays `G…`. SLIP-44 69420 "GRLC
    //      Garlicoin". (The `GRLC` that Trezor and OneKey list is an ERC-20 token, not this chain.)
    CoinSpec {
        ticker: "grlc",
        name: "Garlicoin",
        hd_slip44: Some(69420),
        params: FamilyParams::P2pkh {
            version: &[0x26],
            version_testnet: None,
            wif: 0xb0,
            compressed: true,
        },
    },
    // XMG (Magi, m7m): PUBKEY_ADDRESS=20(0x14); the WIF byte is `128 + PUBKEY_ADDRESS` = 148(0x94),
    //      with the compressed-key flag appended. Source:
    //      magi-project/magi@d316219f3c5bfce8fe491df07fa0df6e99106fd6 src/base58.h L279 and
    //      L408-410 (a PPCoin-era tree with no chainparams.cpp). No bech32. No SLIP-44 row.
    CoinSpec {
        ticker: "xmg",
        name: "Magi",
        hd_slip44: None,
        params: FamilyParams::P2pkh {
            version: &[0x14],
            version_testnet: None,
            wif: 0x94,
            compressed: true,
        },
    },
    // XBTX (Bitcoin Subsidium, scrypt-n): PUBKEY_ADDRESS=60(0x3c), SECRET_KEY=128(0x80), so
    //      Ravencoin's bytes. Source: phoenixkonsole/xbtx@cfd0d4c379a46d56c84acde3a76adbf268e40733
    //      (the source zpool links) src/chainparams.cpp L189, L191. No explorer was reachable, so
    //      the independent check is the tree's own regenerated vector instead of a live address:
    //      src/test/data/base58_keys_valid.json lists `RJYZeWxr1Ly8YgcvJU1qD5MR9jUtk14HkN` as a
    //      mainnet pubkey address. No SLIP-44 row.
    CoinSpec {
        ticker: "xbtx",
        name: "Bitcoin Subsidium",
        hd_slip44: None,
        params: FamilyParams::P2pkh {
            version: &[0x3c],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
    },
    // ---- Ethereum family ----
    // ETC shares ETH's address-derivation (EIP-55 checksummed keccak160); no chain params differ.
    CoinSpec {
        ticker: "etc",
        name: "Ethereum Classic",
        hd_slip44: Some(61), // SLIP-44: satoshilabs/slips
        params: FamilyParams::Ethereum,
    },
    CoinSpec {
        ticker: "eth",
        name: "Ethereum",
        hd_slip44: Some(60), // SLIP-44: satoshilabs/slips
        params: FamilyParams::Ethereum,
    },
    // ---- Conflux Core Space ----
    // CFX: network prefixes `cfx` (mainnet) and `cfxtest` (testnet 1).
    //      Source: Conflux-Chain/CIPs CIPs/cip-37.md for the encoding and the prefixes, and
    //      Conflux-Chain/js-conflux-sdk src/util/sign.js `publicKeyToAddress` for the derivation.
    //      `hd_slip44` is None even though SLIP-44 registers CFX as 503: `--hd` is offered only
    //      for base58 P2PKH rows, because that is the only path `hd_parts` can describe.
    CoinSpec {
        ticker: "cfx",
        name: "Conflux",
        hd_slip44: None,
        params: FamilyParams::Conflux {
            hrp: "cfx",
            hrp_testnet: "cfxtest",
        },
    },
    // ---- CryptoNote family ----
    // XMR: mainnet network byte 18 (addresses start with '4'), testnet 53.
    //      Source: monero-project/monero src/cryptonote_config.h
    //        CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX = 18, TESTNET = 53.
    CoinSpec {
        ticker: "xmr",
        name: "Monero",
        hd_slip44: None,
        params: FamilyParams::CryptoNote {
            network_byte: 18,
            network_byte_testnet: Some(53),
        },
    },
    // Zephyr (ZEPH) and Salvium (SAL): CryptoNote forks that mine stock RandomX `rx/0`.  Both differ
    // from Monero only in the network prefix, which each project chose so its addresses render with
    // a fixed human tag — ZEPH `0x6241d18c0` → `ZEPHYR…`, SAL `0x3ef318` → `SaLv…`.  The prefix is
    // written as a varint, so a multi-byte value is not truncated; `families::cryptonote` gates both
    // prefixes against those documented tags.  The ZEPH prefix is additionally live-verified: a
    // `ZEPHYR…` address minted from this row was accepted as the login address by
    // `zephyr.herominers.com` on 2026-07-27 (docs/coins.md).
    // `network_byte_testnet: None` for both — neither testnet prefix is source-verified, so
    // `--testnet` errors rather than emitting a wrong-network address.
    CoinSpec {
        ticker: "zeph",
        name: "Zephyr",
        hd_slip44: None,
        params: FamilyParams::CryptoNote {
            network_byte: 0x6241d18c0,
            network_byte_testnet: None,
        },
    },
    // SAL (Salvium): since the Carrot hard fork (v10, height 334750, src/hardforks/hardforks.cpp
    //      L62-63) pools pay only Carrot addresses. CARROT_PUBLIC_ADDRESS_BASE58_PREFIX = 0x180c96
    //      (`SC1`), CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX = 0x3ef318 (`SaLv`, the legacy form).
    //      Source: salvium/salvium@40c7a671ad96247335f9789e99e74463e2d4f298
    //      src/cryptonote_config.h L306 and L309. Testnet not modelled.
    CoinSpec {
        ticker: "sal",
        name: "Salvium",
        hd_slip44: None,
        params: FamilyParams::Carrot {
            network_byte: 0x180c96,
            legacy_network_byte: 0x3ef318,
        },
    },
    // OPCA (Opacra): a Monero v0.18.5.1 fork (RandomX variant `rx/opca`) that keeps Monero's key
    // scheme and changes the network prefix: CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX = 30598,
    // rendering `Pa…`. Source: opacra/opacra@66380059d692b20827d0b8d15c63560ee3f6b084
    // src/cryptonote_config.h L286. The same file's DEV_FUND_ADDRESS decodes to prefix 30598 with a
    // valid Keccak checksum (pinned in `validate.rs`). Testnet (8479, L339) is not modelled.
    CoinSpec {
        ticker: "opca",
        name: "Opacra",
        hd_slip44: None,
        params: FamilyParams::CryptoNote {
            network_byte: 30598,
            network_byte_testnet: None,
        },
    },
    // RYO (Ryo Currency, CryptoNight-GPU): a CryptoNote coin. The standard address prefix is
    // 0x2ce192 = 2941330, rendering `RYoL…`. Source: ryo-currency/ryo-currency@185dd1fa33ba88c88bb22df9069ad368c0f9a27e
    // src/cryptonote_config.h L287-295 (long `RYoL`, integrated `RYoN`, subaddress `RYoS`; the
    // short `RYoK` form carries one key and is not minted). The repo's own
    // tests/unit_tests/base58.cpp L455-463 pins a spend||view key pair to a `RYoL…` address, and
    // `validate.rs` and `lib.rs` reproduce it. Testnet is not modelled.
    CoinSpec {
        ticker: "ryo",
        name: "Ryo Currency",
        hd_slip44: None,
        params: FamilyParams::CryptoNote {
            network_byte: 0x2c_e192,
            network_byte_testnet: None,
        },
    },
    // ARQ (Arqma, RandomARQ): Monero's key scheme under prefix 0x2cca = 11466, rendering `ar…`.
    // Source: arqma/arqma@4b067e8c22d1feeab3f78c848c44fc24a1bcdd0e src/cryptonote_config.h L252
    // (integrated 0x116bc7 and subaddress 0x6847 are not minted). Its GOV_WALLET_ADDRESS (L264)
    // and DEV_WALLET_ADDRESS (L265) decode to this prefix with a valid checksum.
    CoinSpec {
        ticker: "arq",
        name: "Arqma",
        hd_slip44: None,
        params: FamilyParams::CryptoNote {
            network_byte: 0x2cca,
            network_byte_testnet: None,
        },
    },
    // C64 (C64 Chain, RandomWOW): a Wownero-derived chain that keeps Wownero's standard prefix
    // 4146 = 0x1032, rendering `Wo…`. Source: c64chain-mainnet v1.1.1 (c64chain.com download,
    // sha256 94b0487f146a1334564918ef00a1d4ba9b8a14aa4d45998807ea81862c705812)
    // src/cryptonote_config.h L255 (integrated 6810, subaddress 12208 are not minted). Its source
    // embeds the dev-fund spend and view public keys and the matching address string
    // (simplewallet.h L56), which `validate.rs` re-encodes.
    CoinSpec {
        ticker: "c64",
        name: "C64 Chain",
        hd_slip44: None,
        params: FamilyParams::CryptoNote {
            network_byte: 4146,
            network_byte_testnet: None,
        },
    },
    // ---- Kaspa family ----
    // Kaspa (KAS): kaspanet/rusty-kaspa crypto/addresses/src/lib.rs (Prefix enum).
    CoinSpec {
        ticker: "kas",
        name: "Kaspa",
        hd_slip44: None,
        params: FamilyParams::KaspaAddr {
            prefix: "kaspa",
            prefix_testnet: Some("kaspatest"),
        },
    },
    // Karlsen (KLS): a Kaspa (BlockDAG) fork; address scheme is byte-identical to Kaspa's
    // `kaspa-addresses` crate with the prefix swapped ("karlsen"/"karlsentest" vs "kaspa"/
    // "kaspatest"). Source: karlsen-network/rusty-karlsen crypto/addresses/src/lib.rs (Prefix enum).
    CoinSpec {
        ticker: "kls",
        name: "Karlsen",
        hd_slip44: None,
        params: FamilyParams::KaspaAddr {
            prefix: "karlsen",
            prefix_testnet: Some("karlsentest"),
        },
    },
    // Spectre (SPR): a Kaspa (BlockDAG) fork mining SpectreX/AstroBWTv3; the address scheme is the
    // unmodified `kaspa-addresses` crate with the prefix swapped. Source:
    // spectre-project/rusty-spectre crypto/addresses/src/lib.rs — `Prefix::{Mainnet => "spectre",
    // Testnet => "spectretest", Simnet => "spectresim", Devnet => "spectredev"}`, same
    // `Version::{PubKey, PubKeyECDSA, ScriptHash}` set as upstream Kaspa.
    CoinSpec {
        ticker: "spr",
        name: "Spectre",
        hd_slip44: None,
        params: FamilyParams::KaspaAddr {
            prefix: "spectre",
            prefix_testnet: Some("spectretest"),
        },
    },
    // ---- Ergo family ----
    // ERG: Autolykos2's coin. Source: ergoplatform/sigma-rust
    // ergotree-ir/src/chain/address.rs (AddressEncoder) + ergo-chain-types/src/ec_point.rs.
    CoinSpec {
        ticker: "erg",
        name: "Ergo",
        hd_slip44: None,
        params: FamilyParams::Ergo,
    },
    // ---- Alephium family ----
    // ALPH: Blake3's coin. Source: alephium/alephium-web3 packages/web3/src/address/address.ts
    // (addressFromPublicKey, default keyType) + AddressType.P2PKH = 0x00.
    CoinSpec {
        ticker: "alph",
        name: "Alephium",
        hd_slip44: None,
        params: FamilyParams::Alephium,
    },
    // ---- Ethereum family (continued) ----
    // Ubiq (UBQ): an Ethereum fork; address derivation is identical (EIP-55 checksummed
    // keccak160), no chain params differ — same as ETC/ETH above.
    CoinSpec {
        ticker: "ubq",
        name: "Ubiq",
        hd_slip44: Some(108), // SLIP-44: satoshilabs/slips
        params: FamilyParams::Ethereum,
    },
    // EthereumPoW (ETHW) and OctaSpace (OCTA) are EVM chains that inherit Ethereum's address
    // derivation unchanged (EIP-55 checksummed keccak160 of the uncompressed pubkey).  The family
    // takes no per-coin parameters, so these rows add no new bytes to get wrong: the KAT is that
    // both reproduce the address `etc_eth_address_privkey_one` already pins for privkey=1.
    CoinSpec {
        ticker: "ethw",
        name: "EthereumPoW",
        hd_slip44: None,
        params: FamilyParams::Ethereum,
    },
    CoinSpec {
        ticker: "octa",
        name: "OctaSpace",
        hd_slip44: None,
        params: FamilyParams::Ethereum,
    },
    // Parallax (PLX, XHash): a go-ethereum fork with chain id 2110 whose `common.Address` is the
    // 20-byte EIP-55 form (ParallaxProtocol/parallax@9c903545db4f33c7075846d932084cb8d9e5c073
    // util/types.go L201-235, kernel/chainparams/config.go L45), derived exactly as Ethereum's:
    // `Keccak256(pubkey[1:])[12:]` (crypto/crypto.go L278-281). Its wallet derives at
    // `m/44'/60'` (wallet/hd.go L31), Ethereum's path, but SLIP-44 has no Parallax row, so
    // `hd_slip44: None`, as for `ethw` and `octa`.
    CoinSpec {
        ticker: "plx",
        name: "Parallax",
        hd_slip44: None,
        params: FamilyParams::Ethereum,
    },
    // QU (Quinvium, ethash, chain id 52401): a go-ethereum-style chain. Addresses are Ethereum's
    // 20-byte EIP-55 form with no chain-specific checksum (Lakylife/quinvium@22b9b831,
    // networks/mainnet.json; the chain answered `eth_chainId` 0xccb1 on 2026-12-05). Its CLI test
    // uses the Hardhat key whose address is the Ethereum one. No SLIP-44 row, so `hd_slip44: None`.
    CoinSpec {
        ticker: "qu",
        name: "Quinvium",
        hd_slip44: None,
        params: FamilyParams::Ethereum,
    },
    // PINCH (Pinch, ethash, chain id 5261646 = 0x50494e): a core-geth 1.13.0 patch that touches
    // only Ethash difficulty and rewards, so the address is Ethereum's plain EIP-55 form
    // (pinch-core-1.13.0-pinch.6.patch, announced on bitcointalk topic 5598995; the public RPC
    // answered `eth_chainId` 0x50494e on 2026-12-05). The patch has no licence header and was read
    // for facts only. No SLIP-44 row, so `hd_slip44: None`.
    CoinSpec {
        ticker: "pinch",
        name: "Pinch",
        hd_slip44: None,
        params: FamilyParams::Ethereum,
    },
    // Quai (QUAI, KawPoW/SHA/Scrypt merged mining): Ethereum's address, `Keccak256(pubkey[1:])[12:]`
    // with EIP-55 case, scoped by its first two bytes. Byte 0 is the location (Cyprus1 = 0x00) and
    // bit 7 of byte 1 selects the ledger (clear = Quai, set = Qi). Source:
    // dominant-strategies/go-quai@6561a9f89a027fb5b76fbe75ecf48ffe93c8370d common/address.go
    // (`AddressBytes.Location`, `IsInQuaiLedgerScope`); quais.js@87e02f08 src/wallet/bip44/bip44.ts
    // (`deriveNextAddressNode`), src/wallet/utils.ts (`isValidAddressForZone`) and
    // src/wallet/quai-hdwallet.ts (`_coinType = 994`, parent path m/44'/994'). SLIP-44 994 "QUAI
    // Quai Network" (969 is Qi).
    CoinSpec {
        ticker: "quai",
        name: "Quai",
        hd_slip44: Some(994),
        params: FamilyParams::Quai,
    },
    // ---- XDAG family ----
    // XDAG: modern account address = Base58Check(HASH160(compressed_pubkey)), no version byte.
    // Source: XDagger/xdagj (MIT) crypto/keys/AddressUtils.toBytesAddress +
    // crypto/encoding/Base58.encodeCheck; docs/algos/xdag.md.
    CoinSpec {
        ticker: "xdag",
        name: "XDAG",
        hd_slip44: None,
        params: FamilyParams::Xdag,
    },
    // ---- Warthog family ----
    // Warthog (WART): address = HEX(HASH160(compressed_pubkey) ‖ SHA256(HASH160(..))[0..4]) —
    // the same hash160 payload as XDAG above, rendered as bare lowercase hex under a SINGLE
    // SHA-256 checksum rather than Base58Check's double. Source: warthog-network/core (MIT)
    // src/shared/src/crypto/crypto.cpp (`PubKey::address`) + src/shared/src/crypto/address.cpp
    // (`AddressView::serialize` / `to_string`).
    CoinSpec {
        ticker: "wart",
        name: "Warthog",
        hd_slip44: None,
        params: FamilyParams::Warthog,
    },
    // ---- Epic Cash family ----
    // Epic Cash (EPIC): an epicbox address is Base58Check([0x01, 0x00] ‖ compressed secp256k1
    // pubkey) (Bitcoin alphabet, SHA256d checksum), 52 characters starting `es`, followed by
    // `@<relay domain>`. Source: EpicCash/epic-wallet libwallet/src/epicbox_address.rs +
    // libwallet/src/base58.rs; pool-side validation in epic-nodejs-pool lib/utils.js
    // (`parseMinerAddress`). The wallet derives its own epicbox key from the wallet seed, so an
    // address minted here from a random key is NOT restorable from an Epic wallet seed.
    CoinSpec {
        ticker: "epic",
        name: "Epic Cash",
        hd_slip44: None,
        params: FamilyParams::Epic,
    },
    // ---- Parano1d family ----
    // Parano1d (NOID): address = bech32m("o", Poseidon2b_ADDRFIX(spend_secret)), a 32-byte hash of
    // the secret with no curve and no version byte. The wallet holds one 32-byte master secret and
    // derives spend secret `n` from it; the address the official wallet shows first is index 0.
    // Source: ignotusnemo/parano1d@52938433 (Apache-2.0) noid_poseidon2b/src/primitives.rs
    // (`derive_address`, `ADDRESS_HRP`, `parse_address`) + noid_node/src/wallet/keystore.rs
    // (`MasterSecret::derive_spend_secret`).
    CoinSpec {
        ticker: "noid",
        name: "Parano1d",
        hd_slip44: None,
        params: FamilyParams::Noid,
    },
    // ---- Quantus family ----
    // Quantus Network (ML-DSA-87): address = SS58(prefix 189, Poseidon2(public key)). Source:
    // Quantus-Network/chain primitives/dilithium-crypto (`IdentifyAccount`: `hash_bytes(public)`),
    // Quantus-Network/qp-poseidon (MIT-0) `hash_bytes`, quantus-cli `src/cli/address_format.rs`.
    CoinSpec {
        ticker: "quan",
        name: "Quantus",
        hd_slip44: None,
        params: FamilyParams::Quantus,
    },
    // ---- Nockchain family ----
    // Nockchain (NOCK): address = base58 of the Tip5 digest of the master Cheetah public key (the
    // v1 "payee hash"). No version byte, no prefix and no checksum. Source:
    // zorp-corp/nockchain@ed1edfcc (MIT OR Apache-2.0) hoon/common/slip10.hoon,
    // hoon/common/ztd/three.hoon, hoon/common/tx-engine-0.hoon. LuckyPool's address pattern is
    // `^[1-9A-HJ-NP-Za-km-z]{40,55}$`.
    CoinSpec {
        ticker: "nock",
        name: "Nockchain",
        hd_slip44: None,
        params: FamilyParams::Nock,
    },
    // ---- Decred family ----
    // Decred (DCR): address = Base58([0x07, 0x3f] ‖ RIPEMD160(BLAKE256(compressed pubkey)) ‖
    // BLAKE256(BLAKE256(..))[..4]), 35 characters starting `Ds`. WIF = Base58([0x22, 0xde] ‖ 0x00 ‖
    // key ‖ BLAKE256(..)[..4]) starting `Pm`. Source: decred/dcrd (ISC) chaincfg/mainnetparams.go,
    // dcrutil/wif.go, dcrutil/hash160.go, txscript/stdaddr, crypto/blake256; decred/base58
    // base58check.go. SLIP-44 coin type 42, but Decred wallets seed from a 33-word PGP list, so
    // there is no `--hd` row.
    CoinSpec {
        ticker: "dcr",
        name: "Decred",
        hd_slip44: None,
        params: FamilyParams::Decred,
    },
    // ---- Nexa family ----
    // Nexa (NEXA, NexaPow): address = cashaddr("nexa", 0x98 ‖ 0x17 ‖ 0x00 ‖ 0x51 ‖ 0x14 ‖
    // HASH160(0x21 ‖ compressed pubkey)), the pay-to-public-key-template form. WIF = Base58Check
    // (35 ‖ key ‖ 0x01), opening `6`. Source: gitlab.com/nexa/nexa@11bfbf90 (MIT)
    // src/chainparams.cpp L648-663 and src/cashaddrenc.h L17-20; vectors from nexa/libnexa-ts@5cbf6a3f
    // (MIT). Mainnet only. Nexa wallets seed from a BIP39 phrase on m/44'/29223', but this tool does
    // not derive it (no KAT), so there is no `--hd` row.
    CoinSpec {
        ticker: "nexa",
        name: "Nexa",
        hd_slip44: None,
        params: FamilyParams::Nexa,
    },
    // ---- Proxima family ----
    // Proxima (PROX): address = "a/" + hex(BLAKE2b-256(0x00 || ed25519 public key)), the holder id
    // of a signature lock. The secret is a 32-byte RFC 8032 seed (the key store writes the 64-byte
    // seed || public key form). Source: lunfardo314/proxima@5c1817c6 (MIT) ledger/lock_signature.go,
    // ledger/base/tx_signature.go and ledger/constraints_serde.go; the key and holder id of
    // kb/archive/shipped/hands_on_proxi_script.md pin the hash. No checksum, no network prefix.
    CoinSpec {
        ticker: "prox",
        name: "Proxima",
        hd_slip44: None,
        params: FamilyParams::Proxima,
    },
    // ---- Snap family ----
    // Snap Coin (SNAP): address = lowercase base 36 of the 32-byte Ed25519 public key read as a
    // big-endian integer; the private key is the seed written the same way. No prefix, no checksum.
    // Source: snap-coin/snap-coin@b4e68eec (MIT OR Apache-2.0) src/crypto/keys.rs, and DEV_WALLET in
    // src/core/economics.rs against the address its README prints.
    CoinSpec {
        ticker: "snap",
        name: "Snap Coin",
        hd_slip44: None,
        params: FamilyParams::Snap,
    },
    // ---- Iron Fish family ----
    // Iron Fish (IRON): Sapling-style Jubjub keys with Iron Fish's personalizations. The address is
    // the 64-hex encoding of ivk * P, with no diversifier, prefix or checksum; the secret is the
    // 32-byte spending key as 64 hex. Source: iron-fish/ironfish@c5c3c22b (MPL-2.0, facts and
    // vectors only) ironfish-rust/src/keys, ironfish-zkp/src/constants.rs and the key fixtures of
    // ironfish/src/wallet/exporter/encoders/json.test.ts.
    CoinSpec {
        ticker: "iron",
        name: "Iron Fish",
        hd_slip44: None,
        params: FamilyParams::IronFish,
    },
    // ---- Core family ----
    // Core Coin (XCB): Ed448 (RFC 8032) keys; address = "cb" + ICAN check digits + the last 20 bytes
    // of SHA3-256(public key), 44 hex characters. The secret is the 57-byte Ed448 private key
    // (114 hex). Source: core-coin/go-core common/types.go and crypto/crypto_test.go (facts and
    // the vector only; the repository's licence is the custom CORE License, so no code was taken).
    CoinSpec {
        ticker: "xcb",
        name: "Core",
        hd_slip44: None,
        params: FamilyParams::Core,
    },
    // ---- Midstate family ----
    // Midstate (MDS): the address is the BLAKE3 hash of a pay-to-public-key script over the master
    // public key of an MSS (Merkle signature) tree, written as 72 hex characters with a four-byte
    // BLAKE3 checksum. The secret is the 24-word BIP39 phrase of the official wallet. Source:
    // ciphernom/midstate@68514c84 (GPL-3.0), facts and vectors only.
    CoinSpec {
        ticker: "mds",
        name: "Midstate",
        hd_slip44: None,
        params: FamilyParams::Midstate,
    },
    // ---- Xelis family ----
    // Xelis (XEL): address = bech32 (classic constant) with `:` as the separator, HRP "xel"
    // (testnet "xet"), over `compressed_ristretto(s^-1 * H) ‖ 0x00`. The private key is a
    // curve25519 scalar, 32 bytes little-endian. Source: xelis-project/xelis-blockchain@db59b5c2
    // (BSD-3-Clause) xelis_common/src/crypto/{address.rs, bech32.rs, elgamal/key.rs} and
    // xelis_common/src/config.rs.
    CoinSpec {
        ticker: "xel",
        name: "Xelis",
        hd_slip44: None,
        params: FamilyParams::Xelis,
    },
    // ---- Neural Engine Byte family ----
    // Neural Engine Byte (NEB): address = bech32m("neb", BLAKE3(ed25519 public key)), a 32-byte
    // payload with no witness version. The secret is a 32-byte RFC 8032 Ed25519 seed. Source:
    // SilasEigen/neb v1.0.9 (Apache-2.0) spec/node.md section 5.2 and
    // node/crates/neb-wallet/src/{wallet.rs, address.rs}.
    CoinSpec {
        ticker: "neb",
        name: "Neural Engine Byte",
        hd_slip44: None,
        params: FamilyParams::Neb,
    },
    // ---- Tari family ----
    // Tari (XTM): dual address `0x00 ‖ features ‖ view_pk ‖ spend_pk ‖ DammSum`, base58 in three
    // parts. The keys come from a 24-word CipherSeed: Argon2d/ChaCha20 around 16 bytes of entropy,
    // and each private key is a Blake2b-512 domain-separated hash of that entropy, reduced modulo
    // the Ristretto255 group order. Source: tari-project/tari@ae2296bc (BSD-3-Clause)
    // base_layer/common_types/src/{tari_address, dammsum.rs, seeds} and
    // base_layer/transaction_components/src/key_manager/wallet_types.rs.
    CoinSpec {
        ticker: "xtm",
        name: "Tari",
        hd_slip44: None,
        params: FamilyParams::Tari,
    },
    // ---- Zano family ----
    // Zano (ZANO, ProgPowZ): spend secret = (seed ‖ Keccak256(seed)) mod l, view secret =
    // Keccak256(spend) mod l, address = block-base58(varint(0xc5) ‖ spend_pub ‖ view_pub ‖
    // Keccak256[..4]), secret = the 26-word seed phrase. Source:
    // hyle-team/zano@d49f34aa8d7978586990aa83922df0f567a8ae3b src/crypto/crypto.cpp,
    // src/currency_core/{account.cpp, currency_format_utils.cpp, currency_config.h},
    // src/common/mnemonic-encoding.cpp. SLIP-44 1018 is registered to Zano, but Zano wallets derive
    // no BIP44 path, so `hd_slip44: None`.
    CoinSpec {
        ticker: "zano",
        name: "Zano",
        hd_slip44: None,
        params: FamilyParams::Zano,
    },
    // ---- QRL family ----
    // QRL (Quantum Resistant Ledger, RandomX merge-mined): an XMSS key, whose address is derived
    // from a 51-byte extended seed ("hexseed"). Address form: theQRL/qrllib@2492c607
    // src/qrl/qrlHelper.h L17-37. SLIP-44 238 is registered to QRL, but QRL wallets do not derive
    // through BIP32, so there is no HD path. XMSS keys are stateful: see `families::qrl`.
    CoinSpec {
        ticker: "qrl",
        name: "QRL",
        hd_slip44: None,
        params: FamilyParams::Qrl,
    },
    // SCASH ("Satoshi Cash", RandomX): Bitcoin's base58 bytes (P2PKH 0x00, WIF 0x80; testnet
    //      0x6f / 0xef) with its OWN bech32 HRP "scash" (testnet "tscash"). The witness program is
    //      the same HASH160 as Bitcoin's for a given key; only the HRP and checksum differ.
    //      Source: scashnetwork/scash@adf24717a49d8c9c52fa54e1b175641e652f87b5 (MIT, branch
    //      `scash_master`, the network's default) src/kernel/chainparams.cpp: `CScashMainParams`
    //      L638 (PUBKEY_ADDRESS), L640 (SECRET_KEY), L644 (bech32_hrp "scash");
    //      `CScashTestNetParams` L741, L747 (bech32_hrp "tscash"). The same file's `CMainParams`
    //      (L151, "bc") is Bitcoin's own chain, kept by the fork and NOT Scash's network: an
    //      earlier revision of this row read that class and minted `bc1q…`, which Scash pools
    //      refuse. Live corroboration: the Scash web wallet Forlingham/scash_web_wallet_next.js
    //      (README, donation address) pays `scash1qy48v7frkutlthqq7uqs8lk5fam24tghjdxqtf5`.
    CoinSpec {
        ticker: "scash",
        name: "Scash",
        hd_slip44: None,
        params: FamilyParams::SegwitV0 {
            hrp: "scash",
            hrp_testnet: Some("tscash"),
            wif: 0x80,
            p2pkh_version: &[0x00],
            p2pkh_version_testnet: Some(&[0x6f]),
        },
    },
    // ALPHA (Unicity Alpha, RandomX): Bitcoin params EXCEPT the bech32 HRP — P2PKH 0x00,
    // WIF 0x80 (both Bitcoin-identical), bech32 HRP "alpha" (testnet "talpha").  The witness
    // program is the same HASH160 as Bitcoin for a given key; only the HRP + checksum differ.
    // Source: unicitynetwork/alpha (MIT), src/kernel/chainparams.cpp.
    CoinSpec {
        ticker: "alpha",
        name: "Unicity Alpha",
        hd_slip44: None,
        params: FamilyParams::SegwitV0 {
            hrp: "alpha",
            hrp_testnet: Some("talpha"),
            wif: 0x80,
            p2pkh_version: &[0x00],
            p2pkh_version_testnet: Some(&[0x6f]),
        },
    },
    // ---- Zcash-family transparent P2PKH ----
    // Two-byte PUBKEY_ADDRESS prefixes, so these rows were previously expressible only in the
    // separate HD table (whose version field was already a byte slice).  Version + WIF bytes and
    // SLIP-44 coin types are the ones `tests/hd_kat.rs` already locks against its published-vector
    // oracle; each row's citation is that file's table.
    //   zec  Zcash          slip44 133  PUBKEY_ADDRESS 0x1C,0xB8  SECRET_KEY 0x80  zcash/zcash
    //   btg  Bitcoin Gold   slip44 156  PUBKEY_ADDRESS 0x26       SECRET_KEY 0x80  BTCGPU/BTCGPU
    //   kmd  Komodo         slip44 141  PUBKEY_ADDRESS 0x3C       SECRET_KEY 0xBC  KomodoPlatform/komodo
    //   btcz BitcoinZ       slip44 177  PUBKEY_ADDRESS 0x1C,0xB8  SECRET_KEY 0x80  btcz/bitcoinz
    //   zer  Zero           slip44 323  PUBKEY_ADDRESS 0x1C,0xB8  SECRET_KEY 0x80  zerocurrency/zero
    // `version_testnet: None` throughout — the testnet prefixes are not source-verified, so
    // `--testnet` errors rather than emitting a wrong-network address.
    CoinSpec {
        ticker: "zec",
        name: "Zcash (transparent)",
        params: FamilyParams::P2pkh {
            version: &[0x1c, 0xb8],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
        hd_slip44: Some(133),
    },
    CoinSpec {
        ticker: "btg",
        name: "Bitcoin Gold",
        params: FamilyParams::P2pkh {
            version: &[0x26],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
        hd_slip44: Some(156),
    },
    CoinSpec {
        ticker: "kmd",
        name: "Komodo",
        params: FamilyParams::P2pkh {
            version: &[0x3c],
            version_testnet: None,
            wif: 0xbc,
            compressed: true,
        },
        hd_slip44: Some(141),
    },
    CoinSpec {
        ticker: "btcz",
        name: "BitcoinZ",
        params: FamilyParams::P2pkh {
            version: &[0x1c, 0xb8],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
        hd_slip44: Some(177),
    },
    CoinSpec {
        ticker: "zer",
        name: "Zero",
        params: FamilyParams::P2pkh {
            version: &[0x1c, 0xb8],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
        hd_slip44: Some(323),
    },
    // Zcash-family rows added from each coin's own chainparams, with the live-chain addresses
    // `validate.rs` pins. `version_testnet: None` for the reason above.
    //   yec   Ycash      ycashfoundation/ycash@624c12814e123ba0384d0b74e2b96fa5e2a373e6
    //         src/chainparams.cpp L149 PUBKEY_ADDRESS {0x1C,0x28} ("s1"), L153 SECRET_KEY {0x80},
    //         L89 bip44CoinType=347 = SLIP-44 347 "YEC Ycash". The LEGACY_PUBKEY_ADDRESS
    //         {0x1C,0xB8} (L172) is kept only for pre-fork founders addresses.
    CoinSpec {
        ticker: "yec",
        name: "Ycash",
        hd_slip44: Some(347),
        params: FamilyParams::P2pkh {
            version: &[0x1c, 0x28],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
    },
    //   zcl   Zclassic   ZclassicCommunity/zclassic@8c6ee678c099d8fb38732caf12856b32286e6e0b
    //         src/chainparams.cpp L158 {0x1C,0xB8} ("t1", Zcash's), L162 {0x80}, L84
    //         bip44CoinType=147 = SLIP-44 147 "ZCL ZClassic".
    CoinSpec {
        ticker: "zcl",
        name: "Zclassic",
        hd_slip44: Some(147),
        params: FamilyParams::P2pkh {
            version: &[0x1c, 0xb8],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
    },
    //   glink Gemlink    gemlink/gemlink@6f5780602989ff78a54c0b3081752cce3430c496 (branch
    //         development) src/chainparams.cpp L174 {0x1C,0x28} ("s1", Ycash's), L178 {0x80}. The
    //         source sets bip44CoinType=407, but SLIP-44 407 is "HDD HDDCash", so `hd_slip44:
    //         None`.
    CoinSpec {
        ticker: "glink",
        name: "Gemlink",
        hd_slip44: None,
        params: FamilyParams::P2pkh {
            version: &[0x1c, 0x28],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
    },
    //   ltz   LitecoinZ  litecoinz-core/litecoinz@9d375679009f60e7e443fd50b305f35f9fd3c14c
    //         src/chainparams.cpp L170 {0x0A,0xB3} ("L1"), L174 {0x80}, L76 bip44CoinType=221 =
    //         SLIP-44 221 "LTZ LitecoinZ". The params also set bech32_hrp="ltz" (L185) and
    //         SegwitHeight=590000, but coinbases pay `L1…`, so the row is P2PKH (as for `kad`).
    CoinSpec {
        ticker: "ltz",
        name: "LitecoinZ",
        hd_slip44: Some(221),
        params: FamilyParams::P2pkh {
            version: &[0x0a, 0xb3],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
    },
    // SUGAR (Sugarchain): sugarchain-project/sugarchain@64bc05cc src/chainparams.cpp L264-270: PUBKEY_ADDRESS 63 (`S…`), SECRET_KEY 128, bech32_hrp "sugar".
    CoinSpec {
        ticker: "sugar",
        name: "Sugarchain",
        hd_slip44: None,
        params: FamilyParams::SegwitV0 {
            hrp: "sugar",
            hrp_testnet: None,
            wif: 0x80,
            p2pkh_version: &[0x3f],
            p2pkh_version_testnet: None,
        },
    },
    // ADVC (AdventureCoin): CryptoDevelopmentServices/AdventureCoin@337bb987 chainparams.cpp L153-159: PUBKEY_ADDRESS 23, SECRET_KEY 123, bech32_hrp "advc".
    CoinSpec {
        ticker: "advc",
        name: "AdventureCoin",
        hd_slip44: None,
        params: FamilyParams::SegwitV0 {
            hrp: "advc",
            hrp_testnet: None,
            wif: 0x7b,
            p2pkh_version: &[0x17],
            p2pkh_version_testnet: None,
        },
    },
    // MGPC (Magpiecoin): mgpc-lab/MagpieCoin@3de7819f chainparams.cpp L141-147: PUBKEY_ADDRESS 51, SECRET_KEY 211, bech32_hrp "mgpc".
    CoinSpec {
        ticker: "mgpc",
        name: "Magpiecoin",
        hd_slip44: None,
        params: FamilyParams::SegwitV0 {
            hrp: "mgpc",
            hrp_testnet: None,
            wif: 0xd3,
            p2pkh_version: &[0x33],
            p2pkh_version_testnet: None,
        },
    },
    // MWC (MinersWorldCoin): Miners-World-Coin-MWC/MinersWorldCoin@de4f341b chainparams.cpp L149-155: PUBKEY_ADDRESS 20, SECRET_KEY 123, bech32_hrp "mwc".
    //         Not MimbleWimbleCoin, which shares the ticker.
    CoinSpec {
        ticker: "mwc",
        name: "MinersWorldCoin",
        hd_slip44: None,
        params: FamilyParams::SegwitV0 {
            hrp: "mwc",
            hrp_testnet: None,
            wif: 0x7b,
            p2pkh_version: &[0x14],
            p2pkh_version_testnet: None,
        },
    },
    // CPU (CPUchain): cpuchain/cpuchain@1c055a90 src/kernel/chainparams.cpp L138-144: PUBKEY_ADDRESS 28, SECRET_KEY 128, bech32_hrp "cpu".
    CoinSpec {
        ticker: "cpu",
        name: "CPUchain",
        hd_slip44: None,
        params: FamilyParams::SegwitV0 {
            hrp: "cpu",
            hrp_testnet: None,
            wif: 0x80,
            p2pkh_version: &[0x1c],
            p2pkh_version_testnet: None,
        },
    },
    // LYNC (Lyncoin): lyncoin/lyncoin@c289540d src/kernel/chainparams.cpp L159-165: PUBKEY_ADDRESS 234, SECRET_KEY 126, bech32_hrp "lc".
    CoinSpec {
        ticker: "lync",
        name: "Lyncoin",
        hd_slip44: None,
        params: FamilyParams::SegwitV0 {
            hrp: "lc",
            hrp_testnet: None,
            wif: 0x7e,
            p2pkh_version: &[0xea],
            p2pkh_version_testnet: None,
        },
    },
    // MBC (MicroBitcoin): MicroBitcoinOrg/MicroBitcoin@c32b4586 chainparams.cpp L169-175: PUBKEY_ADDRESS 26 (`B…`), SECRET_KEY 128, bech32_hrp "mbc".
    CoinSpec {
        ticker: "mbc",
        name: "MicroBitcoin",
        hd_slip44: None,
        params: FamilyParams::SegwitV0 {
            hrp: "mbc",
            hrp_testnet: None,
            wif: 0x80,
            p2pkh_version: &[0x1a],
            p2pkh_version_testnet: None,
        },
    },
    // BCBO (BitcoBoost): Bitcoboost/bitcoboost-core@ea6d71f1 src/kernel/chainparams.cpp L229-235: PUBKEY_ADDRESS 25 (`B…`), SECRET_KEY 153, bech32_hrp "bb".
    CoinSpec {
        ticker: "bcbo",
        name: "BitcoBoost",
        hd_slip44: None,
        params: FamilyParams::SegwitV0 {
            hrp: "bb",
            hrp_testnet: None,
            wif: 0x99,
            p2pkh_version: &[0x19],
            p2pkh_version_testnet: None,
        },
    },
    // URX (UraniumX): UraniumX/UraniumX@f9d6a23a chainparams.cpp L134-136: PUBKEY_ADDRESS 68, SECRET_KEY 12 (no bech32).
    CoinSpec {
        ticker: "urx",
        name: "UraniumX",
        hd_slip44: None,
        params: FamilyParams::P2pkh {
            version: &[0x44],
            version_testnet: None,
            wif: 0x0c,
            compressed: true,
        },
    },
    // KRGN (Kerrigan): kerrigan-network/kerrigan@282e7590 chainparams.cpp L662-666: PUBKEY_ADDRESS 45, SECRET_KEY 204 (the repo's key_tests.cpp still holds Dash's address byte 76 and is not used).
    CoinSpec {
        ticker: "krgn",
        name: "Kerrigan",
        hd_slip44: None,
        params: FamilyParams::P2pkh {
            version: &[0x2d],
            version_testnet: None,
            wif: 0xcc,
            compressed: true,
        },
    },
    // VIPS (VIPSTARCOIN): VIPSTARCOIN/VIPSTARCOIN@b33cf2b9 chainparams.cpp L176-178: PUBKEY_ADDRESS 70, SECRET_KEY 128 (no bech32).
    CoinSpec {
        ticker: "vips",
        name: "VIPSTARCOIN",
        hd_slip44: None,
        params: FamilyParams::P2pkh {
            version: &[0x46],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
    },
    // PEPEW (Pepepow): MattF42/PePe-core@bc08108c src/chainparams.cpp L202-206: PUBKEY_ADDRESS 55 (`P…`), SECRET_KEY 204; a Dash fork, not Kaspa. Its key_tests.cpp still holds Dash vectors (address byte 76) and is not used.
    CoinSpec {
        ticker: "pepew",
        name: "Pepepow",
        hd_slip44: None,
        params: FamilyParams::P2pkh {
            version: &[0x37],
            version_testnet: None,
            wif: 0xcc,
            compressed: true,
        },
    },
    // JUNO (Juno): juno-cash/junocash@484a0613 src/chainparams.cpp L156-160: PUBKEY_ADDRESS {0x1C,0xB8} (`t1…`, as Zcash), SECRET_KEY 0x80. Transparent form only: Juno pays shielded Orchard addresses after the miner moves coins.
    CoinSpec {
        ticker: "juno",
        name: "Juno",
        hd_slip44: None,
        params: FamilyParams::P2pkh {
            version: &[0x1c, 0xb8],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
    },
    // YDA (YadaCoin): pdxwebdev/yadacoin@bb39b3b8: python-bitcoinlib P2PKHBitcoinAddress (version 0), WIF 0x80 || key || 0x01 in yadacoin/core/config.py L648-654. Bitcoin's bytes exactly.
    CoinSpec {
        ticker: "yda",
        name: "YadaCoin",
        hd_slip44: None,
        params: FamilyParams::P2pkh {
            version: &[0x00],
            version_testnet: None,
            wif: 0x80,
            compressed: true,
        },
    },
    // dgb: deferred until its KATs land.  (vtc landed: it is a SegWit v0 row above, with
    // single-key, --legacy and testnet KATs in the wallet crate and BIP44/84/86 vectors in
    // tests/hd_kat.rs.)
];

/// Look up a coin by ticker (case-insensitive).  Returns `None` for unknown tickers.
pub fn lookup(ticker: &str) -> Option<&'static CoinSpec> {
    COINS.iter().find(|c| c.ticker.eq_ignore_ascii_case(ticker))
}

/// One runtime coin-token family: the family name, every parameter [`parse_token`] accepts for it,
/// and a human syntax line plus a worked example for CLI help.
///
/// This is the **single** source for three things that must agree: the parser's parameter
/// allow-list, its unknown-family error message, and the `forager wallet list` help text.  The help
/// text used to be a hand-maintained copy of the grammar and could drift from what the parser
/// actually accepted.
#[derive(Debug, Clone, Copy)]
pub struct TokenSyntax {
    /// Family name — the part before the `:` in a coin token.
    pub family: &'static str,
    /// Every `key=` this family accepts, required and optional alike.
    pub keys: &'static [&'static str],
    /// Every bare flag (a parameter with no `=`) this family accepts.
    pub flags: &'static [&'static str],
    /// Human-readable grammar for help output.
    pub syntax: &'static str,
    /// A worked example token.  Every entry's example must parse — see the
    /// `every_grammar_family_parses_its_example` test.
    pub example: &'static str,
    /// What this family assumes but does not let the token state, or `None` when the token's
    /// parameters are the whole story.
    ///
    /// A token can only carry what [`parse_token`] has a slot for.  Where the encoder additionally
    /// hard-wires something a real chain varies — the P2PKH hash primitives, see
    /// [`FamilyParams::P2pkh`] — the token cannot express it and the parser cannot check it, so the
    /// only remaining defence is telling the user.  Printed verbatim by `forager-wallet list` and
    /// again beside the minted address; one line per `\n`, kept short enough for a terminal.
    pub caveat: Option<&'static str>,
}

/// The runtime coin-token grammar: one row per address family a token can drive.
///
/// The four zero-parameter families (`ethereum`, `ergo`, `alephium`, `xdag`) encode no per-coin
/// bytes, so their token is the bare family name plus the `:` the grammar requires.  Those four add
/// no capability over the `eth`/`erg`/`alph`/`xdag` table rows; they are here so every implemented
/// family is reachable through one grammar rather than a list of exceptions.
pub static TOKEN_GRAMMAR: &[TokenSyntax] = &[
    TokenSyntax {
        family: "p2pkh",
        keys: &["ver", "wif"],
        flags: &["uncompressed"],
        syntax: "p2pkh:ver=<byte>,wif=<byte>[,uncompressed]",
        example: "p2pkh:ver=0x00,wif=0x80",
        caveat: Some(
            "This token sets bytes, not hashes: it always uses Bitcoin's HASH160 pubkey hash\n\
             and Bitcoin's SHA256d base58check checksum. That is right for Bitcoin-derived\n\
             chains and WRONG for Groestlcoin (double-Groestl-512 checksum; use `--coin grs`)\n\
             and Decred (BLAKE-256, two-byte version) — for those, both the address and the\n\
             WIF are wrong, and no `ver=` can fix it.",
        ),
    },
    TokenSyntax {
        family: "segwit",
        keys: &["hrp", "wif", "ver"],
        flags: &[],
        syntax: "segwit:hrp=<str>,wif=<byte>[,ver=<byte>]",
        example: "segwit:hrp=bc,wif=0x80",
        // The bech32 address itself carries no hash-based checksum, but `--legacy` and the WIF
        // both go through the same base58check encoder as `p2pkh:`, so they inherit its
        // assumption. Spelled out rather than cross-referenced: the two caveats are printed
        // independently, and a user reading the `segwit:` line may never see the `p2pkh:` one.
        caveat: Some(
            "The `--legacy` address form and the WIF are base58check with Bitcoin's SHA256d\n\
             checksum, so they are wrong for a chain that changed it (Groestlcoin: use\n\
             `--coin grs`).",
        ),
    },
    TokenSyntax {
        family: "taproot",
        keys: &["hrp"],
        flags: &[],
        syntax: "taproot:hrp=<str>",
        example: "taproot:hrp=prl",
        caveat: None,
    },
    TokenSyntax {
        family: "cryptonote",
        keys: &["net", "net_test"],
        flags: &[],
        syntax: "cryptonote:net=<int>[,net_test=<int>]",
        example: "cryptonote:net=18",
        caveat: None,
    },
    TokenSyntax {
        family: "kaspa",
        keys: &["prefix"],
        flags: &[],
        syntax: "kaspa:prefix=<str>",
        example: "kaspa:prefix=kaspa",
        caveat: None,
    },
    TokenSyntax {
        family: "ethereum",
        keys: &[],
        flags: &[],
        syntax: "ethereum:",
        example: "ethereum:",
        caveat: None,
    },
    TokenSyntax {
        family: "conflux",
        keys: &["prefix"],
        flags: &[],
        syntax: "conflux:prefix=<str>",
        example: "conflux:prefix=cfx",
        caveat: Some(
            "The prefix is part of the checksum, so a wrong one mints an address that decodes\n             on no network. Conflux's own prefixes are `cfx`, `cfxtest` and `net<id>`.",
        ),
    },
    TokenSyntax {
        family: "ergo",
        keys: &[],
        flags: &[],
        syntax: "ergo:",
        example: "ergo:",
        caveat: None,
    },
    TokenSyntax {
        family: "alephium",
        keys: &[],
        flags: &[],
        syntax: "alephium:",
        example: "alephium:",
        caveat: None,
    },
    TokenSyntax {
        family: "xdag",
        keys: &[],
        flags: &[],
        syntax: "xdag:",
        example: "xdag:",
        caveat: None,
    },
    TokenSyntax {
        family: "warthog",
        keys: &[],
        flags: &[],
        syntax: "warthog:",
        example: "warthog:",
        caveat: None,
    },
    TokenSyntax {
        family: "epic",
        keys: &[],
        flags: &[],
        syntax: "epic:",
        example: "epic:",
        caveat: Some(
            "The key is a random secp256k1 key, not one derived from an Epic wallet seed, so the\n\
             address cannot be restored from an Epic wallet. Epic payouts are interactive\n\
             Mimblewimble slates exchanged through epicbox. Mainnet only.",
        ),
    },
    TokenSyntax {
        family: "noid",
        keys: &[],
        flags: &[],
        syntax: "noid:",
        example: "noid:",
        caveat: None,
    },
    TokenSyntax {
        family: "quantus",
        keys: &[],
        flags: &[],
        syntax: "quantus:",
        example: "quantus:",
        caveat: None,
    },
    TokenSyntax {
        family: "nock",
        keys: &[],
        flags: &[],
        syntax: "nock:",
        example: "nock:",
        caveat: Some(
            "The address is the v1 payee hash of the master key of a BIP39 phrase, and it has no\n\
             checksum: a mistyped address is still valid and its funds are lost.",
        ),
    },
    TokenSyntax {
        family: "xelis",
        keys: &[],
        flags: &[],
        syntax: "xelis:",
        example: "xelis:",
        caveat: None,
    },
    TokenSyntax {
        family: "neb",
        keys: &[],
        flags: &[],
        syntax: "neb:",
        example: "neb:",
        caveat: None,
    },
    TokenSyntax {
        family: "tari",
        keys: &[],
        flags: &[],
        syntax: "tari:",
        example: "tari:",
        caveat: None,
    },
    TokenSyntax {
        family: "zano",
        keys: &[],
        flags: &[],
        syntax: "zano:",
        example: "zano:",
        caveat: None,
    },
    TokenSyntax {
        family: "quai",
        keys: &[],
        flags: &[],
        syntax: "quai:",
        example: "quai:",
        caveat: None,
    },
    TokenSyntax {
        family: "groestlcoin",
        keys: &[],
        flags: &[],
        syntax: "groestlcoin:",
        example: "groestlcoin:",
        caveat: None,
    },
    TokenSyntax {
        family: "nexa",
        keys: &[],
        flags: &[],
        syntax: "nexa:",
        example: "nexa:",
        caveat: Some(
            "Mainnet only, and the single-key `nexa:nqtsq5g5...` form. A Nexa wallet seeds from a
             BIP39 phrase, which this raw key is not part of.",
        ),
    },
    TokenSyntax {
        family: "proxima",
        keys: &[],
        flags: &[],
        syntax: "proxima:",
        example: "proxima:",
        caveat: Some(
            "A Proxima address has no checksum: a mistyped address is still well-formed and its\n\
             funds are lost.",
        ),
    },
    TokenSyntax {
        family: "snap",
        keys: &[],
        flags: &[],
        syntax: "snap:",
        example: "snap:",
        caveat: Some(
            "A Snap address has no checksum: a mistyped address is still well-formed and its\n\
             funds are lost.",
        ),
    },
    TokenSyntax {
        family: "ironfish",
        keys: &[],
        flags: &[],
        syntax: "ironfish:",
        example: "ironfish:",
        caveat: Some(
            "An Iron Fish address has no checksum: a mistyped address is still well-formed and its\n\
             funds are lost.",
        ),
    },
    TokenSyntax {
        family: "core",
        keys: &[],
        flags: &[],
        syntax: "core:",
        example: "core:",
        caveat: None,
    },
    TokenSyntax {
        family: "midstate",
        keys: &[],
        flags: &[],
        syntax: "midstate:",
        example: "midstate:",
        caveat: None,
    },
    TokenSyntax {
        family: "decred",
        keys: &[],
        flags: &[],
        syntax: "decred:",
        example: "decred:",
        caveat: Some(
            "Mainnet only, and the `Ds` pay-to-pubkey-hash form. Decred wallets seed from a 33-word\n\
             list, not BIP39, so this raw key cannot be restored from a Decred wallet seed.",
        ),
    },
];

/// The [`TokenSyntax::caveat`] for a runtime coin token's family, or `None` if it has none.
///
/// Keyed off the token's `family:` prefix, so the warning printed beside a minted address comes
/// from the same grammar row as the `forager-wallet list` help text — a caveat cannot appear in one
/// place and not the other.  `None` for a table ticker (which has no `:`) and for an unknown
/// family, both of which are the caller's own error to report.
pub fn token_caveat(token: &str) -> Option<&'static str> {
    let (family, _) = token.split_once(':')?;
    TOKEN_GRAMMAR
        .iter()
        .find(|g| g.family == family)
        .and_then(|g| g.caveat)
}

/// Parse a runtime `family:params` coin token into an ad-hoc [`CoinSpec`].
///
/// This is the escape hatch for coins not in the [`COINS`] table: it lets a user drive one of the
/// already-implemented (and KAT-gated) family *encoders* with hand-supplied parameters, so a new
/// Bitcoin/Monero/Kaspa fork can be minted without a code change.  The params are comma-separated
/// `key=value` pairs; integers are decimal unless `0x`-prefixed.  [`TOKEN_GRAMMAR`] lists the
/// families and their parameters.
///
/// **UNVERIFIED — the caller MUST warn.** Every [`COINS`] row is gated by a known-answer test; a
/// token's bytes are user-supplied and unchecked, so a wrong version byte yields a
/// valid-*looking* address that silently misdirects the payout.  The encoder is trusted; the
/// parameters are not.  The `ticker`/`name`/prefix strings are interned (see [`intern`]) and live
/// for the process lifetime, so calling this repeatedly with the same token allocates once.
///
/// A token is also narrower than a family: it can only say what the grammar has a slot for.  The
/// `p2pkh:` token supplies version and WIF bytes but no hash primitives, and the encoder's
/// Bitcoin pair is wrong for some real chains — [`token_caveat`] carries the text the caller must
/// print, and [`FamilyParams::P2pkh`] names the chains and cites them.
pub fn parse_token(token: &str) -> Result<CoinSpec, String> {
    let (family, rest) = token
        .split_once(':')
        .ok_or_else(|| format!("coin token '{token}' is not of the form 'family:params'"))?;

    let Some(grammar) = TOKEN_GRAMMAR.iter().find(|g| g.family == family) else {
        let names: Vec<&str> = TOKEN_GRAMMAR.iter().map(|g| g.family).collect();
        return Err(format!(
            "unknown coin family '{family}' (expected {})",
            names.join(" | ")
        ));
    };

    // Split the params into `key=value` pairs and bare flags (e.g. `uncompressed`).
    let mut kv: Vec<(&str, &str)> = Vec::new();
    let mut flags: Vec<&str> = Vec::new();
    for part in rest.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match part.split_once('=') {
            Some((k, v)) => kv.push((k.trim(), v.trim())),
            None => flags.push(part),
        }
    }
    // Reject an unrecognised parameter instead of ignoring it.  A mistyped optional parameter —
    // `net_tets=`, `uncompresed` — would otherwise be dropped in silence and mint a valid-looking
    // address built from the wrong parameters, which is the one failure this escape hatch must not
    // hide.  A mistyped *required* parameter is already caught by `req` below.
    if let Some((key, _)) = kv.iter().copied().find(|(k, _)| !grammar.keys.contains(k)) {
        return Err(format!(
            "token '{token}': family '{family}' has no '{key}=' parameter (expected {})",
            grammar.syntax
        ));
    }
    if let Some(flag) = flags.iter().copied().find(|f| !grammar.flags.contains(f)) {
        return Err(format!(
            "token '{token}': family '{family}' has no '{flag}' flag (expected {})",
            grammar.syntax
        ));
    }

    let get = |key: &str| kv.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
    let req = |key: &str| get(key).ok_or_else(|| format!("token '{token}': missing '{key}='"));

    let params = match family {
        "p2pkh" => FamilyParams::P2pkh {
            version: intern_bytes(vec![parse_byte(req("ver")?)?]),
            version_testnet: None,
            wif: parse_byte(req("wif")?)?,
            compressed: !flags.contains(&"uncompressed"),
        },
        "segwit" => FamilyParams::SegwitV0 {
            hrp: intern(req("hrp")?.to_string()),
            hrp_testnet: None,
            wif: parse_byte(req("wif")?)?,
            p2pkh_version: intern_bytes(vec![match get("ver") {
                Some(v) => parse_byte(v)?,
                None => 0x00,
            }]),
            p2pkh_version_testnet: None,
        },
        "taproot" => FamilyParams::Taproot {
            hrp: intern(req("hrp")?.to_string()),
            hrp_testnet: None,
            wif: None,
            wif_testnet: None,
        },
        // A custom row has no second network to name, so the testnet prefix is the mainnet one.
        // The generator's `--testnet` then mints the same address, which is correct for a token
        // that was given exactly one prefix.
        "conflux" => {
            let hrp = intern(req("prefix")?.to_string());
            FamilyParams::Conflux {
                hrp,
                hrp_testnet: hrp,
            }
        }
        "cryptonote" => FamilyParams::CryptoNote {
            network_byte: parse_uint(req("net")?)?,
            network_byte_testnet: match get("net_test") {
                Some(v) => Some(parse_uint(v)?),
                None => None,
            },
        },
        "kaspa" => FamilyParams::KaspaAddr {
            prefix: intern(req("prefix")?.to_string()),
            prefix_testnet: None,
        },
        // The zero-parameter families: nothing to read out of the token.
        "ethereum" => FamilyParams::Ethereum,
        "ergo" => FamilyParams::Ergo,
        "alephium" => FamilyParams::Alephium,
        "xdag" => FamilyParams::Xdag,
        "warthog" => FamilyParams::Warthog,
        "epic" => FamilyParams::Epic,
        "noid" => FamilyParams::Noid,
        "quantus" => FamilyParams::Quantus,
        "nock" => FamilyParams::Nock,
        "xelis" => FamilyParams::Xelis,
        "neb" => FamilyParams::Neb,
        "tari" => FamilyParams::Tari,
        "groestlcoin" => FamilyParams::Groestlcoin,
        "quai" => FamilyParams::Quai,
        "zano" => FamilyParams::Zano,
        "decred" => FamilyParams::Decred,
        "nexa" => FamilyParams::Nexa,
        "proxima" => FamilyParams::Proxima,
        "snap" => FamilyParams::Snap,
        "ironfish" => FamilyParams::IronFish,
        "core" => FamilyParams::Core,
        "midstate" => FamilyParams::Midstate,
        // Unreachable while `TOKEN_GRAMMAR` and this match list the same families — the lookup above
        // already rejected any name the grammar does not carry.  Report it instead of panicking, so a
        // grammar row added without an arm here degrades to a clear message; the
        // `every_grammar_family_parses_its_example` test proves the two agree.
        other => {
            return Err(format!(
                "coin family '{other}' is declared in the grammar but not implemented"
            ))
        }
    };

    Ok(CoinSpec {
        ticker: intern(token.to_string()),
        name: intern(format!("custom {family}")),
        params,
        // A runtime token names no chain, so no SLIP-44 coin type is knowable: HD is never offered
        // for one. `--hd` takes a table ticker.
        hd_slip44: None,
    })
}

/// Intern an owned string as `'static`, reusing the allocation if this exact value has been
/// interned before.
///
/// [`CoinSpec`] holds `&'static str` because every row in [`COINS`] is a compile-time literal;
/// [`parse_token`] mints a row at runtime and so has to produce `'static` data from an owned
/// `String`. It did that with a bare `Box::leak` per call, justified by a comment reading "only
/// runtime coin tokens reach this, in the one-shot `wallet` CLI path — never a loop or hot path".
/// That was true of the CLI and false of the crate: `forager-addr` is published, and `parse_token`
/// is `pub`. A caller that re-reads its configuration — the miner reloading a pool token — leaked
/// three allocations per parse, forever, growing with uptime rather than with the number of coins
/// it had ever seen. A library cannot rely on a property of one of its callers.
///
/// Interning restores the bound the comment claimed: memory is proportional to the number of
/// *distinct* values interned, not to the number of calls, so re-parsing the same token in a loop
/// allocates once and then never again. Deliberate leaking remains, and remains the right shape —
/// an interned value is genuinely immortal, and there is no free to get wrong.
///
/// This is not a defence against an attacker feeding unbounded distinct tokens; nothing that hands
/// arbitrary strings to a coin-table parser is in a position to be defended from here. It closes
/// the case that arises without an adversary, which is the one that was actually reachable.
fn intern(s: String) -> &'static str {
    static POOL: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let pool = POOL.get_or_init(Mutex::default);
    // A panic inside the critical section cannot leave the set inconsistent — the only operations
    // are a lookup and an insert of an already-leaked reference — so a poisoned lock is recoverable
    // rather than a reason to abort a payout-address parse.
    let mut pool = pool.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(hit) = pool.get(s.as_str()) {
        return hit;
    }
    let leaked: &'static str = Box::leak(s.into_boxed_str());
    pool.insert(leaked);
    leaked
}

/// Intern an owned byte vector as `'static`, for a runtime token's version prefix. Same reasoning
/// and same bound as [`intern`].
fn intern_bytes(v: Vec<u8>) -> &'static [u8] {
    static POOL: OnceLock<Mutex<HashSet<&'static [u8]>>> = OnceLock::new();
    let pool = POOL.get_or_init(Mutex::default);
    let mut pool = pool.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(hit) = pool.get(v.as_slice()) {
        return hit;
    }
    let leaked: &'static [u8] = Box::leak(v.into_boxed_slice());
    pool.insert(leaked);
    leaked
}

/// Parse a `u64` in decimal, or hex when `0x`/`0X`-prefixed.
///
/// Digits only: no sign. Both `str::parse::<u64>` and [`u64::from_str_radix`] accept a leading `+`,
/// so `p2pkh:ver=0x+00` and `cryptonote:net=+18` parsed cleanly before this guard. That matters
/// more here than it would in a general-purpose parser, because this whole path is the
/// **unverified** escape hatch: a token's bytes are never checked against a known-answer test, so
/// the grammar is the only thing standing between a typo and a valid-looking address that
/// misdirects a payout. A parser that accepts input the documented grammar does not describe —
/// `<int>`, not `[+-]<int>` — narrows that gap for no one's benefit; a version byte has no sign.
fn parse_uint(s: &str) -> Result<u64, String> {
    let (digits, radix) = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => (hex, 16),
        None => (s, 10),
    };
    let malformed = || format!("invalid integer '{s}' (use decimal, or 0x-prefixed hex)");
    let digits_only = !digits.is_empty()
        && digits.bytes().all(|b| match radix {
            16 => b.is_ascii_hexdigit(),
            _ => b.is_ascii_digit(),
        });
    if !digits_only {
        return Err(malformed());
    }
    // Overflow is still `from_str_radix`'s to catch: the guard above is about shape, not range.
    u64::from_str_radix(digits, radix).map_err(|_| malformed())
}

/// Parse a single byte (0..=255) in decimal or `0x` hex.
fn parse_byte(s: &str) -> Result<u8, String> {
    let v = parse_uint(s)?;
    u8::try_from(v).map_err(|_| format!("byte value '{s}' out of range (0..=255)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_is_case_insensitive() {
        assert!(lookup("BTC").is_some());
        assert!(lookup("btc").is_some());
        assert!(lookup("Btc").is_some());
    }

    #[test]
    fn lookup_unknown_returns_none() {
        assert!(lookup("unknown_coin_xyz").is_none());
    }

    #[test]
    fn all_tickers_are_lowercase() {
        for spec in COINS {
            assert_eq!(
                spec.ticker,
                spec.ticker.to_ascii_lowercase(),
                "ticker must be lowercase: {}",
                spec.ticker
            );
        }
    }

    #[test]
    fn no_duplicate_tickers() {
        let mut seen = std::collections::HashSet::new();
        for spec in COINS {
            assert!(
                seen.insert(spec.ticker),
                "duplicate ticker: {}",
                spec.ticker
            );
        }
    }

    /// Every modelled version prefix is one or two bytes wide — the only widths any modelled chain
    /// uses. An empty prefix would make `detect_family` match every base58check address.
    #[test]
    fn version_prefixes_are_one_or_two_bytes() {
        for spec in COINS {
            for v in spec.params.p2pkh_version_prefixes() {
                assert!(
                    (1..=2).contains(&v.len()),
                    "{}: version prefix must be 1..=2 bytes, got {v:?}",
                    spec.ticker
                );
            }
        }
    }

    /// Every [`TOKEN_GRAMMAR`] row's worked example parses, and the row is self-consistent: the
    /// `syntax` and `example` both begin with the family name plus `:`.  This is what proves the
    /// grammar table and the `parse_token` match arms list the same families — a row added to one
    /// and not the other fails here instead of at a user's prompt.
    #[test]
    fn every_grammar_family_parses_its_example() {
        for g in TOKEN_GRAMMAR {
            let prefix = format!("{}:", g.family);
            assert!(g.syntax.starts_with(&prefix), "syntax: {}", g.syntax);
            assert!(g.example.starts_with(&prefix), "example: {}", g.example);
            let spec = parse_token(g.example)
                .unwrap_or_else(|e| panic!("example for '{}' must parse: {e}", g.family));
            assert_eq!(spec.ticker, g.example);
            // A runtime token names no chain, so HD is never offered for one.
            assert!(spec.hd_slip44.is_none(), "{}", g.family);
        }
    }

    /// The `p2pkh` token names the hashes it assumes and the chains that assumption is wrong for.
    ///
    /// This is the guarantee the grammar cannot make structurally: [`FamilyParams::P2pkh`] carries
    /// version and WIF bytes but no hasher, so `parse_token` has nothing to validate and no way to
    /// refuse a Groestlcoin or Decred token — those tokens are well-formed. The caveat is the only
    /// thing standing between a user and a silently wrong address, so pin its contents rather than
    /// its mere presence.
    #[test]
    fn the_p2pkh_caveat_names_the_hashes_it_assumes_and_the_chains_it_is_wrong_for() {
        let row = TOKEN_GRAMMAR
            .iter()
            .find(|g| g.family == "p2pkh")
            .expect("the grammar has a p2pkh row");
        let caveat = row.caveat.expect("the p2pkh row must carry a caveat");
        for needle in ["HASH160", "SHA256d", "Groestlcoin", "Decred"] {
            assert!(caveat.contains(needle), "p2pkh caveat omits {needle}");
        }
    }

    /// The caveat reaches the user for the token they actually typed, not just for the bare family
    /// name — the CLI looks it up by the `--coin` argument it was handed.
    #[test]
    fn token_caveat_resolves_for_any_spelling_of_a_caveated_family() {
        let p2pkh = TOKEN_GRAMMAR
            .iter()
            .find(|g| g.family == "p2pkh")
            .and_then(|g| g.caveat);
        // Groestlcoin's own PUBKEY_ADDRESS=36 / SECRET_KEY=128 (src/kernel/chainparams.cpp): the
        // exact token that parses cleanly and mints an address Groestlcoin will not recognise.
        assert_eq!(token_caveat("p2pkh:ver=0x24,wif=0x80"), p2pkh);
        assert_eq!(token_caveat("p2pkh:ver=0x00,wif=0x80,uncompressed"), p2pkh);
        assert!(token_caveat("ethereum:").is_none());
        assert!(token_caveat("btc").is_none()); // a table ticker is not a token
        assert!(token_caveat("bogus:x=1").is_none());
    }

    /// Every caveat is printable: non-empty, and no blank line inside it. Both render as a bare
    /// `!!` in the CLI, which reads as a warning that forgot to say anything.
    #[test]
    fn every_caveat_has_only_non_empty_lines() {
        for g in TOKEN_GRAMMAR {
            let Some(caveat) = g.caveat else { continue };
            assert!(!caveat.is_empty(), "{}: empty caveat", g.family);
            for line in caveat.lines() {
                assert!(!line.trim().is_empty(), "{}: blank caveat line", g.family);
            }
        }
    }

    #[test]
    fn grammar_family_names_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for g in TOKEN_GRAMMAR {
            assert!(
                seen.insert(g.family),
                "duplicate token family: {}",
                g.family
            );
        }
    }

    /// Every implemented [`Family`] is reachable through some coin token, so the escape hatch has no
    /// blind spot: a fork of any supported family can be minted without a code change.
    #[test]
    fn grammar_covers_every_family() {
        let reachable: Vec<Family> = TOKEN_GRAMMAR
            .iter()
            .map(|g| parse_token(g.example).unwrap().family())
            .collect();
        for f in [
            Family::P2pkh,
            Family::SegwitV0,
            Family::Taproot,
            Family::Ethereum,
            Family::CryptoNote,
            Family::KaspaAddr,
            Family::Ergo,
            Family::Alephium,
            Family::Xdag,
            Family::Epic,
        ] {
            assert!(reachable.contains(&f), "no coin token produces {f:?}");
        }
    }

    /// An unrecognised parameter is an error, not something to ignore.  A silently dropped
    /// `net_tets=` or `uncompresed` would mint an address from the wrong parameters.
    #[test]
    fn unknown_parameter_is_rejected() {
        for token in [
            "p2pkh:ver=0x00,wif=0x80,uncompresed", // mistyped flag
            "p2pkh:ver=0x00,wif=0x80,compressed",  // flag this family does not define
            "cryptonote:net=18,net_tets=53",       // mistyped optional key
            "ethereum:hrp=bc",                     // key on a zero-parameter family
            "taproot:hrp=prl,wif=0x80",            // key from another family
        ] {
            assert!(parse_token(token).is_err(), "{token} must be rejected");
        }
        // The spellings the grammar does define still parse.
        assert!(parse_token("p2pkh:ver=0x00,wif=0x80,uncompressed").is_ok());
        assert!(parse_token("cryptonote:net=18,net_test=53").is_ok());
    }

    /// An integer parameter is digits, with no sign.
    ///
    /// Both `str::parse::<u64>` and `u64::from_str_radix` accept a leading `+`, so the first block
    /// below all parsed before the guard in [`parse_uint`]: `p2pkh:ver=0x+00` yielded version byte
    /// `0x00` and `cryptonote:net=+18` yielded Monero's prefix, from tokens the documented grammar
    /// (`<int>`, `<byte>`) does not describe. This is the *unverified* escape hatch — a token's
    /// bytes never meet a known-answer test — so the grammar is the only check they get, and
    /// accepting input it does not describe widens the one gap that matters.
    ///
    /// The second block was already rejected, by `from_str_radix` erroring on a negative into an
    /// unsigned type and on an empty string. Those are properties of the callee, not decisions this
    /// parser was making, so they are pinned here rather than left to be re-derived.
    #[test]
    fn an_integer_parameter_does_not_take_a_sign() {
        for token in [
            "p2pkh:ver=0x+00,wif=0x80",
            "p2pkh:ver=+0,wif=0x80",
            "p2pkh:ver=0x00,wif=+128",
            "cryptonote:net=+18",
            "cryptonote:net=18,net_test=+53",
        ] {
            assert!(parse_token(token).is_err(), "{token} must be rejected");
        }
        for token in [
            "p2pkh:ver=-1,wif=0x80",
            "p2pkh:ver=0x,wif=0x80",
            "p2pkh:ver=,wif=0x80",
        ] {
            assert!(parse_token(token).is_err(), "{token} must be rejected");
        }

        // The spellings the grammar does describe are untouched, in both radices.
        assert!(parse_token("p2pkh:ver=0x00,wif=0x80").is_ok());
        assert!(parse_token("p2pkh:ver=0,wif=128").is_ok());
        assert!(parse_token("p2pkh:ver=0X1E,wif=0x9E").is_ok());
        assert_eq!(parse_uint("0x1e"), Ok(30));
        assert_eq!(parse_uint("30"), Ok(30));
        // Range is still checked, and separately from shape.
        assert!(parse_byte("256").is_err());
        assert!(parse_uint("0xfffffffffffffffff").is_err());
    }

    /// Re-parsing a token allocates once, not once per call.
    ///
    /// [`parse_token`] has to produce `'static` data from runtime strings, and used to do it with a
    /// bare `Box::leak` on every success — three allocations per call, never reused. The comment
    /// defending that said the path was "never a loop or hot path", which described the `wallet`
    /// CLI rather than the crate: `forager-addr` is published and `parse_token` is `pub`, so a
    /// caller re-reading its configuration grew with its uptime instead of with the number of
    /// distinct coins it had seen.
    ///
    /// Pointer equality is the assertion because it is the property that matters — that the second
    /// parse returned the *same* allocation, not merely an equal string. Comparing the strings
    /// would pass under the old code too.
    #[test]
    fn parsing_the_same_token_twice_reuses_one_allocation() {
        const TOKEN: &str = "p2pkh:ver=0x1e,wif=0x9e";
        let a = parse_token(TOKEN).unwrap();
        let b = parse_token(TOKEN).unwrap();

        assert!(std::ptr::eq(a.ticker, b.ticker), "ticker re-leaked");
        assert!(std::ptr::eq(a.name, b.name), "name re-leaked");
        let (va, _) = a.params.p2pkh_parts().unwrap();
        let (vb, _) = b.params.p2pkh_parts().unwrap();
        assert!(std::ptr::eq(va, vb), "version prefix re-leaked");

        // Equal values interned through different call sites and different owned `String`s still
        // land on one allocation: `name` here is `format!("custom p2pkh")` built afresh each time.
        assert_eq!(a.name, "custom p2pkh");

        // A genuinely different token is a different allocation — interning must not be collapsing
        // distinct values onto one another.
        let c = parse_token("p2pkh:ver=0x00,wif=0x80").unwrap();
        assert!(!std::ptr::eq(a.ticker, c.ticker));
        assert!(
            std::ptr::eq(a.name, c.name),
            "same family, same name string"
        );
        let (vc, _) = c.params.p2pkh_parts().unwrap();
        assert!(!std::ptr::eq(va, vc));
        assert_eq!(vc, &[0x00u8][..]);
    }

    /// The unknown-family message names every family the grammar carries, so it stays correct as the
    /// grammar grows.
    #[test]
    fn unknown_family_error_lists_the_grammar() {
        let err = parse_token("bogus:x=1").unwrap_err();
        for g in TOKEN_GRAMMAR {
            assert!(err.contains(g.family), "{err} omits {}", g.family);
        }
    }

    /// `family()` agrees with the params variant for every row — the invariant the removed
    /// `CoinSpec::family` field could previously violate.
    #[test]
    fn derived_family_matches_params_variant() {
        for spec in COINS {
            let expected = match spec.params {
                FamilyParams::P2pkh { .. } => Family::P2pkh,
                // Groestlcoin is SegWit v0 with its own base58check hash; see its variant.
                FamilyParams::SegwitV0 { .. } | FamilyParams::Groestlcoin => Family::SegwitV0,
                FamilyParams::Taproot { .. } => Family::Taproot,
                FamilyParams::Ethereum | FamilyParams::Quai => Family::Ethereum,
                FamilyParams::CryptoNote { .. } | FamilyParams::Carrot { .. } => Family::CryptoNote,
                FamilyParams::KaspaAddr { .. } => Family::KaspaAddr,
                FamilyParams::Ergo => Family::Ergo,
                FamilyParams::Alephium => Family::Alephium,
                FamilyParams::Xdag => Family::Xdag,
                FamilyParams::Warthog => Family::Warthog,
                FamilyParams::Epic => Family::Epic,
                FamilyParams::Conflux { .. } => Family::Conflux,
                FamilyParams::Noid => Family::Noid,
                FamilyParams::Quantus => Family::Quantus,
                FamilyParams::Nock => Family::Nock,
                FamilyParams::Xelis => Family::Xelis,
                FamilyParams::Neb => Family::Neb,
                FamilyParams::Tari => Family::Tari,
                FamilyParams::Zano => Family::Zano,
                FamilyParams::Qrl => Family::Qrl,
                FamilyParams::Decred => Family::Decred,
                FamilyParams::Nexa => Family::Nexa,
                FamilyParams::Proxima => Family::Proxima,
                FamilyParams::Snap => Family::Snap,
                FamilyParams::IronFish => Family::IronFish,
                FamilyParams::Core => Family::Core,
                FamilyParams::Midstate => Family::Midstate,
            };
            assert_eq!(spec.family(), expected, "{}", spec.ticker);
        }
    }
}

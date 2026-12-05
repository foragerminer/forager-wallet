//! Payout-address **detection** — the inverse of derivation. Given an arbitrary address string,
//! sniff which [`Family`] it belongs to, using the same prefixes / HRPs / version bytes / checksums
//! the [`crate::coins`] table encodes. Advisory only: a caller compares the detected family against
//! what a pool expects and *warns* on a mismatch — nothing here rejects an address or blocks mining
//! (a valid-but-unrecognized address must still run).
//!
//! Detection is checksum-verified wherever the scheme has a checksum at all — base58check
//! double-SHA256 (double Groestl-512 for Groestlcoin), bech32/bech32m polymod, the CashAddr polymod for the Kaspa family, Blake2b-256
//! for Ergo, Keccak-256 for CryptoNote and for Ethereum's EIP-55 — so a corrupted address is not
//! answered confidently.
//!
//! One family rests on structural shape, and it is marked at its arm. Alephium has no checksum to
//! verify: it is `Base58(0x00 ‖ Blake2b256(pubkey))` with nothing appended, so a length and a
//! leading byte are all there is to test. That is a property of the scheme, not a gap here.
//!
//! Ethereum is a partial case, and honestly so. A `0x` address is 40 hex nibbles with no appended
//! checksum; EIP-55 adds one by choosing the *case* of the hex letters, so an address written in
//! mixed case carries a checksum and is verified, while one written all-lower or all-upper carries
//! none and is accepted as it stands. That is not this crate declining to check — an all-lowercase
//! address is valid and common, and rejecting it would warn a user off a correctly configured
//! payout. What is checked is checked; what carries nothing cannot be.

use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use crate::codec::{self, base58, bech32, cashaddr, conflux, cryptonote, nock, tari};
use crate::coins::{
    Family, FamilyParams, COINS, DECRED_P2PKH_VERSION, EPICBOX_VERSION, GROESTLCOIN_HRP,
    GROESTLCOIN_P2PKH_VERSION, GROESTLCOIN_P2PKH_VERSION_TESTNET, IRONFISH_ADDRESS_HEX_LEN,
    NEB_ADDRESS_LEN, NEB_HRP, NEXA_P2PKT_HEADER, NEXA_PREFIX, NOID_ADDRESS_LEN, NOID_HRP,
    PROXIMA_HEX_LEN, PROXIMA_PREFIX, QUANTUS_SS58_PREFIX, SNAP_ADDRESS_LENS, TARI_NETWORK_MAINNET,
    XELIS_HRP, XELIS_HRP_TESTNET, XELIS_SEPARATOR, ZANO_ADDRESS_PREFIX,
    ZANO_AUDITABLE_ADDRESS_PREFIX,
};

/// Characters in a Warthog address: 24 bytes (`hash160(20) ‖ checksum(4)`), two nibbles each.
const WARTHOG_HEX_LEN: usize = 48;

/// Payload length of a Decred address once the checksum is removed: `version(2) ‖ hash160(20)`.
const DECRED_PAYLOAD_LEN: usize = 22;

/// Base58 characters in an epicbox address: 39 bytes (`version(2) ‖ pubkey(33) ‖ checksum(4)`).
const EPICBOX_BASE58_LEN: usize = 52;

/// Payload length of an epicbox address once the checksum is removed: `version(2) ‖ pubkey(33)`.
const EPICBOX_PAYLOAD_LEN: usize = 35;

/// Longest address string detection will look at, in bytes.
///
/// This is a deliberate guard on untrusted input, not a validity rule. Most of what
/// [`detect_family`] does below is linear, but step 4 reaches [`base58::decode`], which is
/// quadratic in the input length — one bignum multiply-accumulate per character over an
/// accumulator that grows with the input. The strings arriving here are payout addresses out of a
/// miner's configuration, so their length is chosen by whoever wrote that file, and an unbounded
/// quadratic on input somebody else chooses is a denial-of-service shape.
///
/// 128 is the smallest round number comfortably clear of everything detection can legitimately
/// classify. The longest is a 99-character auditable Zano address (`aZx…`, [`zano_family`]); the
/// longest plain CryptoNote one is 95 characters
/// (`varint(prefix) ‖ spend(32) ‖ view(32) ‖ checksum(4)` through the block-base58 scheme — see
/// [`cryptonote_tag`]); a `karlsentest:` version-1 Kaspa address is 75, a bech32m Taproot address
/// 62, a base58check P2PKH address 35. The margin leaves room for a longer prefix a future coin row
/// might bring without anyone having to revisit this number, and still bounds the worst case to a
/// few thousand limb operations.
///
/// Measured in bytes rather than characters: a multi-byte string only trips the cap sooner, and
/// nothing detection models is non-ASCII, so it would have been classified `None` regardless.
const MAX_ADDR_LEN: usize = 128;

/// Detection's cap must sit at or below the one [`base58::decode`] enforces, so that base58's cap
/// can never be what silently stops classifying a string detection was still willing to look at.
/// Checked at compile time — the two constants live in different modules for different reasons, and
/// this is the relationship between them.
const _: () = assert!(MAX_ADDR_LEN <= base58::MAX_INPUT_LEN);

/// Best-effort classification of `addr` into an address [`Family`]. `None` when nothing we model
/// matches — the caller treats that as "can't tell", not "invalid".
pub fn detect_family(addr: &str) -> Option<Family> {
    let a = addr.trim();
    // Nothing to classify, and — see [`MAX_ADDR_LEN`] — nothing worth spending quadratic time on.
    if a.is_empty() || a.len() > MAX_ADDR_LEN {
        return None;
    }

    // 1. Ethereum: `0x` + 40 hex nibbles, with the EIP-55 case checksum verified when the address
    //    carries one. See [`eip55_case_checksum_holds`] for what "carries one" means and why an
    //    address that does not is still accepted.
    if let Some(rest) = a.strip_prefix("0x").or_else(|| a.strip_prefix("0X")) {
        if rest.len() == ETH_HEX_LEN
            && rest.bytes().all(|b| b.is_ascii_hexdigit())
            && eip55_case_checksum_holds(rest)
        {
            return Some(Family::Ethereum);
        }
    }

    // 1b. Warthog: 48 hex characters encoding `hash160(20) ‖ SHA256(hash160)[0..4]`, with the
    //     checksum verified. Source: `warthog-network/core@54403b8`
    //     `src/shared/src/crypto/address.cpp` — `Address(std::string_view)` parses 24 bytes of hex
    //     and compares `sha256(bytes[0..20])[0..4]` against the trailing four. The derivation side
    //     is `forager-wallet`'s `families/warthog.rs`.
    //
    //     The checksum is the whole answer here. A Warthog address carries no prefix, no version
    //     byte and no human-readable part, so shape alone is just "48 hex characters" — a string a
    //     truncated hash or a mistyped secret could also produce. Nothing else modelled is bare hex
    //     (Ethereum is 40 nibbles behind a `0x`, handled above), so a verified checksum makes this
    //     unambiguous, and an unverified one would make it a guess.
    //
    //     Case-insensitive: the node emits lowercase, but its own parser accepts either, and a user
    //     pasting an uppercased address from a block explorer should not be warned off a correct
    //     payout.
    if a.len() == WARTHOG_HEX_LEN {
        if let Some(bytes) = crate::hexbytes::decode(a) {
            let (payload, checksum) = bytes.split_at(HASH160_LEN);
            if Sha256::digest(payload)[..4] == *checksum {
                return Some(Family::Warthog);
            }
        }
    }

    // 1b'. QRL: `Q` + 78 hex characters, checksum verified. See [`qrl_family`].
    if qrl_family(a) {
        return Some(Family::Qrl);
    }

    // 1c. Epic Cash epicbox address: `Base58Check([1, 0] ‖ pubkey(33))` with an optional
    //     `epicbox://` prefix and an optional `@domain[:port]` suffix. See [`epic_epicbox`].
    if epic_epicbox(a) {
        return Some(Family::Epic);
    }

    // 2. Kaspa-family CashAddr: `<prefix>:<payload>` where the CashAddr checksum verifies and the
    //    prefix is a modelled Kaspa prefix. The `prefix:` shape is unambiguous, but shape alone is
    //    not enough to answer confidently: this arm used to test only that the prefix matched and
    //    the payload used the bech32 charset, which meant a Kaspa address with one mistyped
    //    character was reported as a valid Kaspa address — from the very check whose job is to
    //    notice that. Every other arm below verifies a checksum before committing; this one now
    //    does too. The prefix is folded into the checksum, so this also separates the forks, which
    //    are otherwise byte-for-byte identical.
    if let Some(decoded) = cashaddr::decode(a) {
        if kaspa_prefixes().any(|p| p == decoded.prefix) {
            return Some(Family::KaspaAddr);
        }
    }

    // 2a'. Nexa: the same CashAddr checksum under the `nexa` prefix, claimed only for the
    //     pay-to-public-key-template payload (`0x98 0x17 0x00 0x51 0x14` and a 20-byte hash). Any
    //     other Nexa address type (a script vault, a group address) is a different payout target
    //     and comes back unrecognized. The derivation side is `forager-wallet`'s `families/nexa.rs`.
    if let Some(decoded) = cashaddr::decode(a) {
        if decoded.prefix == NEXA_PREFIX
            && decoded.version == NEXA_P2PKT_HEADER[0]
            && decoded.payload.len() == NEXA_P2PKT_HEADER.len() - 1 + 20
            && decoded.payload.starts_with(&NEXA_P2PKT_HEADER[1..])
        {
            return Some(Family::Nexa);
        }
    }

    // 2a''. Proxima: `a/` and 64 lowercase hex characters, the holder id of a signature lock. There
    //     is no checksum, so shape is all there is to check: the prefix, the exact length and the
    //     lowercase hex alphabet, which is how the node prints one. The `sigLock/` and `a(0x..)`
    //     spellings of the same bytes are not claimed. The derivation side is `forager-wallet`'s
    //     `families/proxima.rs`.
    if let Some(hex) = a.strip_prefix(PROXIMA_PREFIX) {
        if hex.len() == PROXIMA_HEX_LEN
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Some(Family::Proxima);
        }
    }

    // 2a-core. Core Coin: `cb`, two ICAN check digits and 40 lowercase hex characters. 44
    //     characters of hex with a prefix and a checksum, so no other family claims it and a
    //     mistyped one is refused. The derivation side is `forager-wallet`'s `families/core.rs`.
    if codec::core::is_valid(a) {
        return Some(Family::Core);
    }

    // 2a-mds. Midstate: 64 hex characters of a script hash and 8 of its BLAKE3 checksum, 72 lowercase
    //     hex characters in all, with the checksum verified, so a mistyped address is refused. The bare
    //     64-character form has no check and is not claimed. The derivation side is
    //     `forager-wallet`'s `families/midstate.rs`.
    if codec::midstate::is_valid(a) {
        return Some(Family::Midstate);
    }

    // 2b. Conflux Core Space (CIP-37): the same `<prefix>:<payload>` shape and the same CashAddr
    //     checksum as the arm above, under CIP-37's own base32 alphabet. The two alphabets share
    //     most of their letters, so shape cannot separate the schemes — the checksum and the
    //     modelled prefix do, and both are verified here before this arm commits.
    //
    //     This must not answer `Family::Ethereum`, even though Conflux derives its address from
    //     the same keccak160 of the same curve. The `0x…` form of that hash is a valid eSpace
    //     address and a *different* payout target, so reporting one family for the other would
    //     silently approve mining to the wrong address space.
    if let Some(decoded) = conflux::decode(a) {
        if conflux_prefixes().any(|p| p == decoded.prefix) {
            return Some(Family::Conflux);
        }
    }

    // 2c. Parano1d (NOID): `bech32m("o", payload)` with a 32-byte payload and **no** witness
    //     version. Source: `ignotusnemo/parano1d@52938433` `noid_poseidon2b/src/primitives.rs`
    //     (`Address::to_bech32`, `parse_address`). The derivation side is `forager-wallet`'s
    //     `families/noid.rs`.
    //
    //     The HRP, the checksum constant and the payload length are all checked. This is stricter
    //     than the reference parser, whose `bech32 0.11` decoder also takes the bech32 (non-m)
    //     checksum and non-zero padding bits for the same 32 bytes. The node never emits either
    //     spelling, so a string carrying one did not come from a Parano1d wallet and answering
    //     `Noid` for it would be a guess. It falls through and comes back unrecognized.
    if let Some((hrp, variant, payload)) = bech32::decode(a) {
        if hrp == NOID_HRP
            && variant == bech32::Variant::Bech32m
            && payload.len() == NOID_ADDRESS_LEN
        {
            return Some(Family::Noid);
        }
    }

    // 2c'. Neural Engine Byte (NEB): `bech32m("neb", lock)` with a 32-byte payload and **no**
    //     witness version. Source: `SilasEigen/neb@v1.0.9`
    //     `node/crates/neb-wallet/src/address.rs`. The derivation side is `forager-wallet`'s
    //     `families/neb.rs`. HRP, the bech32m constant and the payload length are all checked, so
    //     the bech32 (non-m) spelling of the same bytes is not claimed. The HRP also keeps this arm
    //     off every SegWit and other bech32m address.
    if let Some((hrp, variant, payload)) = bech32::decode(a) {
        if hrp == NEB_HRP && variant == bech32::Variant::Bech32m && payload.len() == NEB_ADDRESS_LEN
        {
            return Some(Family::Neb);
        }
    }

    // 2d. Xelis: classic bech32 behind a `:` separator, HRP `xel` or `xet`, checksum verified.
    //     See [`xelis_family`]. The Kaspa and Conflux arms above also split on `:`, but under a
    //     40-bit CashAddr checksum and their own prefixes, so neither claims a Xelis string.
    if let Some(family) = xelis_family(a) {
        return Some(family);
    }

    // 3. bech32 (SegWit v0) / bech32m (Taproot), keyed on a modelled HRP + checksum variant.
    if let Some((hrp, variant)) = bech32::verify(a) {
        if hrp_is_modelled(&hrp) {
            return Some(match variant {
                bech32::Variant::Bech32 => Family::SegwitV0,
                bech32::Variant::Bech32m => Family::Taproot,
            });
        }
    }

    // 4. The plain-base58 families, all decoded **once**. base58 decoding is a bignum
    //    multiply-accumulate per character, quadratic in the length; the base58check arm and the
    //    unchecked arm below it used to call it separately on the same string, paying that twice
    //    for one classification.
    if let Some(raw) = base58::decode(a) {
        // 4-. Decred: `Base58([0x07, 0x3f] ‖ hash160(20) ‖ checksum(4))`, where the checksum is the first
        //     four bytes of a double BLAKE-256, not Bitcoin's double SHA-256. The checksum and the
        //     two version bytes are both verified, so a mistyped address is not reported as Decred.
        //     Only the mainnet `Ds` form is claimed: a testnet `Ts`, or a `De`, `DS` or `Dk` address
        //     of another script type, is a different payout target and comes back unrecognized.
        //     Source: `decred/dcrd` `txscript/stdaddr` and `chaincfg/mainnetparams.go`; the
        //     derivation side is `forager-wallet`'s `families/decred.rs`.
        if let Some(payload) = base58::verify_check_blake256(&raw) {
            if payload.len() == DECRED_PAYLOAD_LEN && payload.starts_with(&DECRED_P2PKH_VERSION) {
                return Some(Family::Decred);
            }
        }

        // 4a. Base58check: verify the double-SHA256 checksum, which rules out lookalikes. Two
        //     modelled families share it, and the *payload length* is what separates them — both
        //     wrap the same 20-byte hash160, and only one puts a version byte in front of it:
        //       P2PKH — `version(1 or 2) ‖ hash160(20)` → payload is 21 or 22 bytes.
        //       XDAG  — bare `hash160(20)`, no version  → payload is exactly 20 bytes.
        //     Discriminating on the leading bytes alone cannot tell them apart, and used to get it
        //     actively wrong 5% of the time; see [`version_is_modelled`].
        if let Some(payload) = base58::verify_check(&raw) {
            if version_is_modelled(payload) {
                return Some(Family::P2pkh);
            }
            // XDAG's modern account address is `Base58Check(HASH160(compressed_pubkey))` with
            // **no** version byte — its one deviation from P2PKH. Source: XDagger/xdagj (MIT)
            // `crypto/keys/AddressUtils.toBytesAddress` + `crypto/encoding/Base58.encodeCheck`; the
            // derivation side is `forager-wallet`'s `families/xdag.rs`.
            //
            // A 20-byte checksum-valid payload is unambiguous against everything else modelled
            // here. P2PKH is 21 or 22 by the rule above. A WIF is `wif ‖ key(32)[‖ 0x01]`, 33 or 34
            // (`forager-wallet` `secret.rs`). Alephium is plain base58 with no checksum at all, and
            // Ergo's checksum is Blake2b, not double-SHA256, so neither reaches this arm except by
            // a 2^-32 accident — and if one did, its payload would be 29 and 34 bytes respectively.
            // CryptoNote uses the block-base58 scheme, a different encoding entirely.
            if payload.len() == HASH160_LEN {
                return Some(Family::Xdag);
            }
        }

        // 4a'. Groestlcoin P2PKH: `version ‖ hash160` under a double-Groestl-512 checksum. See
        //      [`groestlcoin_p2pkh`].
        if groestlcoin_p2pkh(&raw) {
            return Some(Family::P2pkh);
        }

        // 4b. Ergo P2PK: `Base58(prefix ‖ compressed_pubkey(33) ‖ Blake2b256(prefix ‖ pubkey)[..4])`
        //     — 38 bytes, and the only modelled family whose checksum is Blake2b rather than
        //     double-SHA256. Verified, for the reason the Kaspa arm above is: this used to test
        //     `starts_with('9')`, a 40..=60 length window and the base58 charset, so a mistyped or
        //     truncated Ergo address came back as a confident `Ergo` — and so did any base58 string
        //     that happened to open with a `9`, which is one character in 58. Detection exists to
        //     notice exactly that, and shape alone cannot.
        if let Some(family) = ergo_family(&raw) {
            return Some(family);
        }

        // 4b'. Quantus: SS58 with prefix 189, checksum verified. See [`quantus_family`].
        if let Some(family) = quantus_family(&raw) {
            return Some(family);
        }

        // 4c. Alephium: `Base58(0x00 ‖ Blake2b256(pubkey))` — 33 bytes, leading 0x00, no checksum.
        //     Comes after base58check so a real BTC/LTC P2PKH (25 bytes, valid checksum) is caught
        //     above. Alephium is the one family left with no checksum to verify: it has none to
        //     reuse, so its answer rests on the length and leading byte alone.
        if raw.len() == ALEPHIUM_LEN && raw[0] == 0x00 {
            return Some(Family::Alephium);
        }
    }

    // 4d. Tari: a mainnet dual address, three separately base58-encoded parts with a DammSum.
    //     See [`tari_family`]. Its own arm, because the split encoding does not decode as one
    //     base58 number to the same bytes.
    if let Some(family) = tari_family(a) {
        return Some(family);
    }

    // 4d. Zano: CryptoNote's block-base58 layout under Zano's two prefixes, checksum verified. See
    //     [`zano_family`]. No CryptoNote row carries either prefix, so the arm below never
    //     claims a Zano address.
    if let Some(family) = zano_family(a) {
        return Some(family);
    }

    // 5. CryptoNote / Monero: block-base58, `varint(prefix) ‖ spend(32) ‖ view(32) ‖ checksum(4)`,
    //    with the Keccak-256 checksum verified. Keyed on the coin table, so a fork with a
    //    multi-byte prefix (Zephyr `ZEPHYR…`, Salvium `SaLv…`) is recognised too — a
    //    first-character `4`/`8` test could only ever see Monero.
    if let Some(family) = cryptonote_family(a) {
        return Some(family);
    }

    // 6. Nockchain: plain base58 of a Tip5 digest, with no checksum and no prefix, so nothing
    //    anchors it but its shape. Last, so every family with a checksum has had its chance first,
    //    and narrowed to the 54 and 55 characters a real digest has (see
    //    [`nock::TYPICAL_MIN_LEN`]). Any shorter length is shared with a corrupted address of
    //    another family (an Ergo address is 51 characters), and answering `Nock` for it would turn a
    //    soft "can't tell" into a confident wrong mismatch. [`check`] still accepts the full 40 to 55
    //    range when a pool expects Nock.
    if a.len() >= nock::TYPICAL_MIN_LEN && nock::decode_digest(a).is_some() {
        return Some(Family::Nock);
    }

    // 10. Snap Coin: 49 or 50 lowercase base-36 characters standing for a value below 2^256. There
    //     is no checksum and no prefix, so this is the weakest arm and it comes last: every other
    //     family has had its chance first. The shape is the whole test. A mistyped Snap address is
    //     still a Snap address, which `forager-wallet`'s grammar caveat says aloud. The derivation
    //     side is its `families/snap.rs`.
    if SNAP_ADDRESS_LENS.contains(&a.len()) && snap_shaped(a) {
        return Some(Family::Snap);
    }

    // 11. Iron Fish: exactly 64 lowercase hex characters, the encoding of a Jubjub point. As with
    //     Snap there is no checksum and no prefix, and `forager-addr` carries no curve arithmetic,
    //     so whether the point is on the curve is not checked: the shape is the whole test, which
    //     makes this the other weak arm. A 64-hex private key pasted in place of an address has
    //     the same shape. The derivation side is `forager-wallet`'s `families/ironfish.rs`.
    if a.len() == IRONFISH_ADDRESS_HEX_LEN
        && a.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Some(Family::IronFish);
    }

    None
}

/// Whether `a` is lowercase base 36 (`0-9a-z`) standing for a value below 2^256, the shape of a
/// Snap Coin address (the public key as a big-endian integer).
///
/// The bound is checked digit by digit against `2^256` written in base 36, so it needs no
/// big-integer arithmetic: at the length of 2^256 itself the string must sort below it.
fn snap_shaped(a: &str) -> bool {
    const TWO_POW_256: &str = "6dp5qcb22im238nr3wvp0ic7q99w035jmy2iw7i6n43d37jtog";
    a.bytes()
        .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
        && (a.len() < TWO_POW_256.len() || a < TWO_POW_256)
}

/// Whether `a` is an Epic Cash epicbox address: `[epicbox://]<52 base58>[@host[:port]]`, where the
/// base58 part decodes to 39 bytes, the SHA256d checksum holds, the version bytes are
/// [`EPICBOX_VERSION`] and the key is a compressed secp256k1 point prefix (`02` or `03`).
///
/// Source: `EpicCash/epic-wallet` `libwallet/src/epicbox_address.rs` and the pool's
/// `epic-nodejs-pool` `lib/utils.js` `parseMinerAddress`, which applies the same rules. The
/// checksum and the version bytes are what make this unambiguous: no other modelled family decodes
/// to a 35-byte base58check payload with a `01 00` lead. The derivation side is `forager-wallet`'s
/// `families/epic.rs`.
fn epic_epicbox(a: &str) -> bool {
    let rest = a.strip_prefix("epicbox://").unwrap_or(a);
    let (body, domain) = match rest.split_once('@') {
        Some((body, domain)) => (body, Some(domain)),
        None => (rest, None),
    };
    if body.len() != EPICBOX_BASE58_LEN {
        return false;
    }
    if let Some(domain) = domain {
        let (host, port) = match domain.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (domain, None),
        };
        let host_ok = !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        let port_ok = port.is_none_or(|p| p.bytes().all(|b| b.is_ascii_digit()));
        if !host_ok || !port_ok {
            return false;
        }
    }
    let Some(raw) = base58::decode(body) else {
        return false;
    };
    let Some(payload) = base58::verify_check(&raw) else {
        return false;
    };
    payload.len() == EPICBOX_PAYLOAD_LEN
        && payload.starts_with(&EPICBOX_VERSION)
        && matches!(payload[EPICBOX_VERSION.len()], 0x02 | 0x03)
}

/// The outcome of checking one address against the family a pool is expected to pay out in. The
/// caller decides how loud to be: `Mismatch` is a real, actionable warning; `Unrecognized` is a
/// soft "couldn't classify" note; `Ok` is silent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The address matches the expected family (or a compatible one).
    Ok,
    /// The address parses cleanly as a *different* family than expected — almost always a real
    /// misconfiguration (mining to nowhere).
    Mismatch { detected: Family, expected: Family },
    /// Couldn't classify the address as anything modelled — warn softly, never block.
    Unrecognized,
}

/// Check `addr` against the `expected` family. Advisory: see [`Verdict`]. Never fails/blocks —
/// the caller turns a `Mismatch`/`Unrecognized` into a log warning and keeps mining.
pub fn check(addr: &str, expected: Family) -> Verdict {
    match detect_family(addr) {
        Some(f) if families_compatible(f, expected) => Verdict::Ok,
        Some(detected) => Verdict::Mismatch { detected, expected },
        // A NOCK address has no checksum, so detection only claims the 54 and 55 character form.
        // When the pool expects NOCK and nothing with a checksum claimed the string, the pool's own
        // rule (40 to 55 base58 characters, a value below `p^5`) is the fair test.
        None if expected == Family::Nock && nock::decode_digest(addr.trim()).is_some() => {
            Verdict::Ok
        }
        None => Verdict::Unrecognized,
    }
}

/// Whether a detected family should be accepted for an expected one. The three Bitcoin-script
/// families (P2PKH / SegWit v0 / Taproot) are interchangeable for a given coin — a user may paste a
/// legacy address for a segwit-capable coin — so we don't warn across them. Everything else must
/// match exactly.
fn families_compatible(detected: Family, expected: Family) -> bool {
    detected == expected || (is_bitcoin_script(detected) && is_bitcoin_script(expected))
}

fn is_bitcoin_script(f: Family) -> bool {
    matches!(f, Family::P2pkh | Family::SegwitV0 | Family::Taproot)
}

/// Human-readable family name for warnings.
pub fn family_name(f: Family) -> &'static str {
    match f {
        Family::P2pkh => "Bitcoin-style legacy (base58)",
        Family::SegwitV0 => "SegWit v0 (bech32)",
        Family::Taproot => "Taproot (bech32m)",
        Family::Ethereum => "Ethereum (0x)",
        Family::CryptoNote => "CryptoNote/Monero",
        Family::KaspaAddr => "Kaspa-family (CashAddr)",
        Family::Ergo => "Ergo P2PK",
        Family::Alephium => "Alephium",
        Family::Xdag => "XDAG",
        Family::Warthog => "Warthog (hex)",
        Family::Epic => "Epic Cash (epicbox)",
        Family::Conflux => "Conflux Core Space (CIP-37)",
        Family::Noid => "Parano1d (bech32m o1)",
        Family::Quantus => "Quantus (SS58 189, qz)",
        Family::Nock => "Nockchain (base58 payee hash, no checksum)",
        Family::Xelis => "Xelis (bech32 xel:)",
        Family::Neb => "Neural Engine Byte (bech32m neb1)",
        Family::Zano => "Zano (Zx / aZx)",
        Family::Tari => "Tari (base58 dual address)",
        Family::Qrl => "QRL (Q + hex, XMSS)",
        Family::Decred => "Decred (base58, BLAKE-256 checksum)",
        Family::Nexa => "Nexa (nexa: CashAddr, P2PKT)",
        Family::Proxima => "Proxima (a/ + holder id hex, no checksum)",
        Family::Snap => "Snap Coin (base-36 public key, no checksum)",
        Family::IronFish => "Iron Fish (64 hex, Jubjub point, no checksum)",
        Family::Core => "Core Coin (cb + ICAN checksum + 40 hex)",
        Family::Midstate => "Midstate (72 hex: script hash + BLAKE3 checksum)",
    }
}

/// Characters in the hex body of an Ethereum address: 20 bytes, two nibbles each.
const ETH_HEX_LEN: usize = 40;

/// Whether the EIP-55 checksum an Ethereum address body carries — if it carries one — holds.
///
/// EIP-55 does not append anything. It writes the checksum into the *case* of the hex letters: hash
/// the 40 lower-case ASCII characters with Keccak-256, and hex character `i` is upper-case exactly
/// when nibble `i` of that digest is `>= 8`. Source: EIP-55 itself, and the generator's own
/// `families/ethereum.rs`, which is the encoder this inverts.
///
/// Three cases, and the distinction between them is the whole point of this function:
///
/// - **Mixed case** — the address carries a checksum, and a single wrong character (or a single
///   wrongly-cased letter) breaks it. Verified. This is the case that used to be answered
///   confidently on shape alone.
/// - **All lower-case or all upper-case** — no checksum is carried. EIP-55 is backwards-compatible
///   by construction: the case-insensitive form predates it, wallets still emit it, and it is a
///   perfectly valid address. Accepted unchanged. Rejecting it would warn a user off a correctly
///   configured payout, which is the failure this module exists to prevent.
/// - **No letters at all** — 40 hex digits with no `a`–`f`. Digits have no case, so no checksum can
///   be encoded in them and none can be checked. Falls into the case above and is accepted.
///
/// Deciding "carries a checksum" by the presence of both cases is what EIP-55's own reference
/// implementations do, and it is the only test available: the checksum lives in the case, so a
/// string with one case throughout is indistinguishable from an un-checksummed address. The cost is
/// that an address whose correct EIP-55 form happens to be entirely lower-case is accepted twice
/// over, which is not a false answer, just an unexercised check.
fn eip55_case_checksum_holds(body: &str) -> bool {
    let has_lower = body.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = body.bytes().any(|b| b.is_ascii_uppercase());
    if !(has_lower && has_upper) {
        return true;
    }

    let digest = crate::hash::keccak256(body.to_ascii_lowercase().as_bytes());
    body.bytes().enumerate().all(|(i, c)| {
        if c.is_ascii_digit() {
            return true; // no case to carry a bit
        }
        // Nibble `i` of the digest: the high half of byte `i/2` for even `i`, the low half for odd.
        let nibble = (digest[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 0x0f;
        (nibble >= 8) == c.is_ascii_uppercase()
    })
}

fn kaspa_prefixes() -> impl Iterator<Item = &'static str> {
    COINS.iter().filter_map(|c| match c.params {
        FamilyParams::KaspaAddr { prefix, .. } => Some(prefix),
        _ => None,
    })
}

/// Every Conflux network prefix detection models: each modelled row's mainnet and testnet prefix.
///
/// Both networks are listed, unlike the Kaspa helper, because a Conflux testnet address is the
/// same scheme under a different prefix and a user who pastes one has made a network mistake, not
/// a family mistake. Classifying it as Conflux lets the caller's own coin check be the thing that
/// notices.
fn conflux_prefixes() -> impl Iterator<Item = &'static str> {
    COINS
        .iter()
        .flat_map(|c| match c.params {
            FamilyParams::Conflux { hrp, hrp_testnet } => [Some(hrp), Some(hrp_testnet)],
            _ => [None, None],
        })
        .flatten()
}

/// Monero's subaddress network prefix.  A subaddress is a legitimate payout target, so detection
/// accepts it alongside the standard prefix each modelled row carries.  Source:
/// monero-project/monero `src/cryptonote_config.h` —
/// `CRYPTONOTE_PUBLIC_SUBADDRESS_BASE58_PREFIX = 42` (renders `8…`).
const MONERO_SUBADDRESS_PREFIX: u64 = 42;

/// Every CryptoNote network prefix detection models: each modelled row's mainnet and testnet
/// prefixes, plus Monero's subaddress prefix.
fn cryptonote_prefixes() -> impl Iterator<Item = u64> {
    COINS
        .iter()
        .flat_map(|c| match c.params {
            FamilyParams::CryptoNote {
                network_byte,
                network_byte_testnet,
            } => [Some(network_byte), network_byte_testnet],
            FamilyParams::Carrot {
                network_byte,
                legacy_network_byte,
            } => [Some(network_byte), Some(legacy_network_byte)],
            _ => [None, None],
        })
        .flatten()
        .chain(std::iter::once(MONERO_SUBADDRESS_PREFIX))
}

/// The two public keys a CryptoNote address carries: `pub_spend(32) ‖ pub_view(32)`.
const CRYPTONOTE_KEYS_LEN: usize = 64;

/// Width of the truncated Keccak-256 checksum appended to a CryptoNote address payload.
const CRYPTONOTE_CHECKSUM_LEN: usize = 4;

/// Whether `a` is a CryptoNote address for a network prefix the coin table models, checksum
/// verified.
///
/// The payload is `varint(prefix) ‖ spend(32) ‖ view(32) ‖ keccak256(everything before it)[..4]`,
/// so every input to the checksum is inside the address — nothing external is needed to verify it,
/// and this arm used not to. The consequence was the one this module exists to prevent: a Monero
/// address with a mistyped character kept its length and its leading `4`, so it was answered
/// `CryptoNote` with confidence by the very check whose job is to notice the typo.
///
/// The tag-and-length test is kept in front of the decode as a prescreen, not as the answer. It is
/// cheap, it is derived from the coin table (see [`cryptonote_tag`]), and by the monotonicity
/// argument there it never rejects a real address for a modelled prefix — so putting it first costs
/// no recall and skips the decode for the overwhelming majority of strings that reach this far.
///
/// The decoded prefix is then matched against the table directly rather than inferred from the tag
/// it matched: two prefixes can in principle share a leading tag and a length, and the varint is
/// the authority on which one an address actually names.
fn cryptonote_family(a: &str) -> Option<Family> {
    if !a.bytes().all(is_base58_char) {
        return None;
    }
    if !cryptonote_tags()
        .iter()
        .any(|(tag, len)| a.len() == *len && a.starts_with(tag.as_str()))
    {
        return None;
    }

    let raw = cryptonote::decode(a)?;
    let (body, checksum) = raw.split_at(raw.len().checked_sub(CRYPTONOTE_CHECKSUM_LEN)?);
    let (prefix, keys) = cryptonote::read_varint(body)?;
    if keys.len() != CRYPTONOTE_KEYS_LEN || !cryptonote_prefixes().any(|p| p == prefix) {
        return None;
    }
    (crate::hash::keccak256(body)[..CRYPTONOTE_CHECKSUM_LEN] == *checksum)
        .then_some(Family::CryptoNote)
}

/// Every `(tag, address length)` pair the CryptoNote arm of [`detect_family`] tests against,
/// derived once.
///
/// [`cryptonote_tag`] is a pure function of a network prefix, and the prefixes come from the static
/// [`COINS`] table, so the whole set is fixed for the life of the process. Detection nonetheless
/// rebuilt it on every call: five modelled prefixes, two block-base58 encodings of ~70 bytes each
/// to bracket the range, ten encodings per classification. Measured at 8.9µs per call against 726ns
/// for the same function on an address that reaches the bech32 arm — a twelvefold difference, all
/// of it recomputing a constant.
///
/// The cost only lands on inputs that fall through every earlier arm and are entirely base58
/// characters, which is exactly the shape an unrecognized string tends to have, so the slow path
/// was the one taken by input nobody vouched for.
///
/// An **empty** tag is kept, and that is a change the checksum paid for. A prefix whose two
/// bracketing encodings share no leading character produces one, and an empty tag matches every
/// base58 string of the right length — which, while this arm answered on shape alone, would have
/// meant reporting `CryptoNote` for any 95-character base58 string. So empty tags were filtered out,
/// with a note saying nothing in the table produced one.
///
/// Something did. Monero's **testnet** prefix, 53, straddles a base58 digit boundary: the low
/// bracket's leading digit is 8 (`9`) and the high bracket's is 9 (`A`), so they agree nowhere and
/// the tag is empty. Every Monero testnet address was therefore dropped before the comparison and
/// classified `None` — the generator mints them (`--coin xmr --testnet`) and detection could not
/// read them back. Now that [`cryptonote_family`] verifies the Keccak-256 checksum, an empty tag
/// costs nothing but a decode on strings of one length, so the filter is gone and the recall with
/// it.
///
/// Sorting and deduplicating collapses the rows that model the same prefix twice (a coin whose
/// testnet prefix equals another row's, Monero's subaddress prefix alongside a fork that reuses it).
fn cryptonote_tags() -> &'static [(String, usize)] {
    static TAGS: OnceLock<Vec<(String, usize)>> = OnceLock::new();
    TAGS.get_or_init(|| {
        let mut tags: Vec<(String, usize)> = cryptonote_prefixes().map(cryptonote_tag).collect();
        tags.sort();
        tags.dedup();
        tags
    })
}

/// The leading characters **every** address with CryptoNote network prefix `nb` shares, and the
/// exact character length such an address has.
///
/// Both are a function of the prefix alone. The payload is
/// `varint(nb) ‖ pub_spend(32) ‖ pub_view(32) ‖ checksum(4)`, so the varint width fixes the byte
/// length and therefore the base58 length. The base58 blocks are fixed-width big-endian and the
/// alphabet is in ASCII order, so encoding is monotonic: encoding the 68 key-and-checksum bytes as
/// all-`0x00` and all-`0xff` brackets every real address, and the common prefix of those two
/// extremes is the common prefix of every address in between. A fork picks its prefix precisely to
/// make that shared prefix a human tag — Zephyr's `0x6241d18c0` yields `ZEPHYR…`.
///
/// The tag can be **empty**, and one modelled prefix produces one: nothing forces a prefix to
/// straddle no base58 digit boundary, and Monero's testnet 53 straddles the very first. See
/// [`cryptonote_tags`], which used to discard that case.
fn cryptonote_tag(nb: u64) -> (String, usize) {
    let mut lo = Vec::new();
    cryptonote::write_varint(nb, &mut lo);
    let mut hi = lo.clone();
    lo.extend_from_slice(&[0x00; 68]);
    hi.extend_from_slice(&[0xff; 68]);
    let (lo, hi) = (cryptonote::encode(&lo), cryptonote::encode(&hi));
    // base58 is ASCII, so a byte count is a character count.
    let common = lo
        .bytes()
        .zip(hi.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    (lo[..common].to_string(), lo.len())
}

fn hrp_is_modelled(hrp: &str) -> bool {
    COINS.iter().any(|c| match c.params {
        FamilyParams::SegwitV0 { hrp: h, .. } | FamilyParams::Taproot { hrp: h, .. } => h == hrp,
        FamilyParams::Groestlcoin => hrp == GROESTLCOIN_HRP,
        _ => false,
    })
}

/// Whether `raw` (an already-base58-decoded string) is a Groestlcoin P2PKH address: a 21-byte
/// payload `version ‖ hash160` with the mainnet or testnet version byte, followed by
/// `Groestl512(Groestl512(payload))[..4]`.
///
/// Source: `Groestlcoin/groestlcoin@17a57752` `src/base58.cpp` (`DecodeBase58Check` through
/// `XCoin::HashForAddress`) and `src/kernel/chainparams.cpp` (`PUBKEY_ADDRESS` 36 and 111). The
/// checksum is what separates this from the SHA256d arm above: no string verifies under both
/// except by a 2^-32 accident. Detection answers [`Family::P2pkh`], the family, as it does for
/// every base58 P2PKH coin.
fn groestlcoin_p2pkh(raw: &[u8]) -> bool {
    base58::verify_check_groestl(raw).is_some_and(|payload| {
        payload.len() == 1 + HASH160_LEN
            && [GROESTLCOIN_P2PKH_VERSION, GROESTLCOIN_P2PKH_VERSION_TESTNET].contains(&payload[0])
    })
}

/// Width of the RIPEMD160(SHA256(pubkey)) digest every base58check family here is built around.
/// P2PKH puts a version prefix in front of it; XDAG does not.
const HASH160_LEN: usize = 20;

/// Length of a decoded Alephium address: `0x00 ‖ Blake2b256(pubkey)`, with no checksum.
const ALEPHIUM_LEN: usize = 33;

/// Length of a decoded Ergo P2PK address: `prefix(1) ‖ compressed_pubkey(33) ‖ checksum(4)`.
const ERGO_LEN: usize = 38;

/// Width of Ergo's truncated Blake2b-256 checksum.
const ERGO_CHECKSUM_LEN: usize = 4;

/// Ergo's leading byte is `network_prefix + address_type`. Mainnet is 0x00 and testnet 0x10;
/// address type P2PK is 0x01, so a P2PK address opens with 0x01 (rendering `9…`) or 0x11 (`3…`).
///
/// Source: `ergoplatform/sigma-rust` `ergotree-ir/src/chain/address.rs` (`AddressEncoder`) — the
/// same reference the derivation side in `forager-wallet`'s `families/ergo.rs` cites.
const ERGO_P2PK_PREFIXES: [u8; 2] = [0x01, 0x11];

/// Whether `raw` — an already-base58-decoded string — is an Ergo P2PK address, checksum verified.
///
/// The checksum is `Blake2b256(prefix ‖ pubkey)[..4]`, which is why this crate carries
/// `blake2b_simd`: without it detection can only look at the shape, and looking at the shape is
/// what produced the bug this replaces.
///
/// Testnet is accepted alongside mainnet. The old shape test keyed on a leading `9`, so a testnet
/// address — which renders `3…` — was never classified at all, even though the generator mints one
/// and every other family here models both networks. The prefix byte is inside the checksummed
/// region, so accepting the second value costs nothing in confidence.
fn ergo_family(raw: &[u8]) -> Option<Family> {
    if raw.len() != ERGO_LEN || !ERGO_P2PK_PREFIXES.contains(&raw[0]) {
        return None;
    }
    let (body, checksum) = raw.split_at(ERGO_LEN - ERGO_CHECKSUM_LEN);
    (crate::hash::blake2b256(body)[..ERGO_CHECKSUM_LEN] == *checksum).then_some(Family::Ergo)
}

/// Length of a decoded Quantus address: `prefix(2) ‖ account_id(32) ‖ checksum(2)`.
const QUANTUS_LEN: usize = 36;

/// Width of SS58's truncated Blake2b-512 checksum.
const SS58_CHECKSUM_LEN: usize = 2;

/// The two-byte SS58 spelling of a network prefix of 64..=16383, per the SS58 specification:
/// `first = ((id & 0xfc) >> 2) | 0x40`, `second = (id >> 8) | ((id & 0x03) << 6)`.
fn ss58_two_byte_prefix(id: u16) -> [u8; 2] {
    [
        u8::try_from((id & 0xfc) >> 2).unwrap_or(0) | 0x40,
        u8::try_from(id >> 8).unwrap_or(0) | u8::try_from((id & 0x03) << 6).unwrap_or(0),
    ]
}

/// Whether `raw` (an already-base58-decoded string) is a Quantus address: the two-byte SS58 prefix
/// for 189, a 32-byte account id, and a Blake2b-512 checksum over `"SS58PRE" ‖ prefix ‖ id` that
/// verifies. This arm decodes and checks only; the account id is a hash, so there is nothing
/// further to verify offline.
fn quantus_family(raw: &[u8]) -> Option<Family> {
    if raw.len() != QUANTUS_LEN || raw[..2] != ss58_two_byte_prefix(QUANTUS_SS58_PREFIX) {
        return None;
    }
    let (body, checksum) = raw.split_at(QUANTUS_LEN - SS58_CHECKSUM_LEN);
    let mut pre = b"SS58PRE".to_vec();
    pre.extend_from_slice(body);
    (crate::hash::blake2b512(&pre)[..SS58_CHECKSUM_LEN] == *checksum).then_some(Family::Quantus)
}

/// Bytes in a compressed Ristretto255 point, the public key at the front of a Xelis address.
const XELIS_KEY_LEN: usize = 32;

/// Xelis `AddressType` tag for a normal address: the key and nothing after the tag.
const XELIS_TYPE_NORMAL: u8 = 0x00;

/// Xelis `AddressType` tag for an integrated address: the key, the tag, then serialized data.
const XELIS_TYPE_DATA: u8 = 0x01;

/// Whether `a` is a Xelis address: lowercase, classic bech32 (not bech32m) with
/// [`XELIS_SEPARATOR`], HRP [`XELIS_HRP`] or [`XELIS_HRP_TESTNET`], and a payload of a 32-byte key
/// followed by a known type tag. A normal address (tag `0x00`) is exactly 33 bytes; a data address
/// (tag `0x01`) has at least one byte after the tag.
///
/// Source: `xelis-project/xelis-blockchain@db59b5c2` `xelis_common/src/crypto/bech32.rs` (`decode`,
/// checksum constant 1) and `xelis_common/src/crypto/address.rs` (`Address::from_string`,
/// `AddressType::read`). Two deliberate differences from that parser. A normal address with bytes
/// after its tag is refused here: the reference ignores the tail, but no wallet emits one. The key
/// is not checked to be a valid Ristretto encoding, because that needs curve arithmetic and this
/// crate links none (see the repository README). The 90-character bech32 limit also applies here,
/// so a data address longer than that comes back unrecognized rather than wrong.
fn xelis_family(a: &str) -> Option<Family> {
    // The reference rejects mixed case only, but an all-uppercase string carries the HRP `XEL`,
    // which then fails its HRP check. So only lowercase is a Xelis address.
    if a.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let (hrp, variant, payload) = bech32::decode_with_separator(a, XELIS_SEPARATOR)?;
    if variant != bech32::Variant::Bech32 || (hrp != XELIS_HRP && hrp != XELIS_HRP_TESTNET) {
        return None;
    }
    let tail = payload.get(XELIS_KEY_LEN + 1..)?;
    match payload[XELIS_KEY_LEN] {
        XELIS_TYPE_NORMAL if tail.is_empty() => Some(Family::Xelis),
        XELIS_TYPE_DATA if !tail.is_empty() => Some(Family::Xelis),
        _ => None,
    }
}

/// Whether `a` is a mainnet Tari dual address: network byte [`TARI_NETWORK_MAINNET`], features
/// that are only known flags, a payment id only when the features carry that flag, and a DammSum
/// of zero over all of it. Any features combination is accepted, the one-sided `12…` and the default
/// `14…` alike.
///
/// Source: `tari-project/tari@ae2296bc` `base_layer/common_types/src/tari_address/dual_address.rs`
/// (`from_base58`, `from_bytes`). Two deliberate differences from that parser. Only mainnet is
/// claimed, because only mainnet is modelled. The keys are not checked to be valid Ristretto255
/// points, because that needs curve arithmetic and this crate links none, so a corruption that
/// keeps the one-byte DammSum (about 1 in 256 of the multi-byte ones a base58 typo makes) is not
/// caught here. The 35-byte single address is not claimed: it has no view key and cannot receive
/// a coinbase.
fn tari_family(a: &str) -> Option<Family> {
    let bytes = tari::decode(a)?;
    (bytes[0] == TARI_NETWORK_MAINNET).then_some(Family::Tari)
}

/// Whether `a` is a Zano address: CryptoNote block-base58 decoding to `varint(prefix) ‖ spend(32) ‖
/// view(32) [‖ flags] ‖ Keccak-256[..4]`, either the normal prefix [`ZANO_ADDRESS_PREFIX`] with no
/// flags byte (`Zx…`, 97 characters) or the auditable prefix [`ZANO_AUDITABLE_ADDRESS_PREFIX`] with
/// the flags byte `0x01` (`aZx…`, 99 characters). Integrated addresses (with a payment id) are not
/// payout addresses and are not claimed.
///
/// Source: `hyle-team/zano@d49f34aa` `src/currency_core/currency_format_utils.cpp`
/// (`get_account_address_as_str`, `get_account_address_and_payment_id_from_str`) and
/// `src/common/base58.cpp` (Monero's block base58). The keys are not checked to be curve points:
/// that needs curve arithmetic, which this crate does not contain.
fn zano_family(a: &str) -> Option<Family> {
    if !(a.starts_with("Zx") || a.starts_with("aZx")) || !a.bytes().all(is_base58_char) {
        return None;
    }
    let raw = cryptonote::decode(a)?;
    let (body, checksum) = raw.split_at(raw.len().checked_sub(CRYPTONOTE_CHECKSUM_LEN)?);
    let (prefix, rest) = cryptonote::read_varint(body)?;
    let shape_ok = match prefix {
        ZANO_ADDRESS_PREFIX => rest.len() == CRYPTONOTE_KEYS_LEN,
        ZANO_AUDITABLE_ADDRESS_PREFIX => {
            rest.len() == CRYPTONOTE_KEYS_LEN + 1 && rest[CRYPTONOTE_KEYS_LEN] == 0x01
        }
        _ => false,
    };
    (shape_ok && crate::hash::keccak256(body)[..CRYPTONOTE_CHECKSUM_LEN] == *checksum)
        .then_some(Family::Zano)
}

/// Hex characters after the `Q` of a QRL address: 39 bytes.
const QRL_HEX_LEN: usize = 78;

/// Whether `a` is a QRL address: `Q` then 39 hex-encoded bytes, `descriptor(3) ‖ hash(32) ‖
/// checksum(4)`, where the checksum is `SHA256(descriptor ‖ hash)[28..32]` and the descriptor names
/// XMSS, the SHA256_2X address format and a known hash (SHA2-256, SHAKE128 or SHAKE256).
///
/// Source: `theQRL/qrllib@2492c607` `src/qrl/qrlHelper.h` L17-37 (`getAddress`,
/// `addressIsValid`) and `src/qrl/qrlDescriptor.h`. The node strips the `Q` and reads the hex in
/// either case (`theQRL/QRL` `src/qrl/core/misc/helper.py`, `parse_qaddress`), so either case is
/// accepted here.
fn qrl_family(a: &str) -> bool {
    let Some(hex) = a.strip_prefix('Q') else {
        return false;
    };
    if hex.len() != QRL_HEX_LEN {
        return false;
    }
    let Some(raw) = crate::hexbytes::decode(hex) else {
        return false;
    };
    let (sig_and_hash, format_and_height) = (raw[0], raw[1]);
    let descriptor_ok = sig_and_hash >> 4 == 0
        && sig_and_hash & 0x0f <= 2
        && format_and_height >> 4 == 0
        && raw[2] == 0;
    let (body, checksum) = raw.split_at(35);
    descriptor_ok && Sha256::digest(body)[28..] == *checksum
}

/// Whether a decoded base58check payload is `version ‖ hash160` for a version prefix the coin table
/// models.
///
/// Matches on the *prefix*, not just the first byte, so a Zcash-family two-byte prefix
/// (`0x1C,0xB8`) is distinguished from a hypothetical one-byte `0x1C` coin.
///
/// The length test is not belt-and-braces — it is the whole discriminator's other half. This was
/// once a bare `payload.starts_with(v)` with no constraint on how long the payload was, which meant
/// *any* checksum-valid base58check payload opening with one of the 13 distinct one-byte version
/// prefixes the table models (`0x00 0x1e 0x26 0x30 0x32 0x3c 0x41 0x47 0x4a 0x52 0x6d 0x6f 0x71`)
/// was answered `P2pkh`. An XDAG address is a bare 20-byte hash160, whose leading byte is
/// effectively uniform, so 13/256 ≈ 5.1% of correct XDAG addresses were confidently mislabelled —
/// a `Mismatch` warning fired at a user who had configured their payout correctly, which is exactly
/// the failure this module exists to prevent. A P2PKH payload is `version ‖ hash160` and nothing
/// else, so pinning the length to `version.len() + 20` costs nothing and closes it.
fn version_is_modelled(payload: &[u8]) -> bool {
    COINS
        .iter()
        .flat_map(|c| c.params.p2pkh_version_prefixes())
        .any(|v| payload.len() == v.len() + HASH160_LEN && payload.starts_with(v))
}

fn is_base58_char(b: u8) -> bool {
    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".contains(&b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_bitcoin_legacy_p2pkh() {
        // base58check, version 0x00 (BTC P2PKH) — the derivation KAT's own vector.
        assert_eq!(
            detect_family("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"),
            Some(Family::P2pkh)
        );
    }

    /// Kadikama's version-45 P2PKH form, against addresses the network actually issued rather than
    /// ones this repository derived. All four are miner addresses read off the official Kadikama
    /// pool (mining.kadikama.xn--6frz82g) on 2026-08-05, and each carries a valid base58check
    /// double-SHA256 checksum, so a wrong version byte in the coin table cannot pass this.
    ///
    /// A live vector is what distinguishes a correct row from a self-consistent one. The
    /// derivation KAT in `forager-wallet` proves this crate and that one agree; only an address
    /// the chain minted proves either of them agrees with the chain.
    #[test]
    fn detects_kadikama_legacy_p2pkh() {
        for addr in [
            "KG8izpRdZy1xZyAgddDz3wgjFyQ8DpTps8",
            "KM5vzkGNB3z7VComUh6xo9ooVdz3h5HCbp",
            "KDy7Bm7HszkTVHL6pHhqiBKTYCk7yuzt1R",
            "KBpQj4K1YYqvjN9qC6sXDaPnYQzVN6t937",
        ] {
            assert_eq!(detect_family(addr), Some(Family::P2pkh), "{addr}");
        }
    }

    /// Kadikama runs SegWit and Taproot from genesis (`SegwitHeight = 0`, Taproot always active)
    /// with `bech32_hrp = "kad"`, but the coin table registers the `K…` P2PKH form, because that is
    /// what the network pays out in. So a `kad1…` address is a real address this crate does not
    /// model, and it must come back `Unrecognized` — the honest "cannot tell" — rather than be
    /// silently absorbed by another coin's HRP.
    ///
    /// Pinned because the failure it guards is invisible: `check` never blocks, so a `kad1…`
    /// address answered as some other family would only ever surface as a wrong warning.
    #[test]
    fn a_kadikama_bech32_address_is_unrecognized_not_misattributed() {
        // bech32 P2WPKH over HRP "kad" and the hash160 of the privkey=1 pubkey — the same key the
        // derivation KAT uses, encoded by hand for this test.
        let kad_bech32 = "kad1qw508d6qejxtdg4y5r3zarvary0c5xw7k9jvrdv";
        assert!(
            bech32::verify(kad_bech32).is_some(),
            "vector must be valid bech32"
        );
        assert_eq!(detect_family(kad_bech32), None);
    }

    /// Live-chain addresses for the coin rows added from each project's own chain parameters, one
    /// or more per coin, each copied from a block explorer or pool page rather than derived here.
    /// The source and the date read are in the third column.
    ///
    /// The test asserts more than the family. A base58 address must decode, checksum verified, to
    /// exactly `row.version ‖ hash160`, using the version bytes the coin's own row carries. A
    /// bech32 address must verify under the row's own HRP. A CryptoNote address must carry the
    /// row's network prefix. So a wrong byte in any of these rows fails here against an address
    /// the network issued, which a derivation KAT alone (this repository agreeing with itself)
    /// cannot catch.
    #[test]
    fn live_chain_addresses_decode_under_their_coin_rows() {
        use crate::coins::lookup;
        const LIVE: &[(&str, &str, &str)] = &[
            // Qubitcoin: payouts of blocks 117951 and 117929, explorer.qverse.pro/api/blocks.
            ("qtc", "bc1qj6s4a20mdnzap5e8uhag3w6psvts737w89nc4f", "qverse 117951"),
            ("qtc", "146jCcRXDZrXbgxUrxe6BKZWxL8S3nz9bY", "qverse 117929"),
            // Scash: coinbase payee of blocks 156100-156370, explorer.scash.tv (read 2026-12-01), and
            // the donation address of the Scash web wallet Forlingham/scash_web_wallet_next.js.
            ("scash", "scash1q3htq8u2x95rv7ycva8v7wnhnare2na2wdaqycs", "scash.tv 156370"),
            ("scash", "scash1qy48v7frkutlthqq7uqs8lk5fam24tghjdxqtf5", "scash web wallet"),
            // Kylacoin: pool payees, kylacoin.cedric-crispin.com (blocks 2426865 and 2376905).
            ("kcn", "CLVStAuLgfgo2RERvowpDVoJ8Jfhy1RYf2", "cedric-crispin 2426865"),
            ("kcn", "CdZxZLWW5aK83ytquWzynezYB2vPgUMRen", "cedric-crispin"),
            ("kcn", "kc1q324c9jjzztlyghhy7wkjdfdnhqwklgdy9q0ww5", "cedric-crispin 2376905"),
            // Rincoin: coinbase payees of blocks 832664 and 832650, rinscan.org.
            ("rin", "REUoieyWeHVtviPhwTaKXcKu7wbPPoAHgT", "rinscan 832664"),
            ("rin", "rin1qul3z25642xmlp865g9regu9kldkfuzfqk6n200", "rinscan 832650"),
            // LuckyPepe: coinbase payees of blocks 378680 and 378678, explorer.luckypepe.org.
            ("lpepe", "lpep1q4aa7j0l5jjac437ammcmm55jf3fqkwlvw3kjqs", "luckypepe 378680"),
            ("lpepe", "lpep1q30mzam52ldplt3k4jkpjvhjrkj0ww9x5rskflv", "luckypepe 378678"),
            // Telestai: coinbase of block 1205378, explorer.telestai.io.
            ("tls", "TesBmcgLQsowvYEYPXpSHkkapoTbVV7Xfe", "telestai 1205378"),
            ("tls", "ToRzMYn8WSLkogoNhYYW4ct1xL2b1z6utD", "telestai 1205370"),
            // Raptoreum: coinbase outputs of block 1479736, explorer.raptoreum.com.
            ("rtm", "RFvecMoe9YK6Wpd5SjxLsJX3MpAgGKjNvR", "raptoreum 1479736"),
            ("rtm", "RTtyQU6DoSuNWetT4WUem5qXP5jNYGpwat", "raptoreum 1479736"),
            // Verge: coinbase payees of blocks 9625333 and 9625332, verge-blockchain.info.
            ("xvg", "DJ82ipRHUBX3AdBMiq1hgyXJMWrh3EWEtn", "verge 9625333"),
            ("xvg", "DKjUG67iMStHRoQBLZg6pQk9ehkKYAsurj", "verge 9625332"),
            // Verus: coinbase payees of blocks 4336570 and 4336560, insight.verus.io.
            ("vrsc", "RT2WjVSEJgVtuEcmqU38Yx9kbMJvPwrD7C", "verus 4336570"),
            ("vrsc", "RGoHykBesAoaC7RhghkCwPFb2mtT6MJGQr", "verus 4336560"),
            // BitZeny: coinbase payees of blocks 4190640 and 4190620, blockbook-bitzeny.web4u.jp.
            ("zny", "Zgw3vN8wJXFpfAm7cmR6ZL4HUMqctuw59b", "bitzeny 4190640"),
            ("zny", "Zc8StHG9YqRJ55Chd3pk81RXsuiaSAaBEM", "bitzeny 4190620"),
            // Yenten: coinbase payees of blocks 2330040 and 2330030, explorer2.yentencoin.info.
            ("ytn", "YRxgcQB4NzqQJKzbvdxfJNcUK3aivR8evn", "yenten 2330040"),
            ("ytn", "YgD6Cbf4r4ra6ztGiVbLXPFzZRmcja5aHH", "yenten 2330030"),
            // Avian: coinbase payee of blocks 5419813-5419815, blockexplorer.avn.network.
            ("avn", "RRxmCuiTYJTWY7tSkBfpCV5aBHyvogBPwF", "avian 5419815"),
            // Litecoin Cash: output of tx 8f7fa474… in block 4583022, chainz.cryptoid.info/lcc.
            ("lcc", "CaczP4jG3Mu1WTjL7VsccYRfaGSVH8CooR", "cryptoid 4583022"),
            // Feathercoin: the Mining-Dutch coinbase payee of blocks 6450050-6450090,
            // explorer.feathercoin.com.
            ("ftc", "6rzMBtDgELmexriatZU2HeezgyAqPpR69m", "feathercoin 6450090"),
            // Bitcore: coinbase payee of block 1898681, chainz.cryptoid.info/btx.
            ("btx", "2W1qEwivdYSNY4doYQPDehBe1PzarmH6BF", "cryptoid 1898681"),
            // Denarius: outputs of the stake tx in block 7688104, coinexplorer.net/D.
            ("dnr", "DNCWsBxx9odjy8Sd1UexPcEPpy7oNZW2ZA", "coinexplorer 7688104"),
            ("dnr", "DNCzBHmWHeH8ZBpUjEzienNAkMLgV2rS7t", "coinexplorer 7688104"),
            // StakeCubeCoin: zpool coinbase of block 1538279, coinexplorer.net/SCC.
            ("scc", "sPtiR4QzghahD7zzJmkLrLNMGLuJLEbCwG", "coinexplorer 1538279"),
            ("scc", "sUXLYRe4oQoGy32GVsixPwWLRTxap4Lpg3", "coinexplorer 1538279"),
            // Garlicoin: coinbase payees of blocks 6779252 and 6779249-51, the Yiimp explorer at
            // lidonia.com/explorer?id=1431.
            ("grlc", "GMLLSW7ofL4Ub9QdyexYN5X12J6qBZmr6W", "lidonia 6779252"),
            ("grlc", "GdAEFatDXHCNV8PJVo3qnucDW3ouSpb89X", "lidonia 6779251"),
            // Magi: PoW coinbase payee of block 5362646 and an address of block 5362640, the Yiimp
            // explorer at unipoolia.com/explorer?id=1426.
            ("xmg", "99McEraf41r6PJN35B2zxuPa4PMCTFWdrq", "unipoolia 5362646"),
            ("xmg", "9Rhdm4NvjjwaqCXeu9TqZBu2miBuNXuKpH", "unipoolia 5362640"),
            // Bitcoin Subsidium: no explorer answered, so this is the coin's own source-tree
            // vector, phoenixkonsole/xbtx@cfd0d4c3 src/test/data/base58_keys_valid.json (mainnet
            // pubkey, hash160 65a16059864a2fdbc7c99a4723a8395bc6f188eb).
            ("xbtx", "RJYZeWxr1Ly8YgcvJU1qD5MR9jUtk14HkN", "xbtx base58_keys_valid.json"),
            // Ycash: coinbase of block 3112600, yecblockexplorer.com.
            ("yec", "s1en68LrvkFyspXuYu38N6D5zfARGw15Lo7", "ycash 3112600"),
            // Zclassic: coinbase of blocks 3330702 and 3330705, explorer.zcl.zelcore.io.
            ("zcl", "t1avQga2uiHSd5M81okyA4WVtdA9k3KjU9v", "zclassic 3330705"),
            // Gemlink: coinbase of blocks 4625980 and 4625978, explorer.gemlink.org.
            ("glink", "s1SgThJRXRAHHb1dgg6PEgYu9QzdvsRhRGz", "gemlink 4625980"),
            ("glink", "s1hVivdxs4oZL9mk6s7wbjwJ3Qs3ZHgxVEM", "gemlink 4625978"),
            // LitecoinZ: coinbase of blocks 1230704 and 1230706, explorer.litecoinz.info.
            ("ltz", "L1Sw3opR2jTGgGT988peCKNXEevBikcCr75", "litecoinz 1230706"),
            // Parallax: miner of blocks 65722-65726, explorer.parallaxprotocol.org. Mixed case, so
            // the EIP-55 checksum is verified.
            ("plx", "0x38432a328b3c6f15582292f7235F17b08A98C6AB", "parallax 65726"),
            // Quai: the primary coinbase of Cyprus1 zone block 6070247 (`woHeader`) and of one of
            // its workshares, read with `quai_getBlockByNumber` from rpc.quai.network/cyprus1.
            ("quai", "0x0011d16c5f4801D8d7B2eD4A84fC98D114Cb85b8", "cyprus1 6070247"),
            ("quai", "0x00796637A22A9f4Eca22DB25aE3e170b07A7aA6F", "cyprus1 6070247 ws"),
            // Groestlcoin: coinbase payee of blocks 6355180-6355250 (every tenth block read),
            // groestlsight.groestlcoin.org/api. The checksum is double Groestl-512.
            ("grs", "Fr5m2irs9vNWSAFXJK6KPtxqW9YWg384FX", "groestlsight 6355250"),
            // Ryo Currency: the address in cryptonote_config.h L276, ryo-currency/ryo-currency@185dd1fa,
            // and the spend||view vector of tests/unit_tests/base58.cpp L455-463.
            (
                "ryo",
                "RYoLshssqU9WvHMwAmt4j6dtpgRERDqwzSiHF4V9nEb5YWmQ5pLSkJC9QudNseKrxBacKtQuLWhpSQ6GLXgyDWjKAGjNXH72VDJ",
                "ryo cryptonote_config.h",
            ),
            (
                "ryo",
                "RYoLsj4udtoKEGvfPzGH5qC5VHGnLmafaAhoMooPwRALNwm2oSyK3myTaFefvyg5bviMbBXUFWN8McswTRowHNYXfo34V6dvk8n",
                "ryo base58.cpp",
            ),
            // Arqma: GOV_WALLET_ADDRESS, arqma/arqma@4b067e8c src/cryptonote_config.h L264.
            (
                "arq",
                "ar2dJ21SCuNiJndoQBf5ojhbdA7K8B3sREpnWSg4pHedXcwMbvUkYREAapZJMn3cVRj6VqDqDkj9bFoXLJViCmFs2qWkdufHt",
                "arqma cryptonote_config.h",
            ),
            // C64 Chain: MONERO_DONATION_ADDR, src/simplewallet/simplewallet.h L56 of v1.1.1.
            (
                "c64",
                "Wo45h477wwxP3iMFYTnHA73uk4ZhXvf6QHxE6YcD8mjdHySnEPfM8xtWexKKBkcFvNaoFVGyKSHtVH1qh53TCBo12R8n715mD",
                "c64 simplewallet.h",
            ),
            // Read 2026-12-05 from each chain's own explorer or API, or from its source tree (juno,
            // mbc). Sources are in the third column.
            ("sugar", "STb8AkLFCq3Sxz1hjZWSnYqm3iYvLSBh9c", "sugarchain block 39808387, api.sugar.wtf"),
            ("sugar", "sugar1q674kme4mr8jfajsmau57y5aaqmmzde5kdtusf5", "sugarchain block 45808390, api.sugar.wtf"),
            ("urx", "USHoLjpjindi1swDFXWBcJQXa1YMGZXQyz", "uraniumx block 791507, explorer.uraniumx.org"),
            ("advc", "AeD4pPi3D5kB9aMEgH3eRHoD6XMKbrpRAW", "adventurecoin block 271725, api2.adventurecoin.quest"),
            ("mgpc", "McLqGWM7SRSAVMFM7oXS7FifwWDbdTMLGW", "magpiecoin block 1410351, poolab.org /api/blocks"),
            ("mwc", "9SVovgTSYgXZhMmzZ9QvZdfrHysTT9PhGf", "minersworldcoin block 238514, api.minersworld.org"),
            ("cpu", "CbA9XYWJzbHXGXCWKJjMpTv4X7UeYjoXbV", "cpuchain block 1, blockbook.cpuchain.org"),
            ("cpu", "cpu1qdtg5v63elkma5q7tt6kl537ftkyh29qalkk323", "cpuchain block 3217690, blockbook.cpuchain.org"),
            ("lync", "2dQ5vdh23XKXcXGy9NRQFm4PnTZQU2N4fwL", "lyncoin richlist, electrum.lcnxp.com"),
            ("krgn", "KFEUQ2NoA1PW7uVTEqzYKvS3qh9myiQtSL", "kerrigan block 199640, explorer.kerrigan.network"),
            ("vips", "VFixsia2EstV4uEEigUXUrknDGsFeWyNhE", "vipstarcoin block 3826526, vips.mofumofu.me"),
            ("mbc", "BfSf3YKJ84P2vhSYLZkTCJvAmDtZs79XBH", "microbitcoin ApiServer README (documentation example)"),
            ("bcbo", "bb1qmyvxxpjygqln3zm6tw2h3dyvgq2qd7rau9esd0", "bitcoboost block 32166 coinbase"),
            ("bcbo", "bb1q0rfr4ges48ruh8ej8fup65d65mfp3alvn2rhna", "bitcoboost block 32166 founder output"),
            ("pepew", "PA67vabCUDwf3yakHL7Uv4zR4Tn88x3b9k", "pepepow block 5318247 coinbase, explorer.pepepow.net"),
            ("pepew", "PCcx9vBfCCjGmy138pvEMAhWRVEa8c8udv", "pepepow block 5318247 coinbase, explorer.pepepow.net"),
            ("yda", "1F6e1q69qF8ZHcUqfsWCvAGiqBshReHaEg", "yadacoin block 624071, yadacoin.io"),
            ("yda", "1FPVi9gaMB9xqtKCTwD5ABBW1XziRzMttq", "yadacoin block 624071, yadacoin.io"),
            ("juno", "t1ffus9J1vhxvFqLoExGBRPjE7BcJxiSCTC", "junocash src/test/key_tests.cpp L27-35 (address of its WIF)"),
            // Quinvium: the pool contract of docs/POOLS.md L105 (Lakylife/quinvium@22b9b831); mixed
            // case, so the EIP-55 checksum is verified.
            ("qu", "0xd7B63BCE0E77E0e53D7309e7E64cA4346e0dF5c8", "quinvium POOLS.md"),
            ("qu", "0x0ADcCf762A0a57c0Dd16a661bf624A478e7677C3", "quinvium POOLS.md"),
            // Pinch: the wPINCH vault and a second contract-holding address on PINCH mainnet,
            // read through pinch.network/rpc on 2026-12-05. Mixed case, EIP-55 verified.
            ("pinch", "0xcd8EEa09b3647D726F45F57EA2A328BFb52ACe08", "pinch wPINCH vault"),
            ("pinch", "0xBE9169451e724bD6aab7712E8B452aF8840751Af", "pinch rpc"),
            // Opacra: DEV_FUND_ADDRESS, opacra/opacra@66380059 src/cryptonote_config.h, also
            // shown on explorer.opacra.org.
            (
                "opca",
                "Pa2TDAomGjCM7y1s2S2APLcrGqhkddoyRgsx2Miqu2eRJKLcayF84VPea6SMcSDnxeg78smaG9fBeTpVj5EL1wbU81m8HT6rPW",
                "opacra cryptonote_config.h",
            ),
        ];
        // Every source read on 2026-11-24.
        assert_eq!(
            base58::decode_check("RJYZeWxr1Ly8YgcvJU1qD5MR9jUtk14HkN").unwrap()[1..],
            crate::hexbytes::decode("65a16059864a2fdbc7c99a4723a8395bc6f188eb").unwrap()[..],
            "the xbtx vector's own hash160"
        );
        for &(ticker, addr, src) in LIVE {
            let row = lookup(ticker).unwrap_or_else(|| panic!("{ticker} has no row"));
            let detected = detect_family(addr);
            match row.params {
                FamilyParams::P2pkh { version, .. } => {
                    let payload = base58::decode_check(addr)
                        .unwrap_or_else(|| panic!("{ticker} {addr} ({src}): bad checksum"));
                    assert_eq!(
                        payload.len(),
                        version.len() + HASH160_LEN,
                        "{ticker} {addr}"
                    );
                    assert!(payload.starts_with(version), "{ticker} {addr} ({src})");
                    assert_eq!(detected, Some(Family::P2pkh), "{ticker} {addr}");
                }
                FamilyParams::SegwitV0 {
                    hrp, p2pkh_version, ..
                } => {
                    if let Some((h, variant)) = bech32::verify(addr) {
                        assert_eq!(h, hrp, "{ticker} {addr} ({src})");
                        assert_eq!(variant, bech32::Variant::Bech32, "{ticker} {addr}");
                        assert_eq!(detected, Some(Family::SegwitV0), "{ticker} {addr}");
                    } else {
                        let payload = base58::decode_check(addr)
                            .unwrap_or_else(|| panic!("{ticker} {addr} ({src}): bad checksum"));
                        assert_eq!(payload.len(), p2pkh_version.len() + HASH160_LEN);
                        assert!(
                            payload.starts_with(p2pkh_version),
                            "{ticker} {addr} ({src})"
                        );
                        assert_eq!(detected, Some(Family::P2pkh), "{ticker} {addr}");
                    }
                }
                FamilyParams::CryptoNote { network_byte, .. }
                | FamilyParams::Carrot { network_byte, .. } => {
                    let raw = cryptonote::decode(addr).expect("block base58");
                    let (prefix, _) = cryptonote::read_varint(&raw).expect("varint");
                    assert_eq!(prefix, network_byte, "{ticker} {addr} ({src})");
                    assert_eq!(detected, Some(Family::CryptoNote), "{ticker} {addr}");
                }
                FamilyParams::Ethereum => {
                    assert_eq!(detected, Some(Family::Ethereum), "{ticker} {addr}");
                }
                FamilyParams::Quai => {
                    assert_eq!(detected, Some(Family::Ethereum), "{ticker} {addr}");
                    let bytes: [u8; 20] = crate::hexbytes::decode_n(&addr[2..]).unwrap();
                    assert!(
                        crate::coins::quai_payout_scope(&bytes),
                        "{ticker} {addr} ({src}): not Cyprus1 / Quai ledger"
                    );
                }
                FamilyParams::Groestlcoin => {
                    assert_eq!(base58::decode_check(addr), None, "{ticker} {addr}: SHA256d");
                    let payload = base58::decode_check_groestl(addr)
                        .unwrap_or_else(|| panic!("{ticker} {addr} ({src}): bad checksum"));
                    assert_eq!(payload.len(), 1 + HASH160_LEN, "{ticker} {addr}");
                    assert_eq!(
                        payload[0], GROESTLCOIN_P2PKH_VERSION,
                        "{ticker} {addr} ({src})"
                    );
                    assert_eq!(detected, Some(Family::P2pkh), "{ticker} {addr}");
                }
                _ => panic!("{ticker}: no live-address rule for this family"),
            }
        }
    }

    #[test]
    fn detects_bitcoin_bech32_segwit_v0() {
        // BIP173 example P2WPKH.
        assert_eq!(
            detect_family("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
            Some(Family::SegwitV0)
        );
    }

    #[test]
    fn detects_bitcoin_taproot_bech32m() {
        // BIP350 example P2TR (bech32m).
        assert_eq!(
            detect_family("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"),
            Some(Family::Taproot)
        );
    }

    /// The four mixed-case addresses EIP-55 prints as its own worked examples, plus the one the
    /// generator mints for `privkey = 1` (`forager-wallet restore 0000…0001 --coin eth`, and the
    /// address `families/ethereum.rs` pins as its KAT). Every one of them is now checksum-verified
    /// rather than accepted for being 40 hex characters, so a wrong literal here fails the test
    /// instead of passing unnoticed.
    const ETH_EIP55: [&str; 5] = [
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
    ];

    #[test]
    fn detects_ethereum() {
        for addr in ETH_EIP55 {
            assert_eq!(detect_family(addr), Some(Family::Ethereum), "{addr}");
        }
    }

    /// A mixed-case Ethereum address carries a checksum in the case of its hex letters, and this is
    /// the arm that used to ignore it: `0x` plus 40 hex characters was answered `Ethereum` however
    /// those characters were cased, so an address with a typo came back confident.
    ///
    /// Both corruptions a paste actually suffers are covered. Flipping a *letter's case* leaves a
    /// string that is still 40 valid hex characters and still mixed case — the EIP-55 bit for that
    /// position is simply wrong. Changing a *character's value* re-rolls the whole digest, so the
    /// case pattern of the remaining letters no longer describes it.
    #[test]
    fn corrupted_mixed_case_ethereum_address_is_not_a_confident_family() {
        for good in ETH_EIP55 {
            let body = &good[2..];
            let letters = body.bytes().filter(|b| b.is_ascii_alphabetic()).count();
            assert!(letters > 1, "{good} must have letters to corrupt");

            // Every single-letter case flip, so this does not depend on which letter was picked.
            for i in 0..body.len() {
                let c = body.as_bytes()[i];
                if !c.is_ascii_alphabetic() {
                    continue;
                }
                let mut bytes = body.as_bytes().to_vec();
                bytes[i] = if c.is_ascii_uppercase() {
                    c.to_ascii_lowercase()
                } else {
                    c.to_ascii_uppercase()
                };
                let bad = format!("0x{}", String::from_utf8(bytes).unwrap());
                assert_ne!(detect_family(&bad), Some(Family::Ethereum), "{bad}");
            }

            // A mistyped hex digit rather than a mistyped case.
            let mut bytes = body.as_bytes().to_vec();
            let i = bytes.len() / 2;
            bytes[i] = if bytes[i] == b'1' { b'2' } else { b'1' };
            let bad = format!("0x{}", String::from_utf8(bytes).unwrap());
            assert_ne!(detect_family(&bad), Some(Family::Ethereum), "{bad}");
        }
    }

    /// An all-lower-case Ethereum address carries no checksum and must still be accepted. EIP-55 is
    /// backwards-compatible on purpose — the case-insensitive form predates it and wallets still
    /// emit it — so refusing one would warn a user off a payout address that is entirely correct,
    /// which is the failure this module exists to prevent, inverted.
    ///
    /// The all-upper-case form is the same argument. So is an address with no letters at all: the
    /// zero address is 40 digits, digits have no case, and no checksum can live in them.
    #[test]
    fn a_single_case_ethereum_address_carries_no_checksum_and_is_accepted() {
        for good in ETH_EIP55 {
            let body = &good[2..];
            let lower = format!("0x{}", body.to_ascii_lowercase());
            let upper = format!("0x{}", body.to_ascii_uppercase());
            assert_eq!(detect_family(&lower), Some(Family::Ethereum), "{lower}");
            assert_eq!(detect_family(&upper), Some(Family::Ethereum), "{upper}");
            // The two really are single-case, so this is not silently re-testing the mixed form.
            assert!(!lower.bytes().any(|b| b.is_ascii_uppercase()), "{lower}");
            assert!(
                !upper[2..].bytes().any(|b| b.is_ascii_lowercase()),
                "{upper}"
            );
        }
        assert_eq!(
            detect_family("0x0000000000000000000000000000000000000000"),
            Some(Family::Ethereum)
        );
    }

    /// A Monero mainnet address, and the multi-byte-prefix forks alongside it.
    ///
    /// The Monero string was already here and was already genuine — its Keccak-256 checksum
    /// verifies — but nothing checked that until this arm learnt to. The two forks are minted by the
    /// repository's own generator (`forager-wallet restore 0000…0001 --coin zeph|sal`), which is the
    /// only way to get a real one: this crate cannot derive an address, and a hand-written CryptoNote
    /// literal is exactly the kind of thing that survives review while being fiction.
    const XMR_MAINNET: &str = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
    const XMR_PRIVKEY1: &str = "42nsXK8WbVGTNayQ6Kjw5UdgqbQY5KCCufdxdCgF7NgTfjC69Mna7DJSYyie77hZTQ8H92G2HwgFhgEUYnDzrnLnQdF28r3";
    const ZEPHYR_PRIVKEY1: &str = "ZEPHYR2LvQaFhaTiMGweEG1b39zyyYz7y8idgWcys4Ww8SJTaqQb31r31ubj36zrWh22GNtYZ8ou2cPihcgfXmUTSj6DsNXKg7o2Z";
    const SALVIUM_PRIVKEY1: &str = "SaLvdTkfXMxepPZY3xgauGNmx8EXjN8Hj74xDqyDXzb5Ld9Za7bLhBH3AusnVy7aAh5fkR8P5r1iaSQCCjC7pGq6bRPJCeoZYeH";
    /// Salvium's Carrot address for the same spend key, printed as `Carrot Address:` by the
    /// official `salvium-wallet-cli` v1.1.3c (see `forager-wallet`'s `families::carrot`). Its
    /// prefix 0x180c96 is three varint bytes, one fewer than the legacy `SaLv…` one.
    const SALVIUM_CARROT_PRIVKEY1: &str = "SC11m8TiQVCGGFJkhhmEF5Eq2V26AanXsRvyEgqz6NmPZokZop2WGqEhB2mQRDm6e6J9769moZ7tzRx8WaAabHQ49fynLPrUEC";

    /// Monero **testnet** for the same key (`--coin xmr --testnet`), which detection could not read
    /// until the empty-tag filter came out of [`cryptonote_tags`]. Prefix 53 renders addresses
    /// opening with either `9` or `A`, so the derived tag is empty.
    ///
    /// The same string is the derivation side's known-answer vector in `forager-wallet`'s
    /// `families/cryptonote.rs` (`monero_testnet_address_uses_network_byte_53`), arrived at
    /// separately, where its Keccak-256 checksum was also confirmed by hand against a from-scratch
    /// decoder. Monero's own documentation says testnet addresses start with `9`; that is a
    /// property of most keys, not of the prefix, and assuming it is what left this address
    /// unclassifiable.
    const XMR_TESTNET_PRIVKEY1: &str = "9tLR1ZnmsrNTNayQ6Kjw5UdgqbQY5KCCufdxdCgF7NgTfjC69Mna7DJSYyie77hZTQ8H92G2HwgFhgEUYnDzrnLnQeidLrM";

    #[test]
    fn detects_monero() {
        assert_eq!(detect_family(XMR_MAINNET), Some(Family::CryptoNote));
        assert_eq!(detect_family(XMR_PRIVKEY1), Some(Family::CryptoNote));
    }

    /// A Monero testnet address is CryptoNote. It was `None` before, for a reason worth stating
    /// plainly: the arm tested a *derived* leading tag, [`cryptonote_tags`] discarded prefixes whose
    /// tag came out empty, and testnet's prefix 53 is exactly such a prefix — its addresses open
    /// with `9` or with `A` depending on the key, so no character is shared by all of them. The
    /// filter existed because an empty tag, with no checksum behind it, would have matched every
    /// 95-character base58 string. With the checksum verified it matches only real addresses, so the
    /// filter is gone and every network the generator can mint for is classifiable.
    #[test]
    fn detects_monero_testnet() {
        assert_eq!(
            detect_family(XMR_TESTNET_PRIVKEY1),
            Some(Family::CryptoNote)
        );
        assert_eq!(check(XMR_TESTNET_PRIVKEY1, Family::CryptoNote), Verdict::Ok);
        // The tag really is empty, so this test is exercising the case it names.
        assert_eq!(cryptonote_tag(53), (String::new(), 95));
    }

    /// An empty tag matches on length alone, so nothing but the checksum stands between a
    /// 95-character base58 string and a confident `CryptoNote`. Pin that the checksum is in fact
    /// standing there: these are base58 strings of exactly the right length and none of them is an
    /// address.
    #[test]
    fn an_empty_tag_does_not_make_every_base58_string_of_that_length_cryptonote() {
        assert_eq!(
            cryptonote_tag(53).0,
            "",
            "the empty-tag case must still exist"
        );
        for junk in [
            "9".repeat(95),
            "A".repeat(95),
            "z".repeat(95),
            "9zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".to_string(),
        ] {
            assert_eq!(junk.len(), 95, "{junk}");
            assert!(junk.bytes().all(is_base58_char), "{junk}");
            assert_ne!(detect_family(&junk), Some(Family::CryptoNote), "{junk}");
        }
    }

    /// The multi-byte network prefixes, which are the reason the varint is read rather than the
    /// first byte taken: Zephyr's prefix is five bytes and Salvium's three, so their addresses are
    /// longer than Monero's and the keys start further in. Getting that wrong would misalign the
    /// checksummed region and reject every fork address.
    #[test]
    fn detects_multibyte_prefix_cryptonote_forks() {
        for addr in [ZEPHYR_PRIVKEY1, SALVIUM_PRIVKEY1, SALVIUM_CARROT_PRIVKEY1] {
            assert_eq!(detect_family(addr), Some(Family::CryptoNote), "{addr}");
            assert_eq!(check(addr, Family::CryptoNote), Verdict::Ok, "{addr}");
        }
        // The three lengths really do differ, so the varint width is being exercised. Each is what
        // its prefix width forces: Monero's one-byte 18 gives a 69-byte payload (8 full blocks plus
        // a 5-byte tail, 88 + 7 = 95 characters), Salvium's four-byte 0x3ef318 a 72-byte payload
        // (9 full blocks, 99), Zephyr's five-byte 0x6241d18c0 a 73-byte one (9 blocks plus a 1-byte
        // tail, 99 + 2 = 101).
        assert_eq!(XMR_PRIVKEY1.len(), 95);
        assert_eq!(SALVIUM_PRIVKEY1.len(), 99);
        assert_eq!(ZEPHYR_PRIVKEY1.len(), 101);
    }

    /// The point of the whole exercise on the CryptoNote side. The checksum is
    /// `keccak256(varint(prefix) ‖ spend ‖ view)[..4]`, computed over bytes the address itself
    /// carries — so it was always verifiable here, and was never verified, because this crate had
    /// no Keccak. A Monero address with one wrong character keeps its 95 characters and its leading
    /// `4`, and those were the whole test: it came back `CryptoNote`, confidently, from the check
    /// whose job is to notice.
    ///
    /// The flip is in the key region rather than the tag, so the prescreen still passes and only
    /// the checksum can reject it. Truncation is covered too, which the length test already caught
    /// but which must keep being caught.
    #[test]
    fn corrupted_cryptonote_address_is_not_a_confident_family() {
        for good in [
            XMR_MAINNET,
            XMR_PRIVKEY1,
            ZEPHYR_PRIVKEY1,
            SALVIUM_PRIVKEY1,
            SALVIUM_CARROT_PRIVKEY1,
        ] {
            assert_eq!(detect_family(good), Some(Family::CryptoNote), "{good}");

            let mut bytes = good.as_bytes().to_vec();
            let i = bytes.len() / 2;
            bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
            let bad = String::from_utf8(bytes).unwrap();
            assert_eq!(bad.len(), good.len(), "the corruption must keep the length");
            assert_ne!(detect_family(&bad), Some(Family::CryptoNote), "{bad}");

            let truncated = &good[..good.len() - 1];
            assert_ne!(
                detect_family(truncated),
                Some(Family::CryptoNote),
                "{truncated}"
            );
        }
    }

    /// Every single-character substitution in a Monero address, swept, rather than the one flip
    /// above. 95 positions × 57 other base58 characters is 5415 near misses, none of which may come
    /// back `CryptoNote` — a four-byte checksum leaves a 2^-32 chance per string of a collision, so
    /// a sweep this size is expected to be clean and any hit is a real defect in the arm rather than
    /// bad luck.
    #[test]
    fn no_single_character_substitution_in_a_monero_address_still_detects() {
        const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let good = XMR_PRIVKEY1.as_bytes();
        for i in 0..good.len() {
            for &c in ALPHABET {
                if c == good[i] {
                    continue;
                }
                let mut bytes = good.to_vec();
                bytes[i] = c;
                let bad = String::from_utf8(bytes).unwrap();
                assert_ne!(detect_family(&bad), Some(Family::CryptoNote), "{bad}");
            }
        }
    }

    /// Monero's tags are *derived* from its prefixes, not hard-coded: prefix 18 fixes exactly the
    /// leading `4` and a 95-character address, and the subaddress prefix 42 fixes `8`.  Those are the
    /// two cases the previous hard-coded first-character test covered, so this pins that nothing was
    /// lost when detection moved to the coin table.
    #[test]
    fn monero_tags_are_derived_from_its_prefixes() {
        assert_eq!(cryptonote_tag(18), ("4".to_string(), 95));
        assert_eq!(
            cryptonote_tag(MONERO_SUBADDRESS_PREFIX),
            ("8".to_string(), 95)
        );
    }

    /// The cached tag set classifies exactly what deriving per call did.
    ///
    /// Caching is only safe because [`cryptonote_tag`] is a pure function of a network prefix and
    /// the prefixes come from the static [`COINS`] table. This asserts that directly: every
    /// modelled prefix's tag survives into the cache, and the cache holds nothing a prefix did not
    /// put there. A row added to the table later is covered without editing this test.
    #[test]
    fn the_cached_cryptonote_tags_are_the_derived_ones() {
        let derived: std::collections::HashSet<(String, usize)> =
            cryptonote_prefixes().map(cryptonote_tag).collect();
        let cached: std::collections::HashSet<(String, usize)> =
            cryptonote_tags().iter().cloned().collect();
        assert_eq!(cached, derived);

        // Deduplication must not have emptied it, and Monero's two tags must be in there — the
        // detection this cache serves is only as good as its contents.
        assert!(cached.contains(&("4".to_string(), 95)), "{cached:?}");
        assert!(cached.contains(&("8".to_string(), 95)), "{cached:?}");
    }

    /// The cache holds one empty tag and exactly one — Monero's testnet prefix 53. This is the
    /// assertion that used to read "no cached tag is empty", passing only because the empty ones had
    /// been filtered out one line earlier and taking a whole network's addresses with them.
    ///
    /// Pinning the count rather than merely allowing empties keeps the cost visible: each empty tag
    /// sends every base58 string of its length through a decode and a Keccak, which is affordable
    /// once and worth noticing if a future row makes it several times.
    #[test]
    fn exactly_one_cached_cryptonote_tag_is_empty() {
        let empty: Vec<_> = cryptonote_tags()
            .iter()
            .filter(|(tag, _)| tag.is_empty())
            .collect();
        assert_eq!(empty.len(), 1, "{:?}", cryptonote_tags());
        assert_eq!(
            empty[0].1, 95,
            "the empty tag is Monero testnet's, 95 chars"
        );
    }

    #[test]
    fn corrupted_checksum_is_not_a_confident_family() {
        // Flip a char in a valid bech32 address → checksum fails → not detected as SegwitV0.
        let bad = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5";
        assert_ne!(detect_family(bad), Some(Family::SegwitV0));
    }

    #[test]
    fn junk_and_empty_are_unrecognized() {
        assert_eq!(detect_family(""), None);
        assert_eq!(detect_family("not an address"), None);
        assert_eq!(detect_family("   "), None);
    }

    #[test]
    fn check_flags_cross_family_mismatch() {
        // An Ethereum address where a Kaspa address is expected → actionable mismatch.
        match check(
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            Family::KaspaAddr,
        ) {
            Verdict::Mismatch { detected, expected } => {
                assert_eq!(detected, Family::Ethereum);
                assert_eq!(expected, Family::KaspaAddr);
            }
            v => panic!("expected mismatch, got {v:?}"),
        }
    }

    #[test]
    fn check_accepts_matching_family() {
        assert_eq!(
            check(
                "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                Family::SegwitV0
            ),
            Verdict::Ok
        );
    }

    #[test]
    fn check_is_lenient_within_bitcoin_script_families() {
        // A legacy P2PKH address for a coin expected as SegWit v0 must not warn (same coin, user
        // pasted a legacy address).
        assert_eq!(
            check("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", Family::SegwitV0),
            Verdict::Ok
        );
    }

    #[test]
    fn check_warns_softly_on_unrecognized() {
        assert_eq!(
            check("totally-custom-pool-token", Family::Ethereum),
            Verdict::Unrecognized
        );
    }

    #[test]
    fn detects_alephium() {
        // The launch coin. `Base58(0x00 ‖ Blake2b256(pubkey))` → 33 bytes, leading 0x00, no
        // checksum — distinguished from a BTC P2PKH by length + the absent base58check checksum.
        assert_eq!(
            detect_family("1DrDyTr9RpRsQnDnXo2YRiPzPW4ooHX5LLoqXrqfMrpQH"),
            Some(Family::Alephium)
        );
    }

    /// The Kaspa-family address for privkey=1 — the x-only key
    /// `79be667e…16f81798` under version 0 (`PubKey`). Reproducible from this crate alone:
    /// `codec::cashaddr::encode("kaspa", 0, &x_only)`, which the sibling `forager-wallet` crate
    /// asserts its `kas` derivation against (`kas_address_matches_manual_xonly_plus_cashaddr`).
    ///
    /// The previous vector here was a hand-made string that only *looked* like a Kaspa address —
    /// 62 data characters, which no version can produce (version 0 gives 61, version 1 gives 63),
    /// and a checksum that does not verify. It passed because detection tested shape alone. That
    /// it survived review is the defect in miniature, so the vector is now a real address.
    const KASPA_PRIVKEY1: &str =
        "kaspa:qpumuen7l8wthtz45p3ftn58pvrs9xlumvkuu2xet8egzkcklqtes4ypce9sf";

    #[test]
    fn detects_kaspa() {
        assert_eq!(detect_family(KASPA_PRIVKEY1), Some(Family::KaspaAddr));
        // The upstream all-zero KAT from `codec/cashaddr.rs`, for a second, independently sourced
        // string.
        assert_eq!(
            detect_family("kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e"),
            Some(Family::KaspaAddr)
        );
    }

    /// The Kaspa arm of `corrupted_checksum_is_not_a_confident_family` below, and the point of the
    /// whole exercise: a Kaspa-family address with a typo used to be classified confidently,
    /// because the arm checked the `prefix:` shape and nothing else. A `Verdict::Ok` on a corrupted
    /// address defeats the only check standing between a user and mining to an unspendable string.
    #[test]
    fn corrupted_kaspa_family_address_is_not_a_confident_family() {
        for prefix in ["kaspa", "karlsen", "spectre"] {
            let good = crate::codec::cashaddr::encode(prefix, 0, &[0x11u8; 32]);
            assert_eq!(detect_family(&good), Some(Family::KaspaAddr), "{good}");

            // Flip one payload character. Everything else — prefix, charset, length — still looks
            // exactly like a valid address.
            let mut bytes = good.clone().into_bytes();
            let i = prefix.len() + 1;
            bytes[i] = if bytes[i] == b'q' { b'p' } else { b'q' };
            let bad = String::from_utf8(bytes).unwrap();
            assert_ne!(detect_family(&bad), Some(Family::KaspaAddr), "{bad}");

            // And a truncated paste.
            let bad = &good[..good.len() - 1];
            assert_ne!(detect_family(bad), Some(Family::KaspaAddr), "{bad}");
        }
    }

    /// A Karlsen address must not be classified under the `kaspa:` prefix. The three forks share the
    /// address format byte for byte, so only the checksum's prefix folding separates them.
    #[test]
    fn a_kaspa_family_payload_under_a_sibling_forks_prefix_is_not_confident() {
        let karlsen = crate::codec::cashaddr::encode("karlsen", 0, &[0x11u8; 32]);
        let data = karlsen.split_once(':').unwrap().1;
        assert_ne!(
            detect_family(&format!("kaspa:{data}")),
            Some(Family::KaspaAddr)
        );
    }

    /// A pathologically long string must be rejected promptly, not decoded.
    ///
    /// The bound is deliberately loose — this is a guard against the quadratic path coming back,
    /// not a benchmark. Without the cap the same input runs `base58::decode`'s bignum
    /// multiply-accumulate 100_000 times over a number that grows to ~73 KB, which takes minutes in
    /// a debug build; with it the call is a length comparison.
    #[test]
    fn pathologically_long_input_is_rejected_promptly() {
        // `z`, not `1`: a run of `1`s is base58's leading-zero case, which short-circuits to a
        // zero accumulator and never does the expensive multiply. A high-value character makes the
        // accumulator grow, which is the case the cap exists for.
        let long = "z".repeat(100_000);
        let start = std::time::Instant::now();
        assert_eq!(detect_family(&long), None);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "detection took {:?} — the length cap is not doing its job",
            start.elapsed()
        );
    }

    /// The cap must not be so tight that it clips a real address. The longest thing detection
    /// classifies is a 95-character CryptoNote address.
    #[test]
    fn the_cap_clears_the_longest_address_detection_models() {
        let xmr = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
        assert!(xmr.len() < MAX_ADDR_LEN);
        assert_eq!(detect_family(xmr), Some(Family::CryptoNote));
        // The longest Kaspa-family shape a modelled row can produce: the longest prefix, `:`, and a
        // version-1 (33-byte) payload.
        let longest_kaspa = crate::codec::cashaddr::encode("karlsentest", 1, &[0u8; 33]);
        assert!(longest_kaspa.len() < MAX_ADDR_LEN, "{longest_kaspa}");
    }

    /// A real Ergo mainnet P2PK address. Unlike the Kaspa vector this file used to carry, this one
    /// was genuine all along — its Blake2b-256 checksum verifies — it was simply never checked,
    /// because the arm tested shape only.
    const ERGO_MAINNET: &str = "9f4QF8AD1nQ3nJahQVkMj8hFSVVzVom77b52JU7EW71Zexg6N8v";

    /// Ergo testnet P2PK for privkey=1, from `forager-wallet`'s `families/ergo.rs` KAT
    /// (`erg_testnet_privkey_one`). Testnet renders `3…` rather than `9…`, so the old
    /// `starts_with('9')` test could not classify it at all.
    const ERGO_TESTNET: &str = "3WwXpssaZwcNzaGMv3AgxBdTPJQBt5gCmqBsg3DykQ39bYdhJBsN";

    #[test]
    fn detects_ergo_p2pk() {
        assert_eq!(detect_family(ERGO_MAINNET), Some(Family::Ergo));
        // The mainnet KAT address from `forager-wallet`'s `families/ergo.rs`
        // (`erg_mainnet_privkey_one`), for a second independently sourced string.
        assert_eq!(
            detect_family("9fSgJ7BmUxBQJ454prQDQ7fQMBkXPLaAmDnimgTtjym6FYPHjAV"),
            Some(Family::Ergo)
        );
    }

    /// An Ergo testnet address is Ergo. The previous arm keyed on a leading `9`, which is the
    /// mainnet prefix byte 0x01; testnet is 0x11 and renders `3…`, so every testnet address the
    /// generator mints was classified `None`. Every other family here models both networks.
    #[test]
    fn detects_ergo_testnet() {
        assert_eq!(detect_family(ERGO_TESTNET), Some(Family::Ergo));
        assert_eq!(check(ERGO_TESTNET, Family::Ergo), Verdict::Ok);
    }

    /// The Ergo arm of the corruption sweep, and the reason this arm was rewritten: a typo'd or
    /// truncated Ergo address used to be reported as a confident `Ergo`, because the check was
    /// `starts_with('9')` plus a length window plus the base58 charset — none of which a single
    /// wrong character disturbs. A `Verdict::Ok` on a corrupted address is the one outcome this
    /// module exists to prevent.
    #[test]
    fn corrupted_ergo_address_is_not_a_confident_family() {
        for good in [ERGO_MAINNET, ERGO_TESTNET] {
            assert_eq!(detect_family(good), Some(Family::Ergo), "{good}");

            // Flip one character in the pubkey region — length, prefix and charset all unchanged.
            let mut bytes = good.as_bytes().to_vec();
            let i = bytes.len() / 2;
            bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
            let bad = String::from_utf8(bytes).unwrap();
            assert_ne!(detect_family(&bad), Some(Family::Ergo), "{bad}");

            // And a truncated paste, which the 40..=60 window happily accepted.
            let truncated = &good[..good.len() - 1];
            assert_ne!(detect_family(truncated), Some(Family::Ergo), "{truncated}");
        }
    }

    /// A leading `9` is one base58 character in 58, and the old arm asked for little else: any
    /// base58 string starting with `9` whose length fell in 40..=60 was answered `Ergo`. These are
    /// such strings. None of them is an address of any kind.
    #[test]
    fn a_leading_nine_is_not_an_ergo_address() {
        for junk in [
            "9zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            "9111111111111111111111111111111111111111111111",
            "9abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ",
        ] {
            assert!(junk.len() >= 40 && junk.len() <= 60, "{junk}");
            assert!(junk.bytes().all(is_base58_char), "{junk}");
            assert_ne!(detect_family(junk), Some(Family::Ergo), "{junk}");
        }
    }

    /// The prefix byte is inside the checksummed region, so a payload carrying an address type
    /// Ergo defines but this crate does not model (P2SH `0x02`, P2S `0x03`) must not be answered
    /// `Ergo` merely for having 38 bytes and a valid-looking shape. Built with a *correct*
    /// checksum, so the prefix test is the only thing that can reject them.
    #[test]
    fn only_the_p2pk_address_types_are_ergo() {
        for prefix in [0x00u8, 0x02, 0x03, 0x12, 0x13, 0xff] {
            let mut body = vec![prefix];
            body.extend_from_slice(&[0x11u8; 33]);
            let checksum = crate::hash::blake2b256(&body);
            body.extend_from_slice(&checksum[..4]);
            let addr = crate::codec::base58::encode(&body);
            assert_ne!(
                detect_family(&addr),
                Some(Family::Ergo),
                "{prefix:#04x}: {addr}"
            );
        }
        // The two that are modelled, built the same way, must classify — so the loop above is
        // rejecting on the prefix rather than on something incidental to how these are assembled.
        for prefix in ERGO_P2PK_PREFIXES {
            let mut body = vec![prefix];
            body.extend_from_slice(&[0x11u8; 33]);
            let checksum = crate::hash::blake2b256(&body);
            body.extend_from_slice(&checksum[..4]);
            let addr = crate::codec::base58::encode(&body);
            assert_eq!(
                detect_family(&addr),
                Some(Family::Ergo),
                "{prefix:#04x}: {addr}"
            );
        }
    }

    /// XDAG's known-answer address, lifted from the generator's own KAT (`forager-wallet`
    /// `families/xdag.rs`, derived from xdagj's `SampleKeys.java` keypair). The round-trip against
    /// what the generator actually emits lives in `forager-wallet`'s `tests/validate_roundtrip.rs`,
    /// which can call the generator; this crate cannot.
    const XDAG_SAMPLE_KEYS: &str = "N3RC53vbaDNrziTdWmctBEeQ4fo38moXu";

    #[test]
    fn detects_xdag() {
        assert_eq!(detect_family(XDAG_SAMPLE_KEYS), Some(Family::Xdag));
        assert_eq!(check(XDAG_SAMPLE_KEYS, Family::Xdag), Verdict::Ok);
    }

    /// The Warthog vector published by the project's own client libraries — `warthog_py`
    /// (`tests/test_address.py`) and `warthog-ts` (`src/tests/account.test.ts`) both assert this
    /// exact string. The derivation side is `forager-wallet`'s `families/warthog.rs`.
    const WARTHOG_CLIENT_LIB: &str = "3661579d61abde5837a8686dc4d65348a2fc61b1fe5f4093";

    /// QRL addresses published as expected outputs by `theQRL/qrllib@2492c607` (`tests/js/test.js`,
    /// `tests/python/test_xmss.py`) and `theQRL/QRL@0c2b205d` (`tests/core/test_Wallet.py`,
    /// `src/qrl/main.py`): SHA2-256 and SHAKE128 descriptors, heights 4 to 10.
    const QRL_ADDRESSES: &[&str] = &[
        "Q00020096e5c065cf961565169e795803c1e60f521af7a3ea0326b42aa40c0e75390e5d8f4336de",
        "Q000200baea487e62a96f32a2c427def90f020880d2fb0bff756ff6450186904dcc0c88e9018879",
        "Q01020095f03f084bcb29b96b0529c17ce92c54c1e8290193a93803812ead95e8e6902506b67897",
        "Q0103008b0e18dd0bac2c3fdc9a48e10fc466eef899ef074449d12ddf050317b2083527aee74bc3",
        "Q010400d9f1efe5b272e042dcc8ef690f0e90ca8b0b6edba0d26f81e7aff12a6754b21788169f7f",
        "Q01050058bb3f8cb66fd90d0347478e5bdf3a475e82cfc5fe5dc276500ca21531e6edaf3d2d0f7e",
    ];

    /// Every published QRL address is detected, in either hex case, and a one-character
    /// corruption, a truncation and a bad descriptor are not.
    #[test]
    fn detects_qrl() {
        for a in QRL_ADDRESSES {
            assert_eq!(detect_family(a), Some(Family::Qrl), "{a}");
            assert_eq!(check(a, Family::Qrl), Verdict::Ok, "{a}");
            let upper = format!("Q{}", a[1..].to_ascii_uppercase());
            assert_eq!(detect_family(&upper), Some(Family::Qrl), "{upper}");

            let mut bytes = a.as_bytes().to_vec();
            bytes[40] = if bytes[40] == b'0' { b'1' } else { b'0' };
            let bad = String::from_utf8(bytes).unwrap();
            assert_ne!(detect_family(&bad), Some(Family::Qrl), "{bad}");
            assert_ne!(detect_family(&a[..a.len() - 1]), Some(Family::Qrl));
            // Signature type 3 is not XMSS; the checksum alone would not catch a descriptor that
            // was re-checksummed, so the descriptor is checked too.
            assert_ne!(detect_family(&format!("Q3{}", &a[2..])), Some(Family::Qrl));
        }
    }

    #[test]
    fn detects_warthog() {
        assert_eq!(detect_family(WARTHOG_CLIENT_LIB), Some(Family::Warthog));
        assert_eq!(check(WARTHOG_CLIENT_LIB, Family::Warthog), Verdict::Ok);
    }

    /// A real published epicbox address: the epic-nodejs-pool donation address. Detection must
    /// verify the checksum and version bytes, and accept the optional `@domain` suffix.
    const EPIC_POOL_ADDR: &str = "esYd2vznULSZPn8yQG1SpViF1xEdSs4Fa4n91tkhdSxZCNVdkBt4";

    #[test]
    fn detects_epic_epicbox() {
        let full = format!("{EPIC_POOL_ADDR}@epicbox.epiccash.com");
        for a in [EPIC_POOL_ADDR, full.as_str()] {
            assert_eq!(detect_family(a), Some(Family::Epic), "{a}");
            assert_eq!(check(a, Family::Epic), Verdict::Ok);
        }
        // Last character changed: checksum fails.
        let bad = format!("{}5@epicbox.epiccash.com", &EPIC_POOL_ADDR[..51]);
        assert_ne!(detect_family(&bad), Some(Family::Epic));
    }

    /// A Warthog address is bare hex with nothing to anchor it but its checksum, so the checksum is
    /// the whole of the answer. A corrupted paste must not come back as a confident `Warthog` —
    /// this is the same trap the Kaspa and Ergo arms were fixed for.
    #[test]
    fn a_corrupted_warthog_address_is_not_confidently_classified() {
        let bad_checksum = format!("{}00000000", &WARTHOG_CLIENT_LIB[..40]);
        assert_ne!(detect_family(&bad_checksum), Some(Family::Warthog));

        // Flip one nibble of the payload: the checksum no longer covers it.
        let mut corrupted = WARTHOG_CLIENT_LIB.to_string();
        corrupted.replace_range(0..1, "4");
        assert_ne!(detect_family(&corrupted), Some(Family::Warthog));

        // Right shape, wrong length.
        assert_ne!(
            detect_family(&WARTHOG_CLIENT_LIB[..46]),
            Some(Family::Warthog)
        );
    }

    /// Two mainnet addresses the Parano1d reference pins in its own consensus tests:
    /// `ignotusnemo/parano1d@52938433` `noid_chain/src/consensus/development_allocation.rs`,
    /// `mainnet_fund_addresses_are_canonical` (the network fund and the lab allocation). The
    /// derivation side is `forager-wallet`'s `families/noid.rs`.
    const NOID_FUND: &str = "o1r3djxaz54k47kr54x76cwqkhl6xqucescv943m5m8uvc5w6x7euqct3h07";
    const NOID_LAB: &str = "o1xcjdp3udp5sgwcvnmjlu9s53u4fx5m3hpquvg0uem2pr2mrr9dqq38jple";

    #[test]
    fn detects_noid() {
        for a in [NOID_FUND, NOID_LAB] {
            assert_eq!(a.len(), 60);
            assert_eq!(detect_family(a), Some(Family::Noid), "{a}");
            assert_eq!(check(a, Family::Noid), Verdict::Ok, "{a}");
            // Single-case upper is the same address (BIP173 case rule, and the reference's own
            // `bech32_case_insensitive` test).
            assert_eq!(
                detect_family(&a.to_ascii_uppercase()),
                Some(Family::Noid),
                "{a}"
            );
        }
    }

    /// Every rejection the classifier makes for an `o1…` string, each one named. The strings that
    /// are not built here came out of the `kat-addr` harness against the reference.
    #[test]
    fn a_malformed_noid_address_is_not_confidently_classified() {
        let (_, _, payload) = bech32::decode(NOID_FUND).unwrap();
        assert_eq!(payload.len(), NOID_ADDRESS_LEN);

        // Mixed case is invalid bech32, whatever the checksum says.
        let mut mixed = NOID_FUND.to_string();
        mixed.replace_range(2..3, "R");
        assert_eq!(detect_family(&mixed), None);

        // One character changed: the checksum fails.
        let mut corrupted = NOID_FUND.to_string();
        corrupted.replace_range(59..60, "8");
        assert_ne!(detect_family(&corrupted), Some(Family::Noid));

        // The same 32 bytes under the bech32 (non-m) checksum. The reference parser accepts this
        // spelling; the node never emits it, so it is not answered as Parano1d.
        let non_m = "o1r3djxaz54k47kr54x76cwqkhl6xqucescv943m5m8uvc5w6x7euqdhpm2u";
        assert_eq!(
            bech32::verify(non_m).map(|v| v.1),
            Some(bech32::Variant::Bech32)
        );
        assert_ne!(detect_family(non_m), Some(Family::Noid));

        // The right payload under another HRP.
        let wrong_hrp = bech32::encode_bech32m_bytes("p", &payload);
        assert!(bech32::verify(&wrong_hrp).is_some());
        assert_ne!(detect_family(&wrong_hrp), Some(Family::Noid));

        // The right HRP and checksum around a payload one byte short and one byte long.
        for len in [NOID_ADDRESS_LEN - 1, NOID_ADDRESS_LEN + 1] {
            let mut p = payload.clone();
            p.resize(len, 0);
            let s = bech32::encode_bech32m_bytes(NOID_HRP, &p);
            assert!(bech32::verify(&s).is_some(), "{s}");
            assert_ne!(detect_family(&s), Some(Family::Noid), "{len} bytes: {s}");
        }

        // A SegWit-shaped `o1…`: a witness version in front of the same 32 bytes makes the data
        // part 33 bytes, so it is not a Parano1d address either.
        let segwit_shaped = bech32::encode(NOID_HRP, 1, &payload);
        assert_ne!(detect_family(&segwit_shaped), Some(Family::Noid));
    }

    /// A Parano1d address is a hash of a secret, not of a public key, so it is the payout target of
    /// no other family; a paste of it where a Taproot address is expected is a real mismatch.
    #[test]
    fn noid_is_compatible_only_with_itself() {
        assert!(matches!(
            check(NOID_FUND, Family::Taproot),
            Verdict::Mismatch {
                detected: Family::Noid,
                expected: Family::Taproot
            }
        ));
        assert!(matches!(
            check(
                "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
                Family::Noid
            ),
            Verdict::Mismatch {
                detected: Family::Taproot,
                expected: Family::Noid
            }
        ));
    }

    /// The two addresses quantus-cli pins in `src/wallet/mod.rs` (`test_known_values`) for the
    /// mnemonic "orchard answer curve ...", ML-DSA-87: the master seed and path
    /// `m/44'/189189'/0'/0'/0'`.
    const QUANTUS_MASTER: &str = "qzmTAz3UUw1WGUuVh8nbFmPwcftomduwy6twq6NDR6y9qqtEs";
    const QUANTUS_HD0: &str = "qzm5QCox8Dp5A3oSXZZYHD8YoYgPz7enykZb6RPUropdCyN5h";

    #[test]
    fn detects_quantus() {
        for a in [QUANTUS_MASTER, QUANTUS_HD0] {
            assert_eq!(detect_family(a), Some(Family::Quantus), "{a}");
            assert_eq!(check(a, Family::Quantus), Verdict::Ok, "{a}");
            let raw = base58::decode(a).unwrap();
            assert_eq!(raw.len(), QUANTUS_LEN);
            assert_eq!(raw[..2], [0x6f, 0x40]);
        }
    }

    /// Every single-character substitution of a Quantus address fails the checksum, and an
    /// address truncated or with a foreign prefix is not answered as Quantus.
    #[test]
    fn a_malformed_quantus_address_is_not_confidently_classified() {
        for pos in 0..QUANTUS_MASTER.len() {
            let mut bad = QUANTUS_MASTER.as_bytes().to_vec();
            bad[pos] = if bad[pos] == b'2' { b'3' } else { b'2' };
            let bad = String::from_utf8(bad).unwrap();
            assert_ne!(detect_family(&bad), Some(Family::Quantus), "{bad}");
        }
        assert_ne!(
            detect_family(&QUANTUS_MASTER[..QUANTUS_MASTER.len() - 1]),
            Some(Family::Quantus)
        );
        // Same account id and a valid checksum, but prefix 42 (generic substrate): not Quantus.
        let raw = base58::decode(QUANTUS_MASTER).unwrap();
        let mut body = vec![42u8];
        body.extend_from_slice(&raw[2..34]);
        let mut pre = b"SS58PRE".to_vec();
        pre.extend_from_slice(&body);
        body.extend_from_slice(&crate::hash::blake2b512(&pre)[..2]);
        let generic = base58::encode(&body);
        assert_ne!(detect_family(&generic), Some(Family::Quantus));
    }

    #[test]
    fn quantus_is_compatible_only_with_itself() {
        assert!(matches!(
            check(QUANTUS_MASTER, Family::Noid),
            Verdict::Mismatch {
                detected: Family::Quantus,
                expected: Family::Noid
            }
        ));
    }

    /// XDAG and P2PKH are different chains, so a paste of one where the other is expected is a
    /// real, actionable warning — not something [`families_compatible`] should wave through the way
    /// it does the three Bitcoin-script families.
    #[test]
    fn xdag_and_p2pkh_are_not_compatible() {
        assert!(matches!(
            check(XDAG_SAMPLE_KEYS, Family::P2pkh),
            Verdict::Mismatch {
                detected: Family::Xdag,
                expected: Family::P2pkh
            }
        ));
        assert!(matches!(
            check("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", Family::Xdag),
            Verdict::Mismatch {
                detected: Family::P2pkh,
                expected: Family::Xdag
            }
        ));
    }

    /// The regression the XDAG arm was written for, pinned deliberately so it cannot be lost again.
    ///
    /// [`version_is_modelled`] used to ask only whether the decoded payload *started with* a
    /// modelled version prefix, with no constraint on its length. An XDAG payload is a bare 20-byte
    /// hash160 with no version byte, and a hash160's leading byte is effectively uniform, so a
    /// perfectly good XDAG address matched whenever that byte was one of the 13 distinct one-byte
    /// prefixes the table models — 13/256 ≈ 5.1%, measured at 5.06% over 20_000 pseudorandom
    /// hash160s. Those addresses were reported as `P2pkh`: a *confident wrong answer* telling a
    /// user that their correctly configured payout address was a misconfiguration, which is the
    /// exact failure the pre-flight check exists to prevent.
    ///
    /// The prefixes come straight out of the coin table rather than a hand-written list, so a row
    /// added later is covered without anyone remembering to extend this test. Copying the whole
    /// prefix in — not just its first byte — also exercises the two-byte Zcash-family `0x1C,0xB8`
    /// case, the only shape for which the length rule has to distinguish 22 bytes from 20.
    #[test]
    fn an_xdag_hash160_that_opens_with_a_p2pkh_version_prefix_is_still_xdag() {
        let prefixes: Vec<&[u8]> = COINS
            .iter()
            .flat_map(|c| c.params.p2pkh_version_prefixes())
            .collect();
        // The two cheapest collisions to reason about, asserted present so the loop below is known
        // to be exercising the case this test is named for.
        assert!(prefixes.contains(&&[0x00u8][..]), "{prefixes:?}");
        assert!(prefixes.contains(&&[0x1eu8][..]), "{prefixes:?}");

        for v in prefixes {
            let mut hash160 = [0x11u8; 20];
            hash160[..v.len()].copy_from_slice(v);
            let addr = crate::codec::base58::encode_check(&hash160);
            assert_eq!(detect_family(&addr), Some(Family::Xdag), "{v:02x?}: {addr}");
            assert_eq!(check(&addr, Family::Xdag), Verdict::Ok, "{v:02x?}: {addr}");
        }
    }

    /// A checksum-valid base58check payload of exactly 20 bytes belongs to XDAG and to nothing else
    /// this crate models — no other arm may claim one. Swept over every leading byte, so the answer
    /// does not depend on which value the hash160 happens to start with (the thing that used to
    /// decide it).
    #[test]
    fn a_twenty_byte_base58check_payload_is_claimed_only_by_xdag() {
        for b in 0..=u8::MAX {
            let mut hash160 = [0x5au8; 20];
            hash160[0] = b;
            // A second byte that varies too, so the sweep is not 256 near-identical strings.
            hash160[1] = b.wrapping_mul(31).wrapping_add(7);
            let addr = crate::codec::base58::encode_check(&hash160);
            assert_eq!(detect_family(&addr), Some(Family::Xdag), "{b:#04x}: {addr}");
        }
    }

    /// Detection is checksum-verified for XDAG the same way it is for every other base58check
    /// family: a typo'd or truncated paste must not come back as a confident `Xdag`.
    #[test]
    fn corrupted_xdag_address_is_not_a_confident_family() {
        let mut bytes = XDAG_SAMPLE_KEYS.as_bytes().to_vec();
        let i = bytes.len() - 1;
        bytes[i] = if bytes[i] == b'u' { b'v' } else { b'u' };
        let bad = String::from_utf8(bytes).unwrap();
        assert_ne!(detect_family(&bad), Some(Family::Xdag), "{bad}");

        let truncated = &XDAG_SAMPLE_KEYS[..XDAG_SAMPLE_KEYS.len() - 1];
        assert_ne!(detect_family(truncated), Some(Family::Xdag), "{truncated}");
    }

    /// The tightened length rule must not have cost the P2PKH arm anything: both payload widths a
    /// modelled row can produce still classify. 21 bytes is the one-byte-version case (the
    /// derivation KAT's own BTC vector); 22 is the Zcash-family two-byte `0x1C,0xB8` prefix, minted
    /// here over the privkey=1 hash160 that `codec/base58.rs`'s own KAT pins.
    #[test]
    fn both_p2pkh_payload_widths_still_detect() {
        assert_eq!(
            detect_family("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"),
            Some(Family::P2pkh)
        );

        let hash160: [u8; 20] =
            crate::hexbytes::decode_n("751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        let mut payload = vec![0x1cu8, 0xb8];
        payload.extend_from_slice(&hash160);
        let t_addr = crate::codec::base58::encode_check(&payload);
        assert!(t_addr.starts_with("t1"), "{t_addr}");
        assert_eq!(detect_family(&t_addr), Some(Family::P2pkh), "{t_addr}");
    }

    #[test]
    fn alephium_expected_accepts_alephium_and_flags_ethereum() {
        // The launch-path guard: an Alephium payout on an Alephium pool is Ok; a pasted ETH
        // address is a real mismatch worth warning about.
        assert_eq!(
            check(
                "1DrDyTr9RpRsQnDnXo2YRiPzPW4ooHX5LLoqXrqfMrpQH",
                Family::Alephium
            ),
            Verdict::Ok
        );
        assert!(matches!(
            check(
                "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
                Family::Alephium
            ),
            Verdict::Mismatch { .. }
        ));
    }

    /// v1 pkh addresses. The first three are recipients in the reference wallet's own tests
    /// (`zorp-corp/nockchain@ed1edfcc` `crates/apps/nockchain-wallet/src/tests.rs`). The derivation
    /// side is `forager-wallet`'s `families/nock.rs` and `nock/`.
    /// The last four are the master addresses the official `nockchain-wallet` printed for four BIP39
    /// test phrases (`import-keys --seedphrase --version 1`, then `list-master-addresses`); the
    /// phrases are in `forager-wallet`'s `nock/kat/wallet_vectors.txt`.
    const NOCK_RECIPIENTS: [&str; 7] = [
        "9yPePjfWAdUnzaQKyxcRXKRa5PpUzKKEwtpECBZsUYt9Jd7egSDEWoV",
        "9phXGACnW4238oqgvn2gpwaUjG3RAqcxq2Ash2vaKp8KjzSd3MQ56Jt",
        "DKrgXqE8bXR1uBZ3t4vU13m2KquGCDbnn1PeoPL7dxSHTucGPFDPt53",
        "6Z8NX65NrofLJw7R3LvJ3kVSUs2V5EU3eXrA3H38ezcAmSJW11DChyL",
        "6LHZokNDAyYonPt6ZDqLPtXAEHseDZn476UHTeFXgcTT6YVSpytysjz",
        "Aw9GoydrG1qViU6H6A1bB1FJu2HpKWnLoSQtyZFrLhydcxqJFCHYhaD",
        "8cAGfjfks3doZZ9gz4YR7tsXna6AvJrGEZw6sAf5FS81rk9P8fZjCFC",
    ];

    #[test]
    fn detects_nock() {
        for a in NOCK_RECIPIENTS {
            assert_eq!(detect_family(a), Some(Family::Nock), "{a}");
            assert_eq!(check(a, Family::Nock), Verdict::Ok, "{a}");
        }
        assert_eq!(
            detect_family(&format!(
                "  {}
",
                NOCK_RECIPIENTS[0]
            )),
            Some(Family::Nock)
        );
    }

    /// There is no checksum, so what can fail is the range and the shape. Detection claims only
    /// the 54 and 55 character form; a corrupted address of another family must not become Nock.
    #[test]
    fn nock_detection_is_narrow_but_the_pool_rule_is_honoured_by_check() {
        // Above p^5: 55 characters of the highest digit.
        assert_eq!(detect_family(&"z".repeat(55)), None);
        assert_eq!(check(&"z".repeat(55), Family::Nock), Verdict::Unrecognized);
        // 56 characters, 39 characters, and a character outside the alphabet.
        assert_eq!(detect_family(&"2".repeat(56)), None);
        assert_eq!(check(&"2".repeat(39), Family::Nock), Verdict::Unrecognized);
        let zero = format!("{}0", NOCK_RECIPIENTS[0].trim_end_matches('V'));
        assert_eq!(detect_family(&zero), None);
        // A short, in-range string: the pool would accept it, detection does not claim it.
        let short = "2".repeat(45);
        assert_eq!(detect_family(&short), None);
        assert_eq!(check(&short, Family::Nock), Verdict::Ok);
        // The Ergo address of the Ergo tests, one character short, stays unclassified.
        let ergo = &ERGO_MAINNET[..ERGO_MAINNET.len() - 1];
        assert_ne!(detect_family(ergo), Some(Family::Nock));
    }

    #[test]
    fn nock_is_compatible_only_with_itself_and_a_checksummed_address_wins() {
        assert!(matches!(
            check(NOCK_RECIPIENTS[0], Family::Taproot),
            Verdict::Mismatch {
                detected: Family::Nock,
                expected: Family::Taproot
            }
        ));
        // An address another family's checksum accepts is never answered as Nock, even when a
        // pool expects Nock: that is a real misconfiguration worth the warning.
        assert!(matches!(
            check("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", Family::Nock),
            Verdict::Mismatch {
                detected: Family::Ethereum,
                ..
            }
        ));
    }

    /// The four known-answer vectors of the generator (`forager-wallet` `families/xelis.rs`), each
    /// as `(compressed public key, mainnet address, testnet address)`. They were produced by
    /// running `xelis-project/xelis-blockchain@db59b5c2`'s own key and address code.
    const XELIS_VECTORS: [(&str, &str, &str); 4] = [
        (
            "8c9240b456a9e6dc65c377a1048d745f94a08cdb7f44cbcd7b46f34048871134",
            "xel:3jfypdzk48ndcewrw7ssfrt5t722prxm0azvhntmgme5qjy8zy6qqckgjqg",
            "xet:3jfypdzk48ndcewrw7ssfrt5t722prxm0azvhntmgme5qjy8zy6qqq9zzvk",
        ),
        (
            "f05bc1df2831717c2992d85b57e0cf3d123fd6c254257de5f784be369747b249",
            "xel:7pdurhegx9chc2vjmpd40cx085frl4kz2sjhme0hsjlrd968kfysq434xga",
            "xet:7pdurhegx9chc2vjmpd40cx085frl4kz2sjhme0hsjlrd968kfysqdzlkyr",
        ),
        (
            "1685f8ba5b0c7265ef6f4d75f6a95429b3672383fa4fee7b0878b0b182243249",
            "xel:z6zl3wjmp3extmm0f46ld2259xekwgurlf87u7cg0zctrq3yxfysq4mrs2l",
            "xet:z6zl3wjmp3extmm0f46ld2259xekwgurlf87u7cg0zctrq3yxfysqdgfqxp",
        ),
        (
            "d09cf6c9043985e91e7616759aa8f5401cab18f0ee03f54457b5a8277e8b5b31",
            "xel:6zw0djgy8xz7j8nkze6e4284gqw2kx8sacpl23zhkk5zwl5ttvcsq4kpcqz",
            "xet:6zw0djgy8xz7j8nkze6e4284gqw2kx8sacpl23zhkk5zwl5ttvcsqd9tgvu",
        ),
    ];

    /// The `key ‖ type` payload of a Xelis address for a hex key.
    fn xelis_payload(key_hex: &str, tag: u8, data: &[u8]) -> Vec<u8> {
        let mut p = crate::hexbytes::decode(key_hex).unwrap();
        p.push(tag);
        p.extend_from_slice(data);
        p
    }

    #[test]
    fn detects_xelis_and_decodes_the_published_payload() {
        for (key, main, test) in XELIS_VECTORS {
            for (a, hrp) in [(main, XELIS_HRP), (test, XELIS_HRP_TESTNET)] {
                assert_eq!(a.len(), 63, "{a}");
                assert_eq!(detect_family(a), Some(Family::Xelis), "{a}");
                assert_eq!(check(a, Family::Xelis), Verdict::Ok, "{a}");
                let (h, variant, payload) = bech32::decode_with_separator(a, ':').unwrap();
                assert_eq!(h, hrp);
                assert_eq!(variant, bech32::Variant::Bech32);
                assert_eq!(payload, xelis_payload(key, 0, &[]));
                // The encoder is the exact inverse.
                assert_eq!(
                    bech32::encode_bech32_bytes_with_separator(hrp, ':', &payload),
                    a
                );
            }
        }
    }

    /// No single-character substitution of a Xelis address is answered as Xelis, and neither is a
    /// truncated one, an uppercase one, or one under a foreign HRP, separator or checksum constant.
    #[test]
    fn a_malformed_xelis_address_is_not_confidently_classified() {
        let (key, a, _) = XELIS_VECTORS[0];
        for pos in 0..a.len() {
            let mut bad = a.as_bytes().to_vec();
            bad[pos] = if bad[pos] == b'q' { b'p' } else { b'q' };
            let bad = String::from_utf8(bad).unwrap();
            assert_ne!(detect_family(&bad), Some(Family::Xelis), "{bad}");
        }
        assert_ne!(detect_family(&a[..a.len() - 1]), Some(Family::Xelis));
        assert_ne!(detect_family(&a.to_ascii_uppercase()), Some(Family::Xelis));
        let payload = xelis_payload(key, 0, &[]);
        for foreign in [
            bech32::encode_bech32_bytes_with_separator("xelis", ':', &payload),
            bech32::encode_bech32_bytes_with_separator("xel", '1', &payload),
            bech32::encode_bech32m_bytes("xel", &payload).replacen('1', ":", 1),
        ] {
            assert_eq!(detect_family(&foreign), None, "{foreign}");
        }
    }

    /// The type tag after the key: `0x00` must end the payload, `0x01` must be followed by data,
    /// and any other tag, or a payload too short to carry one, is not a Xelis address.
    #[test]
    fn xelis_type_tag_rules() {
        let (key, _, _) = XELIS_VECTORS[1];
        let enc = |p: &[u8]| bech32::encode_bech32_bytes_with_separator("xel", ':', p);
        assert_eq!(
            detect_family(&enc(&xelis_payload(key, 1, &[0x00, 0x05]))),
            Some(Family::Xelis)
        );
        for p in [
            xelis_payload(key, 1, &[]),
            xelis_payload(key, 0, &[0x00]),
            xelis_payload(key, 2, &[]),
            crate::hexbytes::decode(key).unwrap(),
        ] {
            assert_eq!(detect_family(&enc(&p)), None, "{}", enc(&p));
        }
    }

    #[test]
    fn xelis_is_compatible_only_with_itself() {
        assert!(matches!(
            check(XELIS_VECTORS[0].1, Family::KaspaAddr),
            Verdict::Mismatch {
                detected: Family::Xelis,
                expected: Family::KaspaAddr
            }
        ));
    }

    /// NEB addresses captured from the official `neb-wallet` v1.0.9 (seeds 0, 1, RFC 8032 test 1,
    /// RFC 8032 test 2, all-0xff). The derivation side is `forager-wallet`'s `families/neb.rs`.
    const NEB_VECTORS: [&str; 5] = [
        "neb128cnvkkajp7rmjh2mrawjr872kgzvwpysdmmfhgak5qmz92543rqcacfxq",
        "neb1g3rypcwrwt03u08kc2cup882mmtajz6tplecreyqtnytf68fdcys8lt0jw",
        "neb1dscsgyng73ckp8re7hedhnpcujj2kt6dg9ssnf8qnl84plg0qp3qltgsvu",
        "neb1zqn7qddjdds9m3k5k7xs0hpfvc8ucdyckkv29etufe43kee6r62su4aap5",
        "neb1sraf6hdwkxsr6z9juqmx3zzkfl5gzzypguyl3kwqt59eq6fc4e3sypfqm9",
    ];

    #[test]
    fn detects_neb() {
        for a in NEB_VECTORS {
            assert_eq!(a.len(), 62);
            assert_eq!(detect_family(a), Some(Family::Neb), "{a}");
            assert_eq!(check(a, Family::Neb), Verdict::Ok, "{a}");
            assert_eq!(
                detect_family(&a.to_ascii_uppercase()),
                Some(Family::Neb),
                "{a}"
            );
        }
    }

    #[test]
    fn a_malformed_neb_address_is_not_confidently_classified() {
        let a = NEB_VECTORS[2];
        let (_, _, payload) = bech32::decode(a).unwrap();
        assert_eq!(payload.len(), NEB_ADDRESS_LEN);

        // Mixed case.
        let mut mixed = a.to_string();
        mixed.replace_range(5..6, "S");
        assert_eq!(detect_family(&mixed), None);

        // One character changed: the checksum fails.
        let mut corrupted = a.to_string();
        corrupted.replace_range(61..62, "p");
        assert_ne!(detect_family(&corrupted), Some(Family::Neb));

        // The same 32 bytes under the bech32 (non-m) checksum.
        let non_m = bech32::encode_bech32_bytes_with_separator(NEB_HRP, '1', &payload);
        assert_eq!(
            bech32::verify(&non_m).map(|v| v.1),
            Some(bech32::Variant::Bech32)
        );
        assert_ne!(detect_family(&non_m), Some(Family::Neb));

        // The right payload under another HRP.
        let wrong_hrp = bech32::encode_bech32m_bytes("nec", &payload);
        assert!(bech32::verify(&wrong_hrp).is_some());
        assert_ne!(detect_family(&wrong_hrp), Some(Family::Neb));

        // One byte short and one byte long.
        for len in [NEB_ADDRESS_LEN - 1, NEB_ADDRESS_LEN + 1] {
            let mut p = payload.clone();
            p.resize(len, 0);
            let s = bech32::encode_bech32m_bytes(NEB_HRP, &p);
            assert_ne!(detect_family(&s), Some(Family::Neb), "{len} bytes: {s}");
        }

        // A witness version in front of the same 32 bytes.
        let segwit_shaped = bech32::encode(NEB_HRP, 1, &payload);
        assert_ne!(detect_family(&segwit_shaped), Some(Family::Neb));
    }

    /// A NEB address is a hash of a public key under its own HRP, so other families neither claim
    /// it nor are claimed by it.
    #[test]
    fn neb_is_compatible_only_with_itself() {
        assert!(matches!(
            check(NEB_VECTORS[0], Family::Taproot),
            Verdict::Mismatch {
                detected: Family::Neb,
                expected: Family::Taproot
            }
        ));
        for other in [
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            NOID_FUND,
            XELIS_VECTORS[0].1,
        ] {
            assert_ne!(detect_family(other), Some(Family::Neb), "{other}");
            assert!(
                matches!(check(other, Family::Neb), Verdict::Mismatch { .. }),
                "{other}"
            );
        }
    }

    /// The two official vectors of `forager-wallet`'s `families/tari.rs`, each as
    /// `(view key, spend key, one-sided address, default address)`. Produced by running
    /// `tari-project/tari@ae2296bc`'s `TariAddress::new_dual_address(..).to_base58()`. The second
    /// vector's keys are those of the fixed seed whose words that code also decoded.
    const TARI_VECTORS: [(&str, &str, &str, &str); 2] = [
        (
            "5864bb035381e44bf84e2ca9b004bf13f31f847c09825af1328e56a95c9c142c",
            "d441523e3d598f33a69ea0c5731de1b87f05736aa2787fa30e608a3019b6a246",
            "128oRQaWVvBxWLKB7VvU9XzWwP7C5rMptNa3HxT2L8GMRgeKMnGJdt1w5geMC6oDqmL7JgJmTtTqz8hGoVSXpEsAzVp",
            "148oRQaWVvBxWLKB7VvU9XzWwP7C5rMptNa3HxT2L8GMRgeKMnGJdt1w5geMC6oDqmL7JgJmTtTqz8hGoVSXpEsAzVR",
        ),
        (
            "90f9e4b6396c6c3cda3e3e04c5ffea05d4ba8cdbdcfe374544320b1ee67b2720",
            "f888220b123e51a7481db103380ee2c6e03d7c97598dd68c08df44075f6ce575",
            "12Do2V8XgiphRqp4461rUuuEDLetmW6aYuRsofejJF3ynJW9oCngb6RPE6q6iKyCjittwtfEi8SRT9JvJCBrmTTUXmR",
            "14Do2V8XgiphRqp4461rUuuEDLetmW6aYuRsofejJF3ynJW9oCngb6RPE6q6iKyCjittwtfEi8SRT9JvJCBrmTTUXm8",
        ),
    ];

    fn key32(h: &str) -> [u8; 32] {
        crate::hexbytes::decode_n::<32>(h).unwrap()
    }

    /// Both forms encode exactly as the reference does, decode back to the same bytes, and are
    /// detected; the official hex of the fixed seed's one-sided address pins the byte layout.
    #[test]
    fn tari_official_addresses_encode_decode_and_detect() {
        for (view, spend, one_sided, default) in TARI_VECTORS {
            for (features, a) in [(1u8, one_sided), (3u8, default)] {
                let bytes = tari::dual_bytes(0x00, features, &key32(view), &key32(spend));
                assert_eq!(tari::encode(&bytes), a);
                assert_eq!(tari::decode(a).unwrap(), bytes.to_vec());
                assert_eq!(detect_family(a), Some(Family::Tari), "{a}");
                assert_eq!(check(a, Family::Tari), Verdict::Ok);
            }
        }
        let bytes = tari::decode(TARI_VECTORS[1].2).unwrap();
        assert_eq!(
            crate::hexbytes::encode(&bytes),
            "000190f9e4b6396c6c3cda3e3e04c5ffea05d4ba8cdbdcfe374544320b1ee67b2720f888220b123e51a7\
             481db103380ee2c6e03d7c97598dd68c08df44075f6ce575e0"
        );
    }

    /// Network, features, payment-id and checksum rules. Every one of these strings carries a
    /// valid DammSum, so only the rule under test can refuse it.
    #[test]
    fn tari_layout_rules() {
        let (view, spend, _, _) = TARI_VECTORS[0];
        let (view, spend) = (key32(view), key32(spend));
        let enc = |network: u8, features: u8, payment_id: &[u8]| {
            let mut b = tari::dual_bytes(network, features, &view, &spend)[..66].to_vec();
            b.extend_from_slice(payment_id);
            b.push(tari::dammsum(&b));
            tari::encode(&b)
        };
        // Every combination of known flags is a Tari address; the empty set too, as the reference
        // parser accepts it.
        for features in 0..=7u8 {
            let payment_id: &[u8] = if features & 4 != 0 { &[1, 2, 3] } else { &[] };
            let a = enc(0x00, features, payment_id);
            assert_eq!(detect_family(&a), Some(Family::Tari), "{features}: {a}");
        }
        // An unknown flag, a payment id without its flag, and a non-mainnet network are not.
        assert_eq!(detect_family(&enc(0x00, 0x08 | 1, &[])), None);
        assert_ne!(detect_family(&enc(0x00, 1, &[9])), Some(Family::Tari));
        for network in [0x01, 0x02, 0x10, 0x24, 0x26] {
            assert_ne!(detect_family(&enc(network, 1, &[])), Some(Family::Tari));
        }
        // Base58 of the whole byte string (no three-part split) is not a Tari address.
        let whole = base58::encode(&tari::dual_bytes(0x00, 1, &view, &spend));
        assert_ne!(detect_family(&whole), Some(Family::Tari));
    }

    /// Single-character corruptions of the official addresses. The network and features
    /// characters, and the last character, are always caught; a substitution elsewhere changes
    /// several bytes and slips past the one-byte DammSum about once in 256, so the sweep asserts
    /// that no more than a handful of those survive.
    #[test]
    fn a_corrupted_tari_address_is_almost_always_refused() {
        let mut survived = 0;
        let mut tried = 0;
        for (_, _, one_sided, default) in TARI_VECTORS {
            for a in [one_sided, default] {
                for pos in 0..a.len() {
                    for c in *b"qpZ9" {
                        let mut bad = a.as_bytes().to_vec();
                        if bad[pos] == c {
                            continue;
                        }
                        bad[pos] = c;
                        let bad = String::from_utf8(bad).unwrap();
                        tried += 1;
                        if detect_family(&bad) == Some(Family::Tari) {
                            assert!(pos >= 2, "{bad}");
                            survived += 1;
                        }
                    }
                }
            }
        }
        assert!(
            survived * 64 < tried,
            "{survived} of {tried} corruptions survived"
        );
        assert_ne!(detect_family(&TARI_VECTORS[0].2[..90]), Some(Family::Tari));
    }

    #[test]
    fn tari_is_compatible_only_with_itself() {
        assert!(matches!(
            check(TARI_VECTORS[0].2, Family::CryptoNote),
            Verdict::Mismatch {
                detected: Family::Tari,
                expected: Family::CryptoNote
            }
        ));
    }

    /// Groestlcoin's two forms, from the `groestlcoinjs-lib` fixtures for private key 1 and
    /// `2bfe58ab…f69a3e` (`test/fixtures/address.json`, `p2wpkh.json`): the bech32 form is SegWit
    /// v0 under HRP `grs`, the base58 form is P2PKH under the Groestl checksum. A testnet base58
    /// address (version 111) is P2PKH too. Every single-character substitution of the base58 form
    /// fails both checksums, so none is answered P2PKH.
    #[test]
    fn detects_groestlcoin_both_forms() {
        for a in [
            "grs1qw508d6qejxtdg4y5r3zarvary0c5xw7k3k4sj5",
            "grs1qu89g059an9axesxp23ke8narm5g0t9vxd5uetv",
        ] {
            assert_eq!(detect_family(a), Some(Family::SegwitV0), "{a}");
        }
        for a in [
            "Ffqz14cyvZYJavD76t6oHNDJnGiWcZMVxR",
            "Fqkb79441DFz6Tj95CkATJP9qYAwPic4Ps",
            "mrCDrCybB6J1vRfbwM5hemdJz73FuCDVWf",
        ] {
            assert_eq!(detect_family(a), Some(Family::P2pkh), "{a}");
            assert_eq!(check(a, Family::SegwitV0), Verdict::Ok, "{a}");
        }
        let a = "Ffqz14cyvZYJavD76t6oHNDJnGiWcZMVxR";
        for pos in 0..a.len() {
            let mut bad = a.as_bytes().to_vec();
            bad[pos] = if bad[pos] == b'2' { b'3' } else { b'2' };
            let bad = String::from_utf8(bad).unwrap();
            assert_ne!(detect_family(&bad), Some(Family::P2pkh), "{bad}");
        }
        // The Bitcoin-checksummed spelling of the same `36 ‖ hash160` is not a Groestlcoin address
        // and no modelled row carries version 36, so it is not P2PKH either.
        let hash160 = crate::hexbytes::decode("751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        let mut payload = vec![GROESTLCOIN_P2PKH_VERSION];
        payload.extend_from_slice(&hash160);
        assert_eq!(detect_family(&base58::encode_check(&payload)), None);
    }

    /// Zano addresses: the C++ unit-test keys' normal and auditable addresses, the
    /// `zano-utils-js` vector, and the generated-seed vector of `forager-wallet`'s `families/zano.rs`.
    const ZANO_ADDRESSES: [&str; 4] = [
        "ZxDachPpH6Wc6PU36Se55dPEWd2SjkZQaNRrbCZJQihw2M5YYfeSsogUncHPCHDkG3XYGviMCXoWrNqvUz6QUJyw13Gemoa6u",
        "aZxbFpPZMLTM3QBvFLgNXu4S4cFnru9Lz3bNg6oxtXxyL5FNavPBvpGcQG4UgDHaw4XE9PAJFDikCdiXMCPU3QUvc8SGZQwdbWo",
        "ZxDFpn4k7xVYyc9VZ3LphrJbkpc46xfREace5bme1aXiMzKPAHA8jsTWcHSXhv9AdodSaoGXK9Mg7bk3ec4FkQrj357fZPWZX",
        "ZxCrb7RQme5crtLnBWbd1SDCxFWaqSeMVVrVDaQanwdPBuUcWX2mWdKRR2NS7Smi6yZ2pWhgrjcLpPvxFoEGEUq71g1X7RwaP",
    ];

    #[test]
    fn detects_zano_normal_and_auditable() {
        for a in ZANO_ADDRESSES {
            assert_eq!(detect_family(a), Some(Family::Zano), "{a}");
            assert_eq!(check(a, Family::Zano), Verdict::Ok);
            assert!(matches!(
                check(a, Family::CryptoNote),
                Verdict::Mismatch {
                    detected: Family::Zano,
                    ..
                }
            ));
        }
        assert_eq!(ZANO_ADDRESSES[0].len(), 97);
        assert_eq!(ZANO_ADDRESSES[1].len(), 99);
    }

    #[test]
    fn a_corrupted_zano_address_is_not_zano() {
        for a in ZANO_ADDRESSES {
            for pos in 0..a.len() {
                let mut bad = a.as_bytes().to_vec();
                bad[pos] = if bad[pos] == b'2' { b'3' } else { b'2' };
                let bad = String::from_utf8(bad).unwrap();
                assert_ne!(detect_family(&bad), Some(Family::Zano), "{bad}");
            }
        }
        // The normal prefix with a flags byte, and the auditable prefix without one, are not
        // addresses the wallet prints.
        let keys = [7u8; 64];
        for (prefix, flags) in [
            (ZANO_ADDRESS_PREFIX, Some(0x01u8)),
            (ZANO_AUDITABLE_ADDRESS_PREFIX, None),
            (ZANO_AUDITABLE_ADDRESS_PREFIX, Some(0x00)),
        ] {
            let mut body = Vec::new();
            cryptonote::write_varint(prefix, &mut body);
            body.extend_from_slice(&keys);
            body.extend(flags);
            let ck = crate::hash::keccak256(&body);
            body.extend_from_slice(&ck[..4]);
            assert_eq!(detect_family(&cryptonote::encode(&body)), None);
        }
    }

    /// Mainnet `Ds` pay-to-pubkey-hash addresses published in `decred/dcrd`
    /// `txscript/stdaddr/address_test.go`. The derivation side is `forager-wallet`'s
    /// `families/decred.rs`.
    const DECRED_STDADDR: [&str; 2] = [
        "DsUZxxoHJSty8DCfwfartwTYbuhmVct7tJu",
        "DsU7xcg53nxaKLLcAUSKyRndjG78Z2VZnX9",
    ];

    #[test]
    fn detects_decred() {
        for a in DECRED_STDADDR {
            assert_eq!(detect_family(a), Some(Family::Decred), "{a}");
            assert_eq!(check(a, Family::Decred), Verdict::Ok, "{a}");
        }
    }

    /// The checksum is double BLAKE-256 and the version is `0x073f`, and both are verified: a
    /// corrupted paste, the testnet `Ts` address of the same file, and an address whose checksum
    /// was computed with Bitcoin's SHA-256 must not come back as a confident Decred.
    #[test]
    fn a_corrupted_or_foreign_decred_address_is_not_classified_as_decred() {
        // Every single-character change breaks the checksum (the dcrd file's own bad-checksum and
        // invalid-character cases are among them).
        for a in DECRED_STDADDR {
            for pos in 0..a.len() {
                let mut bad = a.as_bytes().to_vec();
                bad[pos] = if bad[pos] == b'A' { b'B' } else { b'A' };
                let bad = String::from_utf8(bad).unwrap();
                assert_ne!(detect_family(&bad), Some(Family::Decred), "{bad}");
            }
        }
        // Mistyped with a character outside the base58 alphabet (`l`), from the dcrd test file.
        assert_eq!(detect_family("DsUZxxoHlSty8DCfwfartwTYbuhmVct7tJu"), None);
        // Testnet `Ts` (valid for Decred testnet, not a mainnet payout).
        assert_ne!(
            detect_family("Tso2MVTUeVrjHTBFedFhiyM7yVTbieqp91h"),
            Some(Family::Decred)
        );
        assert_eq!(
            check("Tso2MVTUeVrjHTBFedFhiyM7yVTbieqp91h", Family::Decred),
            Verdict::Unrecognized
        );
        // The Decred payload under a SHA-256 checksum: right version, wrong hash.
        let mut payload = vec![0x07u8, 0x3f];
        payload.extend_from_slice(&[0x11; 20]);
        let sha_checked = base58::encode_check(&payload);
        assert_ne!(detect_family(&sha_checked), Some(Family::Decred));
        // The right checksum under the wrong version (`De…`, Ed25519) is a different script type.
        let mut ed = vec![0x07u8, 0x1f];
        ed.extend_from_slice(&[0x11; 20]);
        assert_ne!(
            detect_family(&base58::encode_check_blake256(&ed)),
            Some(Family::Decred)
        );
        // A Bitcoin address is a mismatch against a Decred expectation, not an unknown.
        assert!(matches!(
            check("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", Family::Decred),
            Verdict::Mismatch {
                detected: Family::P2pkh,
                expected: Family::Decred
            }
        ));
    }

    /// Nexa pay-to-public-key-template addresses published in `nexa/libnexa-ts@5cbf6a3f` and in
    /// the `nexa/nexa` repository's own example. The derivation side is `forager-wallet`'s
    /// `families/nexa.rs`.
    const NEXA_VECTORS: [&str; 3] = [
        "nexa:nqtsq5g5ka5ta9v3ad0a844zs2yd2n4ckq760lc4eyl9mrq2",
        "nexa:nqtsq5g5wpr5aht6qggegag50s7uhrypc23yhp52cmdsspct",
        "nexa:nqtsq5g5afx6leupc52th7k3gf9vc3dxl6zfev63wp0y86n9",
    ];

    /// A mainnet Nexa script-vault address (type byte `0x98`, a 48-byte template script) read from
    /// explorer.nexa.org on 2026-12-05. Its checksum is valid, and it is not a payout key.
    const NEXA_VAULT: &str =
        "nexa:nqcqq9zxrtf9pqwtqyvaqdpctlc4fjxn444a6as5jfjqn094js6h54jck4fju3dg7en65pa0q0gxuysqh63pc2mz";

    #[test]
    fn detects_nexa() {
        for a in NEXA_VECTORS {
            assert_eq!(detect_family(a), Some(Family::Nexa), "{a}");
            assert_eq!(check(a, Family::Nexa), Verdict::Ok, "{a}");
            assert_eq!(a.len(), 53);
        }
    }

    #[test]
    fn a_corrupted_or_other_nexa_address_is_not_classified_as_a_key_address() {
        // The vault address has a valid checksum under the `nexa` prefix but is another script
        // type, so it is not claimed as a single-key address.
        assert!(crate::codec::cashaddr::decode(NEXA_VAULT).is_some());
        assert_ne!(detect_family(NEXA_VAULT), Some(Family::Nexa));
        // One changed character fails the checksum.
        let a = NEXA_VECTORS[0];
        for pos in "nexa:".len()..a.len() {
            let mut bad = a.as_bytes().to_vec();
            bad[pos] = if bad[pos] == b'q' { b'p' } else { b'q' };
            let bad = String::from_utf8(bad).unwrap();
            assert_ne!(detect_family(&bad), Some(Family::Nexa), "{bad}");
        }
        // The same payload under a Kaspa prefix is not Nexa.
        let d = crate::codec::cashaddr::decode(a).unwrap();
        let kaspa = crate::codec::cashaddr::encode("kaspa", d.version, &d.payload);
        assert_ne!(detect_family(&kaspa), Some(Family::Nexa));
    }

    /// Proxima holder-id addresses: the pair published in the reference repository's tutorial, and
    /// a second one from its notes. The derivation side is `forager-wallet`'s `families/proxima.rs`.
    const PROXIMA_VECTORS: [&str; 2] = [
        "a/fb03128a43df116e1dcb372e436171f4c61c12ee54f0fd4d0652e56cf9323aa2",
        "a/ee95436cf419d68be04170c543532f4ae04fc9692edf23dbb1be900328d67246",
    ];

    #[test]
    fn detects_proxima() {
        for a in PROXIMA_VECTORS {
            assert_eq!(a.len(), 66);
            assert_eq!(detect_family(a), Some(Family::Proxima), "{a}");
            assert_eq!(check(a, Family::Proxima), Verdict::Ok, "{a}");
        }
    }

    #[test]
    fn a_malformed_proxima_address_is_not_classified() {
        let a = PROXIMA_VECTORS[0];
        // Uppercase hex, one short, one long, another spelling of the same bytes, a non-hex digit.
        assert_ne!(
            detect_family(&a.to_ascii_uppercase()),
            Some(Family::Proxima)
        );
        assert_ne!(detect_family(&a[..65]), Some(Family::Proxima));
        assert_ne!(detect_family(&format!("{a}0")), Some(Family::Proxima));
        assert_ne!(
            detect_family(&format!("sigLock/{}", &a[2..])),
            Some(Family::Proxima)
        );
        assert_ne!(
            detect_family(&format!("a/{}g", &a[2..65])),
            Some(Family::Proxima)
        );
    }

    /// The Snap Coin dev wallet's address, printed in the reference README, and the address of
    /// RFC 8032 test 1's public key. The derivation side is `forager-wallet`'s `families/snap.rs`.
    const SNAP_VECTORS: [&str; 2] = [
        "5wpj4mklmxjrvus1ct3b3idvrvfymjq255ne7jm0tspavqrfyz",
        "5d88demtfm201uzjdadndjrxhc1rc3tgwwfffz91m9nt7oxyje",
    ];

    #[test]
    fn detects_snap() {
        for a in SNAP_VECTORS {
            assert!(SNAP_ADDRESS_LENS.contains(&a.len()), "{a}");
            assert_eq!(detect_family(a), Some(Family::Snap), "{a}");
            assert_eq!(check(a, Family::Snap), Verdict::Ok, "{a}");
        }
    }

    #[test]
    fn a_wrongly_shaped_snap_address_is_not_classified() {
        let a = SNAP_VECTORS[0];
        assert_ne!(detect_family(&a.to_ascii_uppercase()), Some(Family::Snap));
        assert_ne!(detect_family(&a[..48]), Some(Family::Snap));
        assert_ne!(detect_family(&format!("{a}0")), Some(Family::Snap));
        assert_ne!(detect_family(&a.replace('5', "-")), Some(Family::Snap));
        // 50 characters at or above 2^256 do not fit 32 bytes.
        assert_ne!(
            detect_family("6dp5qcb22im238nr3wvp0ic7q99w035jmy2iw7i6n43d37jtog"),
            Some(Family::Snap)
        );
        assert_ne!(
            detect_family("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"),
            Some(Family::Snap)
        );
    }

    /// Iron Fish addresses from the `json.test.ts` key fixtures of the reference repository. The
    /// derivation side is `forager-wallet`'s `families/ironfish.rs`.
    const IRONFISH_VECTORS: [&str; 2] = [
        "471325ab136b883fe3dacff0f288153a9669dd4bae3d73b6578b33722a3bd22c",
        "c121b2b9c39a6613ea04c960a8a4b942ebf8ad366df853c5b97f3cc09c51b502",
    ];

    #[test]
    fn detects_ironfish() {
        for a in IRONFISH_VECTORS {
            assert_eq!(detect_family(a), Some(Family::IronFish), "{a}");
            assert_eq!(check(a, Family::IronFish), Verdict::Ok, "{a}");
        }
    }

    #[test]
    fn a_wrongly_shaped_ironfish_address_is_not_classified() {
        let a = IRONFISH_VECTORS[0];
        assert_ne!(
            detect_family(&a.to_ascii_uppercase()),
            Some(Family::IronFish)
        );
        assert_ne!(detect_family(&a[..62]), Some(Family::IronFish));
        assert_ne!(detect_family(&format!("{a}0")), Some(Family::IronFish));
        assert_ne!(
            detect_family(&format!("{}g", &a[..63])),
            Some(Family::IronFish)
        );
    }

    /// A Core address: the `go-core` test key's, which `forager-wallet`'s `families/core.rs` derives
    /// from the key.
    const CORE_VECTOR: &str = "cb82a5fd22b9bee8b8ab877c86e0a2c21765e1d5bfc5";

    #[test]
    fn detects_core() {
        assert_eq!(detect_family(CORE_VECTOR), Some(Family::Core));
        assert_eq!(check(CORE_VECTOR, Family::Core), Verdict::Ok);
    }

    #[test]
    fn a_core_address_with_a_wrong_checksum_is_not_classified() {
        assert_ne!(
            detect_family(&CORE_VECTOR.replace("cb82", "cb83")),
            Some(Family::Core)
        );
        assert_ne!(detect_family(&CORE_VECTOR[..43]), Some(Family::Core));
    }

    /// A Midstate address: the official wallet's MSS address of a throwaway seed (tree height 3),
    /// which `forager-wallet`'s `families/midstate.rs` derives from the seed.
    const MIDSTATE_VECTOR: &str =
        "0f2b5822f1368fd98c2fe27c8d7d9dba34ddeaea4f58d3ca07587b92333e99a1fc59f5d4";

    #[test]
    fn detects_midstate() {
        assert_eq!(detect_family(MIDSTATE_VECTOR), Some(Family::Midstate));
        assert_eq!(check(MIDSTATE_VECTOR, Family::Midstate), Verdict::Ok);
    }

    #[test]
    fn a_midstate_address_with_a_wrong_checksum_or_shape_is_not_classified() {
        let flipped = MIDSTATE_VECTOR.replacen("0f2b", "1f2b", 1);
        assert_ne!(detect_family(&flipped), Some(Family::Midstate));
        assert_ne!(
            detect_family(&MIDSTATE_VECTOR[..71]),
            Some(Family::Midstate)
        );
        assert_ne!(
            detect_family(&MIDSTATE_VECTOR[..64]),
            Some(Family::Midstate)
        );
        assert_ne!(
            detect_family(&MIDSTATE_VECTOR.to_ascii_uppercase()),
            Some(Family::Midstate)
        );
    }
}

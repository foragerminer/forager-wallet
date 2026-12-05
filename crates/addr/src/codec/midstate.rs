//! Midstate (MDS) address: 32 bytes and a four-byte checksum, as 72 lowercase hex characters.
//!
//! The 32 bytes are the BLAKE3 hash of the spending script, which for a payout wallet is a
//! pay-to-public-key script (see `forager-wallet`'s `families/midstate.rs`). The checksum is the
//! first four bytes of the BLAKE3 hash of those 32 bytes, appended and hex-encoded with them. A
//! bare 64-character form without the checksum also exists in the wallet; it is not claimed here,
//! because 64 hex characters carry no check and many families share that shape.
//!
//! Source, facts only: `ciphernom/midstate` at `68514c84` (GPL-3.0), `src/core/types.rs`
//! (`encode_address_with_checksum`). No code was copied; the layout was read and pinned by vectors
//! captured from a container build of the official wallet.

use crate::hash::blake3;

/// Hex characters of the address bytes.
pub const BODY_HEX_LEN: usize = 64;
/// Hex characters of a whole address: the 32 address bytes and the 4 checksum bytes.
pub const ADDRESS_LEN: usize = BODY_HEX_LEN + 8;

/// A 32-byte address as the 72 lowercase hex characters the official wallet prints.
pub fn encode(address: &[u8; 32]) -> String {
    let sum = blake3(address);
    let mut out = String::with_capacity(ADDRESS_LEN);
    for b in address.iter().chain(&sum[..4]) {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Whether `a` is a whole Midstate address: 72 lowercase hex characters whose last 8 are the
/// checksum of the first 64.
pub fn is_valid(a: &str) -> bool {
    if a.len() != ADDRESS_LEN
        || !a
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    let mut body = [0u8; 32];
    for (i, byte) in body.iter_mut().enumerate() {
        match u8::from_str_radix(&a[2 * i..2 * i + 2], 16) {
            Ok(v) => *byte = v,
            Err(_) => return false,
        }
    }
    encode(&body) == a
}

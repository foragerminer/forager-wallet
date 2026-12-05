//! Snap Coin (SNAP) address.
//!
//! A Snap key is an Ed25519 key. Its address is the 32-byte public key read as a big-endian
//! integer and written in lowercase base 36 (`0-9a-z`), with no prefix, no checksum and no leading
//! zeros, so it is 49 or 50 characters for all but about one key in thirty. The private key is
//! written the same way from the 32-byte RFC 8032 seed.
//!
//! A Snap address has **no checksum**: a mistyped address is still well-formed and its funds are
//! lost.
//!
//! Source, facts and vectors only: `snap-coin/snap-coin@b4e68eec` (`MIT OR Apache-2.0`),
//! `src/crypto/keys.rs` (the base-36 encodings) and `src/core/economics.rs` (`DEV_WALLET`, whose
//! address the repository's README also prints).

use num_bigint::BigUint;
use zeroize::Zeroize;

use crate::{curves::ed25519, hexbytes};

/// Lowercase base 36 of a 32-byte big-endian value, with no padding.
fn to_base36(bytes: &[u8; 32]) -> String {
    BigUint::from_bytes_be(bytes).to_str_radix(36)
}

/// The 32 bytes a base-36 string stands for, `None` if it holds a character outside `0-9a-z` or a
/// value of 2^256 or more. An empty string is refused. Leading zero bytes are restored.
pub(crate) fn from_base36(s: &str) -> Option<[u8; 32]> {
    if s.is_empty()
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
    {
        return None;
    }
    let n = BigUint::parse_bytes(s.as_bytes(), 36)?;
    let be = n.to_bytes_be();
    if be.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - be.len()..].copy_from_slice(&be);
    Some(out)
}

/// The address of a public key.
pub(crate) fn address_from_public_key(public_key: &[u8; 32]) -> String {
    to_base36(public_key)
}

/// The address of a 32-byte Ed25519 seed.
pub(crate) fn address(seed: &[u8; 32]) -> String {
    address_from_public_key(&ed25519::public_key_from_seed(seed))
}

/// The private key as Snap writes it: the seed in base 36.
pub(crate) fn private_key_text(seed: &[u8; 32]) -> String {
    to_base36(seed)
}

/// Parse a secret: 64 hex characters, or the base-36 text Snap prints. Whitespace is ignored.
/// A string of exactly 64 characters is read as hex (base 36 of 32 bytes never needs more than 50).
pub(crate) fn parse_secret(input: &str) -> Option<[u8; 32]> {
    let mut compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let out = if compact.len() == 64 {
        hexbytes::decode_n::<32>(&compact)
    } else {
        from_base36(&compact)
    };
    compact.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::{address, address_from_public_key, from_base36, parse_secret, private_key_text};
    use crate::hexbytes::{decode_n, encode as hex};

    /// `DEV_WALLET` of `src/core/economics.rs`: the public-key bytes, and the address the README
    /// prints for it.
    const DEV_WALLET: [u8; 32] = [
        237, 16, 162, 56, 254, 203, 62, 193, 77, 162, 64, 178, 25, 226, 137, 184, 77, 191, 219, 2,
        54, 178, 222, 164, 139, 138, 195, 169, 96, 66, 159, 155,
    ];
    const DEV_ADDRESS: &str = "5wpj4mklmxjrvus1ct3b3idvrvfymjq255ne7jm0tspavqrfyz";

    #[test]
    fn the_published_dev_wallet_key_gives_the_published_address() {
        assert_eq!(address_from_public_key(&DEV_WALLET), DEV_ADDRESS);
        assert_eq!(from_base36(DEV_ADDRESS), Some(DEV_WALLET));
    }

    /// RFC 8032 section 7.1 test 1: the seed's public key is the RFC's, so the path from seed to
    /// address is pinned at both ends.
    #[test]
    fn rfc8032_test_one_seed_gives_its_address() {
        let seed: [u8; 32] =
            decode_n("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap();
        let pk: [u8; 32] =
            decode_n("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
        assert_eq!(address(&seed), address_from_public_key(&pk));
    }

    #[test]
    fn a_secret_parses_as_hex_or_as_base36_text() {
        let seed_hex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let seed: [u8; 32] = decode_n(seed_hex).unwrap();
        assert_eq!(parse_secret(seed_hex), Some(seed));
        assert_eq!(parse_secret(&private_key_text(&seed)), Some(seed));
        // A small seed has no leading zeros in its text, and they come back.
        let mut small = [0u8; 32];
        small[31] = 35;
        assert_eq!(private_key_text(&small), "z");
        assert_eq!(parse_secret("z"), Some(small));
        assert_eq!(hex(&parse_secret("0").unwrap()), "00".repeat(32));
        assert_eq!(parse_secret(""), None);
        assert_eq!(parse_secret("ABC"), None);
        assert_eq!(parse_secret("not base36!"), None);
        // 2^256 does not fit.
        assert_eq!(
            parse_secret("6dp5qcb22im238nr3wvp0ic7q99w035jmy2iw7i6n43d37jtog"),
            None
        );
    }
}

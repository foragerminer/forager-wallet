//! Core Coin (XCB) address.
//!
//! A Core key is an Ed448 key (RFC 8032). The address is `cb`, two ICAN check digits and the last
//! 20 bytes of the FIPS 202 SHA3-256 of the 57-byte public key, written as 44 lowercase hex
//! characters. The checksum arithmetic lives in `forager_addr::codec::core`, where detection reads
//! it too. The secret is the 57-byte Ed448 private key, 114 hex characters.
//!
//! Source, facts and the vector only: `core-coin/go-core` `common/types.go` and
//! `crypto/crypto_test.go`. The repository is under the custom CORE License, so no code was taken,
//! and its own Ed448 package (GPL) was not consulted.

use forager_addr::codec::core::{checksum, PREFIX};
use zeroize::Zeroize;

use crate::{curves::ed448, hash::sha3_256, hexbytes};

/// The address of an Ed448 public key.
pub(crate) fn address_from_public_key(public_key: &[u8; ed448::KEY_LEN]) -> String {
    let account = hexbytes::encode(&sha3_256(public_key)[12..]);
    let sum = checksum(&account).expect("40 lowercase hex characters");
    format!("{PREFIX}{sum:02}{account}")
}

/// The address of a 57-byte Ed448 private key.
pub(crate) fn address(sk: &[u8; ed448::KEY_LEN]) -> String {
    address_from_public_key(&ed448::public_key_from_secret(sk))
}

/// Parse a private key: 114 hex characters, whitespace ignored.
pub(crate) fn parse_secret(input: &str) -> Option<[u8; ed448::KEY_LEN]> {
    let mut compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let out = hexbytes::decode_n::<{ ed448::KEY_LEN }>(&compact);
    compact.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::{address, parse_secret};

    /// `go-core` `crypto/crypto_test.go`: a private key and the address it gives. The public key in
    /// the middle was cross-checked against OpenSSL's Ed448 through Python `cryptography`.
    const SK: &str = "69bb68c3a00a0cd9cbf2cab316476228c758329bbfe0b1759e8634694a9497af\
                      ea05bcbf24e2aa0627eac4240484bb71de646a9296872a3c0e";
    const ADDR: &str = "cb82a5fd22b9bee8b8ab877c86e0a2c21765e1d5bfc5";

    #[test]
    fn the_reference_key_gives_the_reference_address() {
        assert_eq!(address(&parse_secret(SK).unwrap()), ADDR);
    }

    #[test]
    fn a_private_key_parses_as_114_hex_only() {
        assert!(parse_secret(SK).is_some());
        assert_eq!(parse_secret(&SK[..112]), None);
        assert_eq!(parse_secret("not hex"), None);
    }
}

//! Proxima (PROX) holder-id address.
//!
//! A Proxima key is an Ed25519 key. Its address, the "holder id" of a signature lock, is the
//! unkeyed BLAKE2b-256 of `0x00 ‖ public key`, where `0x00` is the signature-type byte of Ed25519.
//! The address is written `a/` followed by the 64 lowercase hex characters of that hash, with no
//! checksum and no network prefix: `a/fb03128a43df116e1dcb372e436171f4c61c12ee54f0fd4d0652e56cf9323aa2`.
//!
//! The secret is the 32-byte RFC 8032 seed. Proxima's own key store writes the 64-byte form,
//! `seed ‖ public key`, as hex, so a 128-hex string is accepted too, and its second half must be
//! the public key of its first.
//!
//! Source, facts and vectors only: `lunfardo314/proxima@5c1817c6` (MIT), `ledger/lock_signature.go`,
//! `ledger/base/tx_signature.go`, `ledger/constraints_serde.go` and the published key and holder id of
//! `kb/archive/shipped/hands_on_proxi_script.md`.

use forager_addr::coins::PROXIMA_PREFIX;
use zeroize::Zeroize;

use crate::{curves::ed25519, hexbytes};

/// The holder id of a public key: `BLAKE2b-256(0x00 ‖ public key)`.
pub(crate) fn holder_id(public_key: &[u8; 32]) -> [u8; 32] {
    let mut input = [0u8; 33];
    input[1..].copy_from_slice(public_key);
    let h = blake2b_simd::Params::new().hash_length(32).hash(&input);
    let mut out = [0u8; 32];
    out.copy_from_slice(h.as_bytes());
    out
}

/// The address of a public key: `a/` and the lowercase hex of its holder id.
pub(crate) fn address_from_public_key(public_key: &[u8; 32]) -> String {
    format!(
        "{PROXIMA_PREFIX}{}",
        hexbytes::encode(&holder_id(public_key))
    )
}

/// The address of a 32-byte Ed25519 seed.
pub(crate) fn address(seed: &[u8; 32]) -> String {
    address_from_public_key(&ed25519::public_key_from_seed(seed))
}

/// Parse a secret: 64 hex characters (the seed), or 128 (the seed and its public key, as the key
/// store writes it). Whitespace is ignored. `None` for another length, a non-hex character, or a
/// 128-hex string whose second half is not the public key of the first.
pub(crate) fn parse_secret(input: &str) -> Option<[u8; 32]> {
    let mut compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let out = match compact.len() {
        64 => hexbytes::decode_n::<32>(&compact),
        128 => hexbytes::decode_n::<64>(&compact).and_then(|b| {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&b[..32]);
            (ed25519::public_key_from_seed(&seed)[..] == b[32..]).then_some(seed)
        }),
        _ => None,
    };
    compact.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::{address, address_from_public_key, holder_id, parse_secret};
    use crate::hexbytes::{decode_n, encode as hex};

    /// `kb/archive/shipped/hands_on_proxi_script.md` of the reference repository prints a public key
    /// and the holder id of its signature lock, so the pair pins the hash and its input layout.
    const PUB: &str = "9bd0e92e418554938bd70d6283aa59bf3cc02a9694079d3a0940c219da2cc7aa";
    const HOLDER: &str = "fb03128a43df116e1dcb372e436171f4c61c12ee54f0fd4d0652e56cf9323aa2";

    #[test]
    fn the_published_public_key_gives_the_published_holder_id() {
        let pk: [u8; 32] = decode_n(PUB).unwrap();
        assert_eq!(hex(&holder_id(&pk)), HOLDER);
        assert_eq!(address_from_public_key(&pk), format!("a/{HOLDER}"));
    }

    /// RFC 8032 section 7.1 test 1: the seed's public key is the RFC's, so the whole path from seed to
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
    fn a_secret_parses_as_a_seed_or_as_the_keystore_form() {
        let seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let pk = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let want: [u8; 32] = decode_n(seed).unwrap();
        assert_eq!(parse_secret(seed), Some(want));
        assert_eq!(parse_secret(&format!("{seed}{pk}")), Some(want));
        // A second half that is not the public key of the first is refused.
        assert_eq!(parse_secret(&format!("{seed}{PUB}")), None);
        assert_eq!(parse_secret(&seed[..62]), None);
        assert_eq!(parse_secret("not hex"), None);
    }
}

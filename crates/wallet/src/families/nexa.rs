//! Nexa pay-to-public-key-template address.
//!
//! Nexa writes a key's output as a script template, `OP_0 OP_1 <20-byte hash>`, where the hash is
//! `HASH160(0x21 ‖ compressed public key)`: the 33-byte key is hashed together with the one-byte
//! push opcode that precedes it in the satisfier script, not bare. The address is the CashAddr
//! encoding (the Kaspa polynomial and prefix expansion, bech32's alphabet) of
//! `0x98 ‖ 0x17 ‖ 0x00 ‖ 0x51 ‖ 0x14 ‖ hash`, under the prefix `nexa`: 25 payload bytes, which
//! fill exactly 40 five-bit characters, so `nexa:nqtsq5g5` opens every address.
//!
//! The private key is a secp256k1 scalar and prints as a WIF under version byte 35
//! (`Base58Check(35 ‖ key ‖ 0x01)`, opening `6`). Only mainnet is modelled.
//!
//! Sources, facts and vectors only: `gitlab.com/nexa/nexa@11bfbf90` (MIT) `src/chainparams.cpp`
//! (`PUBKEY_ADDRESS` 25, `SECRET_KEY` 35, `cashaddrPrefix` `nexa`), `src/cashaddrenc.h`, and the
//! known-answer tests of `libnexa-ts@5cbf6a3f` (MIT).

use forager_addr::{
    codec::cashaddr,
    coins::{NEXA_P2PKT_HEADER, NEXA_PREFIX, NEXA_WIF_VERSION},
};

use crate::{curves::secp256k1, hash, secret};

/// `HASH160(0x21 ‖ pubkey)`, the 20-byte hash inside a Nexa single-key address.
fn key_hash(pubkey: &[u8; 33]) -> [u8; 20] {
    let mut script_push = [0u8; 34];
    script_push[0] = 0x21;
    script_push[1..].copy_from_slice(pubkey);
    hash::hash160(&script_push)
}

/// The Nexa address of a compressed secp256k1 public key.
pub(crate) fn address_from_pubkey(pubkey: &[u8; 33]) -> String {
    let mut payload = Vec::with_capacity(NEXA_P2PKT_HEADER.len() - 1 + 20);
    payload.extend_from_slice(&NEXA_P2PKT_HEADER[1..]);
    payload.extend_from_slice(&key_hash(pubkey));
    cashaddr::encode(NEXA_PREFIX, NEXA_P2PKT_HEADER[0], &payload)
}

/// The Nexa address of a secp256k1 secret.
pub(crate) fn address(d: &secp256k1::Secret) -> String {
    address_from_pubkey(&secp256k1::pubkey_compressed(d))
}

/// The mainnet WIF of a key: `Base58Check(35 ‖ key ‖ 0x01)`.
pub(crate) fn wif(key: &[u8; 32]) -> String {
    secret::wif(key, NEXA_WIF_VERSION, true)
}

#[cfg(test)]
mod tests {
    use super::{address, address_from_pubkey, wif};
    use crate::curves::secp256k1::{pubkey_compressed, secret_from_hex};
    use crate::hexbytes::{decode_n, encode as hex};

    /// `libnexa-ts@5cbf6a3f` `tests/keys/privatekey.test.ts` L400-402: a mainnet WIF and the
    /// address the library derives from it.
    const WIF_A: &str = "6Bsmpv2bukMy3hbFUbBUvv54TjG7SVFuyezv62Nu62voVRGWYghC";
    const ADDR_A: &str = "nexa:nqtsq5g5ka5ta9v3ad0a844zs2yd2n4ckq760lc4eyl9mrq2";

    /// `libnexa-ts@5cbf6a3f` `tests/core/address/address.test.ts` L219: a public key and its
    /// pay-to-public-key-template address.
    const PUB_B: &str = "0285e9737a74c30a873f74df05124f2aa6f53042c2fc0a130d6cbd7d16b944b004";
    const ADDR_B: &str = "nexa:nqtsq5g5wpr5aht6qggegag50s7uhrypc23yhp52cmdsspct";

    #[test]
    fn a_published_public_key_gives_the_published_address() {
        let pk: [u8; 33] = decode_n(PUB_B).unwrap();
        assert_eq!(address_from_pubkey(&pk), ADDR_B);
    }

    #[test]
    fn a_published_wif_gives_the_published_address() {
        let key = crate::secret::from_wif(WIF_A).expect("WIF");
        assert_eq!(address(&secret_from_hex(&hex(&key))), ADDR_A);
        assert_eq!(wif(&key), WIF_A);
    }

    /// Every address is 53 characters opening `nexa:nqtsq5g5`, and the public key it came from is
    /// the compressed one.
    #[test]
    fn the_shape_is_fixed() {
        let d = secret_from_hex("01");
        let a = address(&d);
        assert_eq!(a.len(), 53, "{a}");
        assert!(a.starts_with("nexa:nqtsq5g5"), "{a}");
        assert_eq!(pubkey_compressed(&d).len(), 33);
    }
}

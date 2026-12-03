use forager_addr::coins::{DECRED_P2PKH_VERSION, DECRED_WIF_SIG_ECDSA, DECRED_WIF_VERSION};

use crate::{codec::base58, curves::secp256k1, hash};

/// Decred mainnet pay-to-pubkey-hash address (ECDSA secp256k1):
/// `Base58(0x073f ‖ RIPEMD160(BLAKE256(compressed pubkey)) ‖ BLAKE256(BLAKE256(..))[..4])`.
///
/// Sources, all `decred/dcrd` (ISC, facts only): `chaincfg/mainnetparams.go` for the version
/// bytes, `dcrutil/hash160.go` for the hash, `txscript/stdaddr` for the address layout, and
/// `decred/base58` `base58check.go` for the checksum. The two-byte version is part of the
/// checksummed payload, exactly as in Bitcoin's one-byte case.
pub(crate) fn address(d: &secp256k1::Secret) -> String {
    let pk = secp256k1::pubkey_compressed(d);
    let mut payload = Vec::with_capacity(22);
    payload.extend_from_slice(&DECRED_P2PKH_VERSION);
    payload.extend_from_slice(&hash::decred_hash160(&pk));
    base58::encode_check_blake256(&payload)
}

/// Decred mainnet WIF for an ECDSA secp256k1 key:
/// `Base58(0x22de ‖ 0x00 ‖ key(32) ‖ BLAKE256(..)[..4])`, which opens `Pm`.
///
/// Source: `decred/dcrd` `dcrutil/wif.go` (`WIF.String`). The WIF checksum is a **single**
/// BLAKE-256 (`chainhash.HashB`), not the double hash the address checksum uses; the published
/// vectors in `wif_test.go` pin that, and the test below checks one of them. There is no
/// compressed flag: Decred keys are always compressed.
pub(crate) fn wif(key: &[u8; 32]) -> String {
    let mut buf = Vec::with_capacity(39);
    buf.extend_from_slice(&DECRED_WIF_VERSION);
    buf.push(DECRED_WIF_SIG_ECDSA);
    buf.extend_from_slice(key);
    let checksum = hash::blake256(&buf);
    buf.extend_from_slice(&checksum[..4]);
    base58::encode(&buf)
}

/// Read a mainnet Decred ECDSA secp256k1 WIF back to its 32-byte key. `None` for a bad checksum,
/// a wrong length, another network's prefix or a signature type other than ECDSA secp256k1
/// (Decred also defines Ed25519 and Schnorr WIFs; those are different keys here).
pub(crate) fn from_wif(s: &str) -> Option<[u8; 32]> {
    let raw = base58::decode(s.trim())?;
    if raw.len() != 39 {
        return None;
    }
    let (body, checksum) = raw.split_at(35);
    if hash::blake256(body)[..4] != *checksum {
        return None;
    }
    if body[..2] != DECRED_WIF_VERSION || body[2] != DECRED_WIF_SIG_ECDSA {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&body[3..]);
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::{address, from_wif, wif};
    use crate::curves::secp256k1::secret_from_hex;
    use crate::hexbytes;

    /// `priv1` of `decred/dcrd` `dcrutil/wif_test.go`, with the WIF that file publishes for it on
    /// mainnet as ECDSA secp256k1.
    const PRIV1: &str = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d";
    const WIF1: &str = "PmQdMn8xafwaQouk8ngs1CccRCB1ZmsqQxBaxNR4vhQi5a5QB5716";
    /// `pub1` of the same file: the compressed public key of `PRIV1`.
    const PUB1: &str = "02d0de0aaeaefad02b8bdc8a01a1b8b11c696bd3d66a2c5f10780d95b7df42645c";

    #[test]
    fn wif_matches_the_dcrd_vector() {
        let key: [u8; 32] = hexbytes::decode_n(PRIV1).unwrap();
        assert_eq!(wif(&key), WIF1);
        assert_eq!(from_wif(WIF1), Some(key));
    }

    /// The dcrd failure vectors that apply to a mainnet ECDSA reader: a flipped checksum, a
    /// string that is too long, a wrong decoded length, a testnet prefix, and the mainnet Ed25519
    /// and Schnorr WIFs of the same key (a different signature type is not this key).
    #[test]
    fn from_wif_rejects_the_dcrd_failure_vectors() {
        for bad in [
            "PmQdMn8xafwaQouk8ngs1CccRCB1ZmsqQxBaxNR4vhQi5a5QB5717",
            "2jV1H5Abfm1gV6GxGxNAvVfuSJPApQ9mr5vNzqJctmzbA6Km9vsBDvW",
            "6A9ymjvs2UDRijKt1s2qfC5i9cvQiZmBDbzmDukTfT3jZS4mStxo",
            "PtWVDUidYaiiNT5e2Sfb1Ah4evbaSopZJkkpFBuzkJYcYteugvdFg",
            "PmQfJXKC2ho1633ZiVbSdCZw1y68BVXYFpyE2UfDcbQN5xa3DByDn",
            "PmQhFGVRUjeRmGBPJCW2FCXFck1EoDBF6hks6auNJVQ26M4h73W9W",
            "",
        ] {
            assert_eq!(from_wif(bad), None, "{bad}");
        }
    }

    /// The `Ds` addresses of `txscript/stdaddr/address_test.go` are published from hash160 values,
    /// not from keys, so this pins the encoder from the hash160 down.
    #[test]
    fn address_encoding_matches_the_stdaddr_vectors() {
        use crate::codec::base58;
        for (h160, want) in [
            (
                "2789d58cfa0957d206f025c2af056fc8a77cebb0",
                "DsUZxxoHJSty8DCfwfartwTYbuhmVct7tJu",
            ),
            (
                "229ebac30efd6a69eec9c1a48e048b7c975c25f2",
                "DsU7xcg53nxaKLLcAUSKyRndjG78Z2VZnX9",
            ),
        ] {
            let mut payload = vec![0x07, 0x3f];
            payload.extend_from_slice(&hexbytes::decode(h160).unwrap());
            assert_eq!(base58::encode_check_blake256(&payload), want);
        }
    }

    /// Key to address end to end, from `decred/dcrd` `hdkeychain/example_test.go`
    /// (`Example_defaultWalletLayout`, ISC): a hard-coded `dprv` master key, derived at
    /// `m/0H/0/10` and `m/0H/1/0`, whose `Ds` addresses the example prints. That example hashes
    /// the child public key with `stdaddr.Hash160`, so it pins public key to address through
    /// BLAKE-256, RIPEMD-160 and the checksum in one assertion.
    ///
    /// A `dprv` is base58check under double BLAKE-256 with Decred's own four version bytes
    /// (`0x02fda4e8`). The test reads its chain code and key out of that, re-wraps them as a
    /// Bitcoin `xprv`, which carries the same BIP32 fields, and lets the `bip32` crate run CKDpriv.
    #[test]
    fn address_from_the_dcrd_hdkeychain_example() {
        use bip32::{ChildNumber, PrivateKey, XPrv};

        const MASTER: &str = "dprv3hCznBesA6jBushjx7y9NrfheE4ZshnaKYtsoLXefmLPzrXgEiXkd\
                              RMD6UngnmBYZzgNhdEd4K3PidxcaCiR6HC9hmpj8FcrP4Cv7zBwELA";
        let raw = crate::codec::base58::decode(MASTER).unwrap();
        let body = crate::codec::base58::verify_check_blake256(&raw).expect("dprv checksum");
        assert_eq!(body.len(), 78);
        assert_eq!(body[..4], [0x02, 0xfd, 0xa4, 0xe8]);
        let mut xprv_bytes = body.to_vec();
        xprv_bytes[..4].copy_from_slice(&[0x04, 0x88, 0xad, 0xe4]);
        let xprv: XPrv = crate::codec::base58::encode_check(&xprv_bytes)
            .parse()
            .unwrap();

        let child = |key: &XPrv, n: u32, hardened: bool| {
            key.derive_child(ChildNumber::new(n, hardened).unwrap())
                .unwrap()
        };
        let address_of = |key: &XPrv| {
            let k: [u8; 32] = PrivateKey::to_bytes(key.private_key());
            address(&crate::curves::secp256k1::scalar_in_range(&k).unwrap())
        };
        let acct0 = child(&xprv, 0, true);
        assert_eq!(
            address_of(&child(&child(&acct0, 0, false), 10, false)),
            "DshMmJ3bfvMDdk1mkXRD3x5xDuPwSxoYGfi"
        );
        assert_eq!(
            address_of(&child(&child(&acct0, 1, false), 0, false)),
            "DsoTyktAyEDkYpgKSex6zx5rrkFDi2gAsHr"
        );
    }

    /// The public key of `PRIV1` is `pub1` of the same `wif_test.go`, and its address is a `Ds`.
    #[test]
    fn address_of_the_wif_test_key() {
        let d = secret_from_hex(PRIV1);
        assert_eq!(
            hexbytes::encode(&crate::curves::secp256k1::pubkey_compressed(&d)),
            PUB1
        );
        assert!(address(&d).starts_with("Ds"));
    }
}

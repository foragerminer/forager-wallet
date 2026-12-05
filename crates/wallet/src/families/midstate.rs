//! Midstate (MDS) payout address: a reusable MSS (Merkle signature scheme) address of the
//! official wallet's HD tree.
//!
//! The chain of derivation, each step pinned by vectors from a container build of the official
//! wallet (`ciphernom/midstate` at `68514c84`, GPL-3.0; facts only, no code taken):
//!
//! ```text
//! 24 words --BIP39 (empty passphrase)--> 64-byte seed --BLAKE3--> master seed (32 bytes)
//! tree seed  = BLAKE3("midstate/mss/v1" || master seed || le64(tree index))
//! leaf seed  = BLAKE3(tree seed || le64(leaf))
//! chain key  = BLAKE3(leaf seed || le32(chain)),   18 chains
//! chain end  = the key hashed 65535 times with BLAKE3
//! leaf key   = BLAKE3(chain end 0 || ... || chain end 17)     (a 576-byte input)
//! node       = BLAKE3(left || right), over 2^height leaves; the root is the master public key
//! script     = 01 20 00 || root || 32 || 01 01 00 01    (40 bytes: pay to public key)
//! address    = BLAKE3(script), shown with a four-byte BLAKE3 checksum as 72 hex characters
//! ```
//!
//! A tree needs `2^height * 18 * 65535` BLAKE3 steps, 1.2 billion at the official default height of
//! 10. The leaves are independent, so they are spread over the available cores.
//!
//! **MSS is stateful.** Every spend uses one leaf once, and a leaf must never sign twice. This
//! module makes the address and nothing else: the wallet that spends from it must keep the leaf
//! counter, and that wallet is the official one. Restoring the phrase there rediscovers the
//! address. Before each signature the official wallet asks its node for the leaves already used,
//! so restore and spend only on a fully synced node, and keep one live copy.

use zeroize::Zeroizing;

use crate::bip39::{self, Bip39Error};
use forager_addr::codec::midstate as codec;
use forager_addr::hash::{blake3, blake3_32};

/// The tree height of the official wallet's `generate-mss` default, and the only height its
/// `restore` re-derives. 2^10 = 1024 signatures.
pub(crate) const DEFAULT_HEIGHT: u32 = 10;
/// The largest height the official wallet accepts.
pub(crate) const MAX_HEIGHT: u32 = 20;

const MSS_DOMAIN: &[u8] = b"midstate/mss/v1";
const CHAINS: usize = 18;
const CHAIN_STEPS: u32 = 65_535;

/// The master seed of a BIP39 phrase: the BLAKE3 hash of its 64-byte BIP39 seed. The passphrase is
/// always empty, as in the official wallet.
pub(crate) fn master_seed(phrase: &str) -> Result<Zeroizing<[u8; 32]>, Bip39Error> {
    let seed = bip39::seed(phrase, "")?;
    Ok(Zeroizing::new(blake3(seed.as_bytes())))
}

/// The seed of the `index`th MSS tree of a master seed.
pub(crate) fn tree_seed(master: &[u8; 32], index: u64) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new(Vec::with_capacity(MSS_DOMAIN.len() + 40));
    input.extend_from_slice(MSS_DOMAIN);
    input.extend_from_slice(master);
    input.extend_from_slice(&index.to_le_bytes());
    Zeroizing::new(blake3(&input))
}

/// The public key of one Winternitz leaf, 16-bit digits, 18 chains of 65535 steps.
fn leaf_public_key(tree_seed: &[u8; 32], leaf: u64) -> [u8; 32] {
    let mut input = [0u8; 40];
    input[..32].copy_from_slice(tree_seed);
    input[32..].copy_from_slice(&leaf.to_le_bytes());
    let leaf_seed = Zeroizing::new(blake3(&input));
    let mut ends = [0u8; CHAINS * 32];
    for chain in 0..CHAINS {
        let mut key_input = [0u8; 36];
        key_input[..32].copy_from_slice(&*leaf_seed);
        key_input[32..].copy_from_slice(&(chain as u32).to_le_bytes());
        let mut value = blake3(&key_input);
        for _ in 0..CHAIN_STEPS {
            value = blake3_32(&value);
        }
        ends[32 * chain..32 * chain + 32].copy_from_slice(&value);
    }
    blake3(&ends)
}

/// The Merkle root of the `2^height` leaf public keys: the master public key of the tree.
pub(crate) fn master_public_key(tree_seed: &[u8; 32], height: u32) -> [u8; 32] {
    assert!((1..=MAX_HEIGHT).contains(&height));
    let leaves = 1usize << height;
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .min(leaves);
    let mut level = vec![[0u8; 32]; leaves];
    let per = leaves.div_ceil(threads);
    std::thread::scope(|scope| {
        for (n, part) in level.chunks_mut(per).enumerate() {
            scope.spawn(move || {
                for (i, slot) in part.iter_mut().enumerate() {
                    *slot = leaf_public_key(tree_seed, (n * per + i) as u64);
                }
            });
        }
    });
    while level.len() > 1 {
        level = (0..level.len() / 2)
            .map(|i| {
                let mut both = [0u8; 64];
                both[..32].copy_from_slice(&level[2 * i]);
                both[32..].copy_from_slice(&level[2 * i + 1]);
                blake3(&both)
            })
            .collect();
    }
    level[0]
}

/// The address of a master public key: the hash of its pay-to-public-key script, with the checksum.
pub(crate) fn address_of_public_key(master_public_key: &[u8; 32]) -> String {
    let mut script = [0u8; 40];
    script[..3].copy_from_slice(&[0x01, 0x20, 0x00]);
    script[3..35].copy_from_slice(master_public_key);
    script[35..].copy_from_slice(&[0x32, 0x01, 0x01, 0x00, 0x01]);
    codec::encode(&blake3(&script))
}

/// The address of the `index`th tree of `height` under a master seed.
pub(crate) fn address(master: &[u8; 32], index: u64, height: u32) -> String {
    let seed = tree_seed(master, index);
    address_of_public_key(&master_public_key(&seed, height))
}

/// A secret as the CLI takes it: the 32 bytes of entropy of a 24-word phrase as 64 hex
/// characters, optionally followed by `@<height>` for a tree that is not the default height.
/// Returns the entropy and the height.
pub(crate) fn parse_secret(input: &str) -> Option<(Zeroizing<[u8; 32]>, u32)> {
    let compact = Zeroizing::new(
        input
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );
    let (hex, height) = match compact.split_once('@') {
        Some((hex, h)) => (hex, h.parse::<u32>().ok()?),
        None => (compact.as_str(), DEFAULT_HEIGHT),
    };
    if !(1..=MAX_HEIGHT).contains(&height) {
        return None;
    }
    Some((
        Zeroizing::new(crate::hexbytes::decode_n::<32>(hex)?),
        height,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hexbytes::{decode_n, encode as hex};

    fn seed(h: &str) -> [u8; 32] {
        decode_n(h).unwrap()
    }

    /// Tree seed to address, from the official wallet's own `mss::keygen` and
    /// `encode_address_with_checksum` run on throwaway seeds in a container.
    #[test]
    fn tree_seeds_give_the_official_roots_and_addresses() {
        let zero = "0000000000000000000000000000000000000000000000000000000000000000";
        let ones = "0101010101010101010101010101010101010101010101010101010101010101";
        let ramp = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        for (s, h, root, addr) in [
            (
                zero,
                1,
                "5d88185d9270a76e450bf9124853b6bfe4efff8114f4df13c9a3ef5b3e66214e",
                "baba1e655b905dfc9c41f346f1eb4ba2106458069708c40f26e308861861af0e41cd7b07",
            ),
            (
                zero,
                2,
                "130cfc1b550069a59f30887dcec677971b707fd2fb058aa8dda829031b812c59",
                "61f6810261f93c77a5d82fc77d214d093d2594ced89f686102b4f8ffd8fcbb4175d0c019",
            ),
            (
                zero,
                3,
                "a54ef09b5b67e4f6a563a20dac864855d535d8276724cb2af106f79cbf507794",
                "0f2b5822f1368fd98c2fe27c8d7d9dba34ddeaea4f58d3ca07587b92333e99a1fc59f5d4",
            ),
            (
                zero,
                4,
                "e68ecf17bd2a0b77c8ff37aae4ecaf2c423df1058e974c7b73e0a8619595bc7f",
                "37d9e201139912b2113e4fe33dc274574d71113ecd3d66ca0ff7e28fe5567a462a0fcc6b",
            ),
            (
                ones,
                1,
                "009f3a27896d64a27b087197ddf053218fc6cc6c98b176f977f05f299b017ce6",
                "ebac6d6f4953278bc75fd08e78feb664b04e4c6eb4efcda5ee7b079d29ed63e19b7cb78c",
            ),
            (
                ones,
                3,
                "9ef1e952fbb608c8419f7a0330f16d1dd30b656d586b9deb78bed648a51b7b8e",
                "260ad9c26ed7513f27b7db565f4ce8899f2399f5b70fa8576329228f0713f1331b1d4c63",
            ),
            (
                ramp,
                2,
                "40aaa35254c8e63ca44b7abdd70b87b43655d448faa09cc5f416ad76abd11d5b",
                "943e76652a3fec4b89caf28d13dc1da7d9e0671d804993705ff990a03ba3a23e2d71e713",
            ),
            (
                ramp,
                5,
                "55f35a8f5909f7df7c4e0fe5bba9d293142a8901eb82883cb686aace2b69cc92",
                "966c24cf2c829aea9c319d13610c0cf14e30af9d02d42ff659f51e16ba3979fa592a9225",
            ),
        ] {
            let root_got = master_public_key(&seed(s), h);
            assert_eq!(hex(&root_got), root, "root of {s} at height {h}");
            assert_eq!(
                address_of_public_key(&root_got),
                addr,
                "address of {s} at height {h}"
            );
        }
    }

    /// Phrase to master seed to tree seed, from the official `hd` module on two BIP39 test phrases
    /// (the all-zero and the all-0x7f entropy).
    #[test]
    fn phrases_give_the_official_master_and_tree_seeds() {
        let art =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                   abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                   abandon abandon abandon art";
        let legal =
            "legal winner thank year wave sausage worth useful legal winner thank year wave \
                     sausage worth useful legal winner thank year wave sausage worth title";
        for (phrase, master, t0, t1) in [
            (
                art,
                "b8ea395d85f7aee3391f3c0bb2c70e60631aeec4b6a504777e59232f81f2ed46",
                "3f2311c3ab8f8d9cc18a0a6de4277a254e7c22591e88122c0fba18530c5b1620",
                "ce8a37d621c8e9c09a8d12f3cb35ee49ed4e3bc5c1371392dd32d6cc6e184d7e",
            ),
            (
                legal,
                "7652a0639cca1af8e6c092c37a0c855623b91df34d2c7b7cdb194110ab5196c9",
                "998d0e630bd50d6295f620e56dad40f7a07e9da5ed0d1e9d4d8a50902d2e4a50",
                "63d1c1f6f3ae91728983c6bc40900d666a441f0c7cc7d7a1265237564bfeb8c5",
            ),
        ] {
            let m = master_seed(phrase).unwrap();
            assert_eq!(hex(&*m), master);
            assert_eq!(hex(&*tree_seed(&m, 0)), t0);
            assert_eq!(hex(&*tree_seed(&m, 1)), t1);
        }
    }

    /// The whole path at small heights: phrase to address, as the official wallet derives it.
    #[test]
    fn a_phrase_gives_the_official_address() {
        let art =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                   abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                   abandon abandon abandon art";
        let legal =
            "legal winner thank year wave sausage worth useful legal winner thank year wave \
                     sausage worth useful legal winner thank year wave sausage worth title";
        let m = master_seed(art).unwrap();
        assert_eq!(
            address(&m, 0, 3),
            "fa9117321485fd7c1d754c9e59fdabc0aabf9392523f1c18610b76a7781f296553978584"
        );
        let m = master_seed(legal).unwrap();
        assert_eq!(
            address(&m, 0, 2),
            "c9300942abee66f7017f836dc69321681cc58cf1bc46ad28d7876cde2b0f5a5a3119f702"
        );
    }

    /// The official default height, 1.2 billion hashes: run with `cargo test --release -- --ignored`.
    #[test]
    #[ignore = "1.2 billion BLAKE3 steps"]
    fn a_phrase_gives_the_official_address_at_the_default_height() {
        let art =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                   abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                   abandon abandon abandon art";
        let m = master_seed(art).unwrap();
        assert_eq!(
            address(&m, 0, DEFAULT_HEIGHT),
            "0679355455874f201000a0365b6699db57541cd362e84ad65cff24305d49fda4b8864a00"
        );
    }

    #[test]
    fn secrets_parse_with_an_optional_height() {
        let h = "7f".repeat(32);
        assert_eq!(parse_secret(&h).unwrap().1, DEFAULT_HEIGHT);
        assert_eq!(parse_secret(&format!("{h}@3")).unwrap().1, 3);
        assert!(parse_secret(&format!("{h}@0")).is_none());
        assert!(parse_secret(&format!("{h}@21")).is_none());
        assert!(parse_secret(&format!("{h}@x")).is_none());
        assert!(parse_secret(&h[..62]).is_none());
        assert!(parse_secret("not-hex").is_none());
    }
}

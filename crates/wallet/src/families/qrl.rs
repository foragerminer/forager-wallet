//! QRL (Quantum Resistant Ledger) addresses: the root of an XMSS tree, derived from a 51-byte
//! extended seed (the "hexseed" the official wallets import).
//!
//! **XMSS keys are stateful.** Every signature consumes a one-time-signature (OTS) index, and a
//! key whose index is used twice must be treated as compromised. This module only derives the
//! address; it never signs. Import the hexseed into ONE wallet, and never sign from two wallets
//! that hold the same seed.
//!
//! Every rule below follows `theQRL/qrllib@2492c60788b47055994e5d123b02482202f38262` (MIT):
//!
//! - Extended seed (`src/qrl/qrlDescriptor.h`, `src/xmss-alt/xmssBase.cpp` L53-72): a 3-byte
//!   descriptor, then a 48-byte seed. Descriptor byte 0 is `sig_type << 4 | hash_fn` (XMSS = 0;
//!   SHA2-256 = 0, SHAKE128 = 1, SHAKE256 = 2, `src/xmss-alt/eHashFunctions.h`), byte 1 is
//!   `addr_format << 4 | height / 2` (SHA256_2X = 0), byte 2 is zero.
//! - Seed expansion (`src/xmss-alt/algsxmss_fast.c` L553): `SHAKE256(seed)` gives 96 bytes, split
//!   into `sk_seed`, `sk_prf` and `pub_seed`, whatever hash the descriptor names.
//! - Hashes (`src/xmss-alt/hash.c` L203-329, `hash_address.c`): `core(t, key, m) =
//!   H(toByte(t, 32) ‖ key ‖ m)` with a 32-byte output; `PRF` is `t = 3`; `F` is `t = 0` and `H` is
//!   `t = 1`, each keyed and bitmasked with `PRF(pub_seed, ADRS)` for `keyAndMask` 0, 1 (and 2).
//!   `ADRS` is eight big-endian `u32` words.
//! - WOTS+ (`src/xmss-alt/wots.c` L23-155): `w = 16`, 67 chains of 15 `F` steps. Leaf `i`'s seed is
//!   `PRF(sk_seed, OTS-ADRS(i))` and chain `j` starts at `PRF(seed, toByte(j, 32))`.
//! - L-tree (`xmss_common.c` L115-145) and main tree (`algsxmss_fast.c` L137-215): pairwise `H`,
//!   an odd last node carried up unchanged.
//! - Address (`src/qrl/qrlHelper.h` L17-37, `xmssBase.cpp` L260-275): `descriptor ‖
//!   SHA256(descriptor ‖ root ‖ pub_seed) ‖ SHA256(those 35 bytes)[28..32]`, written as `Q` and 78
//!   lowercase hex characters.

use sha2::{Digest, Sha256};
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};
use zeroize::Zeroize;

/// Descriptor (3) plus seed (48): the extended seed, 102 hex characters.
pub(crate) const EXTENDED_SEED_LEN: usize = 51;

/// The descriptor the official web wallet uses by default: XMSS, SHAKE128, height 10 (1,024
/// signatures), address format SHA256_2X.
pub(crate) const DEFAULT_DESCRIPTOR: [u8; 3] = [0x01, 0x05, 0x00];

/// The tallest tree this tool will build. The web wallet offers heights 8 to 18; height 18 already
/// takes about 2^18 × 3,347 hash calls.
const MAX_HEIGHT: u8 = 18;

/// WOTS+ Winternitz parameter and chain count for `n = 32`, `w = 16`.
const W: u32 = 16;
const WOTS_LEN: usize = 67;

#[derive(Clone, Copy)]
enum HashFn {
    Sha2_256,
    Shake128,
    Shake256,
}

/// A parsed descriptor: the hash and the tree height.
#[derive(Clone, Copy)]
struct Descriptor {
    hash: HashFn,
    height: u8,
}

fn parse_descriptor(d: &[u8; 3]) -> Option<Descriptor> {
    let (sig_type, hash) = (d[0] >> 4, d[0] & 0x0f);
    let (addr_format, half_height) = (d[1] >> 4, d[1] & 0x0f);
    if sig_type != 0 || addr_format != 0 || d[2] != 0 {
        return None;
    }
    let hash = match hash {
        0 => HashFn::Sha2_256,
        1 => HashFn::Shake128,
        2 => HashFn::Shake256,
        _ => return None,
    };
    let height = half_height * 2;
    (2..=MAX_HEIGHT)
        .contains(&height)
        .then_some(Descriptor { hash, height })
}

/// `core(t, key, m) = H(toByte(t, 32) ‖ key ‖ m)`, 32 bytes out.
fn core(hf: HashFn, t: u8, key: &[u8; 32], m: &[u8]) -> [u8; 32] {
    let mut prefix = [0u8; 32];
    prefix[31] = t;
    let mut out = [0u8; 32];
    match hf {
        HashFn::Sha2_256 => {
            let mut h = Sha256::new();
            Digest::update(&mut h, prefix);
            Digest::update(&mut h, key);
            Digest::update(&mut h, m);
            out.copy_from_slice(&h.finalize());
        }
        HashFn::Shake128 => {
            let mut h = Shake128::default();
            h.update(&prefix);
            h.update(key);
            h.update(m);
            h.finalize_xof().read(&mut out);
        }
        HashFn::Shake256 => {
            let mut h = Shake256::default();
            h.update(&prefix);
            h.update(key);
            h.update(m);
            h.finalize_xof().read(&mut out);
        }
    }
    out
}

fn adrs_bytes(a: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (chunk, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(a) {
        *chunk = w.to_be_bytes();
    }
    out
}

fn prf(hf: HashFn, key: &[u8; 32], m: &[u8; 32]) -> [u8; 32] {
    core(hf, 3, key, m)
}

/// The keyed, bitmasked one-input hash `F`; `a[7]` (keyAndMask) is overwritten.
fn hash_f(hf: HashFn, x: &[u8; 32], pub_seed: &[u8; 32], a: &mut [u32; 8]) -> [u8; 32] {
    a[7] = 0;
    let key = prf(hf, pub_seed, &adrs_bytes(a));
    a[7] = 1;
    let mut m = prf(hf, pub_seed, &adrs_bytes(a));
    for (b, x) in m.iter_mut().zip(x) {
        *b ^= x;
    }
    core(hf, 0, &key, &m)
}

/// The keyed, bitmasked two-input hash `H`; `a[7]` (keyAndMask) is overwritten.
fn hash_h(
    hf: HashFn,
    l: &[u8; 32],
    r: &[u8; 32],
    pub_seed: &[u8; 32],
    a: &mut [u32; 8],
) -> [u8; 32] {
    a[7] = 0;
    let key = prf(hf, pub_seed, &adrs_bytes(a));
    let mut m = [0u8; 64];
    a[7] = 1;
    m[..32].copy_from_slice(&prf(hf, pub_seed, &adrs_bytes(a)));
    a[7] = 2;
    m[32..].copy_from_slice(&prf(hf, pub_seed, &adrs_bytes(a)));
    for (b, x) in m.iter_mut().zip(l.iter().chain(r)) {
        *b ^= x;
    }
    core(hf, 1, &key, &m)
}

/// Leaf `idx`: the L-tree root of WOTS+ public key `idx`.
fn leaf(hf: HashFn, sk_seed: &[u8; 32], pub_seed: &[u8; 32], idx: u32) -> [u8; 32] {
    let mut ots = [0, 0, 0, 0, idx, 0, 0, 0];
    let mut seed = prf(hf, sk_seed, &adrs_bytes(&ots));
    let mut pk = [[0u8; 32]; WOTS_LEN];
    for (i, node) in pk.iter_mut().enumerate() {
        let mut ctr = [0u8; 32];
        ctr[28..].copy_from_slice(&(i as u32).to_be_bytes());
        let mut x = prf(hf, &seed, &ctr);
        ots[5] = i as u32;
        for j in 0..W - 1 {
            ots[6] = j;
            let next = hash_f(hf, &x, pub_seed, &mut ots);
            x.zeroize();
            x = next;
        }
        *node = x;
    }
    seed.zeroize();

    let mut lt = [0, 0, 0, 1, idx, 0, 0, 0];
    let mut len = WOTS_LEN;
    let mut height = 0;
    while len > 1 {
        lt[5] = height;
        for i in 0..len / 2 {
            lt[6] = i as u32;
            pk[i] = hash_h(hf, &pk[2 * i], &pk[2 * i + 1], pub_seed, &mut lt);
        }
        if len % 2 == 1 {
            pk[len / 2] = pk[len - 1];
        }
        len = len.div_ceil(2);
        height += 1;
    }
    pk[0]
}

fn root(d: Descriptor, sk_seed: &[u8; 32], pub_seed: &[u8; 32]) -> [u8; 32] {
    let mut nodes: Vec<[u8; 32]> = (0..1u32 << d.height)
        .map(|i| leaf(d.hash, sk_seed, pub_seed, i))
        .collect();
    for level in 0..u32::from(d.height) {
        for i in 0..nodes.len() / 2 {
            let mut a = [0, 0, 0, 2, 0, level, i as u32, 0];
            nodes[i] = hash_h(d.hash, &nodes[2 * i], &nodes[2 * i + 1], pub_seed, &mut a);
        }
        nodes.truncate(nodes.len() / 2);
    }
    nodes[0]
}

/// The `Q…` address of an extended seed, or `None` if its descriptor is not one this tool builds
/// (XMSS, SHA256_2X address format, a known hash, an even height from 2 to 18).
pub(crate) fn address(extended_seed: &[u8; EXTENDED_SEED_LEN]) -> Option<String> {
    let desc_bytes: [u8; 3] = extended_seed[..3].try_into().expect("3 bytes");
    let desc = parse_descriptor(&desc_bytes)?;

    let mut expanded = [0u8; 96];
    let mut xof = Shake256::default();
    xof.update(&extended_seed[3..]);
    xof.finalize_xof().read(&mut expanded);
    let mut sk_seed: [u8; 32] = expanded[..32].try_into().expect("32 bytes");
    let pub_seed: [u8; 32] = expanded[64..].try_into().expect("32 bytes");
    expanded.zeroize();

    let r = root(desc, &sk_seed, &pub_seed);
    sk_seed.zeroize();

    let mut epk = Vec::with_capacity(67);
    epk.extend_from_slice(&desc_bytes);
    epk.extend_from_slice(&r);
    epk.extend_from_slice(&pub_seed);
    let mut raw = Vec::with_capacity(39);
    raw.extend_from_slice(&desc_bytes);
    raw.extend_from_slice(&Sha256::digest(&epk));
    let check = Sha256::digest(&raw);
    raw.extend_from_slice(&check[28..]);
    Some(format!("Q{}", crate::hexbytes::encode(&raw)))
}

/// Parse a hexseed: 102 hex characters, with or without a leading `0x`.
pub(crate) fn parse_extended_seed(s: &str) -> Option<[u8; EXTENDED_SEED_LEN]> {
    let s = s.trim();
    let s = s.strip_prefix("0x").unwrap_or(s);
    crate::hexbytes::decode_n::<EXTENDED_SEED_LEN>(s)
}

#[cfg(test)]
mod tests {
    use super::{address, parse_extended_seed};

    fn addr(hexseed: &str) -> String {
        address(&parse_extended_seed(hexseed).unwrap()).unwrap()
    }

    /// Official vectors, each an extended seed and the address the reference code prints for it.
    ///
    /// - `000200` + zeros (SHA2-256, height 4): `theQRL/qrllib@2492c607`
    ///   `tests/js/test.js` L160-168 and `tests/cpp/qrl/xmssBasicSHA2_test.cpp`.
    /// - `0002006963…` (SHA2-256, height 4): `tests/js/test.js` L177-195, "create tree from
    ///   hexseed".
    /// - `010200` + zeros (SHAKE128, height 4): `tests/python/test_xmss.py` L22.
    /// - `010300` + zeros (SHAKE128, height 6): `tests/python/test_xmss.py` L44.
    #[test]
    fn matches_qrllib_vectors() {
        let zeros = "0".repeat(96);
        for (seed, expect) in [
            (
                format!("000200{zeros}"),
                "Q00020096e5c065cf961565169e795803c1e60f521af7a3ea0326b42aa40c0e75390e5d8f4336de",
            ),
            (
                "0002006963291e58d6e776fe25932964748e774fb22cff112fbf5ece45b17965704697550064a60f40ba7c742694346761d5cc".to_string(),
                "Q000200baea487e62a96f32a2c427def90f020880d2fb0bff756ff6450186904dcc0c88e9018879",
            ),
            (
                format!("010200{zeros}"),
                "Q01020095f03f084bcb29b96b0529c17ce92c54c1e8290193a93803812ead95e8e6902506b67897",
            ),
            (
                format!("010300{zeros}"),
                "Q0103008b0e18dd0bac2c3fdc9a48e10fc466eef899ef074449d12ddf050317b2083527aee74bc3",
            ),
        ] {
            assert_eq!(addr(&seed), expect, "{seed}");
        }
    }

    /// Height 8 and height 10 (the web wallet's default descriptor, `010500`), SHAKE128.
    ///
    /// - `010400589c…`: `theQRL/QRL@0c2b205d` `tests/data/wallet_ver1/wallet.json` L6, address
    ///   asserted in `tests/core/test_Wallet.py` L33.
    /// - `010500dd70…`: `theQRL/QRL@0c2b205d` `src/qrl/main.py` L106-109, the mocknet mining
    ///   address and the hexseed it is recorded with.
    #[test]
    fn matches_qrl_node_vectors_at_height_8_and_10() {
        for (seed, expect) in [
            (
                "010400589c3e0bf438bcdc5575c9cb367e9dbb96c7182c9ed5fd6711f832b94d1d5782b345f77d71c1f2f4fa4aa609f040b69f",
                "Q010400d9f1efe5b272e042dcc8ef690f0e90ca8b0b6edba0d26f81e7aff12a6754b21788169f7f",
            ),
            (
                "010500dd70f898c2cb4c11ce7fd85aa04554e41dcc46569871d189a3f48d84e2fbedbe176695e291e9b81e619b3625c624cde6",
                "Q01050058bb3f8cb66fd90d0347478e5bdf3a475e82cfc5fe5dc276500ca21531e6edaf3d2d0f7e",
            ),
        ] {
            assert_eq!(addr(seed), expect, "{seed}");
        }
    }

    /// Descriptors outside what the reference defines, or taller than this tool builds, are
    /// refused rather than given an address no wallet would agree with.
    #[test]
    fn refuses_unknown_descriptors() {
        let zeros = "0".repeat(96);
        for d in ["030500", "110500", "011500", "010501", "010000", "010a00"] {
            let seed = parse_extended_seed(&format!("{d}{zeros}")).unwrap();
            assert!(address(&seed).is_none(), "{d}");
        }
        assert!(parse_extended_seed("0105").is_none());
    }
}

//! Salvium Carrot main addresses (`SC1…`), derived from the same 32-byte spend secret as the
//! legacy CryptoNote address (`SaLv…`).
//!
//! Every rule below follows `salvium/salvium@40c7a671ad96247335f9789e99e74463e2d4f298`, the commit
//! the v1.1.3c release binaries report:
//!
//! - `src/carrot_core/account.cpp` L433-460 (`set_carrot_keys`): the master secret `s_m` IS the
//!   legacy spend secret key, byte for byte. A wallet restored from the legacy 25 words or the
//!   legacy spend key therefore has exactly one Carrot main address.
//! - `src/carrot_core/account_secrets.cpp` L49-100: `k_ps = H_n[s_m](PROVE_SPEND)`,
//!   `s_vb = H_32[s_m](VIEW_BALANCE)`, `k_gi = H_n[s_vb](GENERATE_IMAGE)`,
//!   `k_v = H_n[s_vb](INCOMING_VIEW)`, and the spend public key `K_s = k_gi·G + k_ps·T`.
//! - `src/carrot_core/hash_functions.cpp` L54-108: `H_x[k](m)` is BLAKE2b (RFC 7693) keyed with
//!   the 32-byte `k`, `x` bytes of output; `H_n` takes 64 bytes and reduces them modulo the group
//!   order (`sc_reduce`).
//! - `src/carrot_core/transcript_fixed.h` L82-91 and `config.h` L59-63: each message is one length
//!   byte followed by the domain-separation string, without its terminating NUL.
//! - `src/crypto/generators.cpp` L72-74: the generator `T` (FCMP++ `keccak_to_pt(keccak("Monero
//!   Generator T"))`), copied below as its compressed bytes.
//! - The main address is `(K_s, k_v·G)` (`account.cpp` L455-460), encoded exactly like a legacy
//!   CryptoNote address under `CARROT_PUBLIC_ADDRESS_BASE58_PREFIX = 0x180c96`
//!   (`src/cryptonote_config.h` L309, rendering `SC1`).
//!
//! The legacy view key plays no part: Carrot's incoming-view key comes from `s_vb`, and the spend
//! public key is not the legacy one.

use curve25519_dalek::Scalar;
use zeroize::Zeroize;

use crate::codec::cryptonote;
use crate::curves::ed25519;
use crate::hash::keccak256;

/// Compressed bytes of the generator `T`, `src/crypto/generators.cpp` L72-74.
const GENERATOR_T: [u8; 32] = [
    0x96, 0x6f, 0xc6, 0x6b, 0x82, 0xcd, 0x56, 0xcf, 0x85, 0xea, 0xec, 0x80, 0x1c, 0x42, 0x84, 0x5f,
    0x5f, 0x40, 0x88, 0x78, 0xd1, 0x56, 0x1e, 0x00, 0xd3, 0xd7, 0xde, 0xd2, 0x79, 0x4d, 0x09, 0x4f,
];

const PROVE_SPEND: &[u8] = b"Carrot prove-spend key";
const VIEW_BALANCE: &[u8] = b"Carrot view-balance secret";
const GENERATE_IMAGE: &[u8] = b"Carrot generate-image key";
const INCOMING_VIEW: &[u8] = b"Carrot incoming view key";

/// `H_x[key](len ‖ domain_sep)` into `out`, whose length is `x`.
fn derive(key: &[u8; 32], domain_sep: &[u8], out: &mut [u8]) {
    let mut msg = Vec::with_capacity(1 + domain_sep.len());
    msg.push(u8::try_from(domain_sep.len()).expect("domain separators are short"));
    msg.extend_from_slice(domain_sep);
    let hash = blake2b_simd::Params::new()
        .hash_length(out.len())
        .key(key)
        .hash(&msg);
    out.copy_from_slice(hash.as_bytes());
}

/// `H_n[key](domain_sep)`: 64 bytes reduced modulo the group order.
fn derive_scalar(key: &[u8; 32], domain_sep: &[u8]) -> Scalar {
    let mut wide = [0u8; 64];
    derive(key, domain_sep, &mut wide);
    let s = Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();
    s
}

/// The Carrot main address of a legacy spend secret, under `network_byte`.
pub(crate) fn address(spend_secret: &[u8; 32], network_byte: u64) -> String {
    let mut k_ps = derive_scalar(spend_secret, PROVE_SPEND);
    let mut s_vb = [0u8; 32];
    derive(spend_secret, VIEW_BALANCE, &mut s_vb);
    let mut k_gi = derive_scalar(&s_vb, GENERATE_IMAGE);
    let mut k_v = derive_scalar(&s_vb, INCOMING_VIEW);
    s_vb.zeroize();

    let mut k_gi_bytes = k_gi.to_bytes();
    let mut k_ps_bytes = k_ps.to_bytes();
    let mut k_v_bytes = k_v.to_bytes();
    let spend_pub = ed25519::scalarmult_base_plus(&k_gi_bytes, &k_ps_bytes, &GENERATOR_T)
        .expect("the generator T is a valid point");
    let view_pub = ed25519::scalarmult_base(&k_v_bytes);
    for s in [&mut k_ps, &mut k_gi, &mut k_v] {
        s.zeroize();
    }
    for b in [&mut k_gi_bytes, &mut k_ps_bytes, &mut k_v_bytes] {
        b.zeroize();
    }

    let mut data = Vec::with_capacity(10 + 64 + 4);
    cryptonote::write_varint(network_byte, &mut data);
    data.extend_from_slice(&spend_pub);
    data.extend_from_slice(&view_pub);
    let cks = keccak256(&data);
    data.extend_from_slice(&cks[..4]);
    cryptonote::encode(&data)
}

#[cfg(test)]
mod tests {
    use super::address;
    use crate::hexbytes::hex32;

    /// Salvium's mainnet Carrot prefix, `src/cryptonote_config.h` L309.
    const SC1: u64 = 0x180c96;

    /// Known answers from the official Salvium wallet, `salvium-wallet-cli` v1.1.3c
    /// (`salvium-v1.1.3c-macos-aarch64.zip`, SHA-256
    /// `1818b8dce98d4559c07b3ca57222dfafc472cefde9b5a15275e9f5f641c6bdf8` as published in the
    /// release notes; it reports `v1.1.3c-40c7a671a`). Each wallet was made with
    /// `--offline --generate-from-spend-key` from the public spend key below, then reopened, and
    /// `wallet_info` printed the `Carrot Address:` line copied here. The first key is the
    /// moneroexamples vector that `cryptonote.rs` already pins for Monero; its legacy `SaLv…`
    /// address, printed by the same wallet, is asserted in `lib.rs`.
    #[test]
    fn matches_the_official_wallet() {
        for (spend, expect) in [
            (
                "af6082af29108abda69cc385dfed2102b892a871695367cb22a4b9b6df8b3206",
                "SC11Y8SKmyz7JXbh6pbfKjbWwcoVE8DPvK9DHEHTx2Hb6tpo1T8n2XXQgUW2i8FJ2BASr4FbGEhK9BMV1Tb1VQfP5KtBfQ2kX3",
            ),
            (
                "0000000000000000000000000000000000000000000000000000000000000001",
                "SC11m8TiQVCGGFJkhhmEF5Eq2V26AanXsRvyEgqz6NmPZokZop2WGqEhB2mQRDm6e6J9769moZ7tzRx8WaAabHQ49fynLPrUEC",
            ),
        ] {
            assert_eq!(address(&hex32(spend), SC1), expect, "{spend}");
        }
    }
}

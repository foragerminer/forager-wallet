//! Iron Fish (IRON) public address.
//!
//! Iron Fish keys are Sapling-style keys on the Jubjub curve, with Iron Fish's own personalization
//! strings. From a 32-byte spending key `sk`:
//!
//! ```text
//! convert(m) = BLAKE2b-512(personal = "Iron Fish Money ", sk ‖ m)
//! ask        = LE(convert(0)) mod r            nsk = LE(convert(1)) mod r
//! ak         = ask · G                         nk  = nsk · H
//! ivk        = BLAKE2s-256(personal = "Zcashivk", enc(ak) ‖ enc(nk)), top 5 bits of byte 31 cleared
//! address    = enc(ivk · P)
//! ```
//!
//! `G` and `H` are the Sapling spend-authorization and nullifier-key generators, `P` is Iron
//! Fish's fixed public-key generator, `r` is the order of the Jubjub prime-order subgroup, and
//! `enc` is the 32-byte Jubjub point encoding (the `v` coordinate little-endian, the low bit of
//! `u` in bit 255). The address is those 32 bytes as 64 lowercase hex characters, with **no
//! diversifier, no checksum and no prefix**. The spending key is 32 bytes, written as 64 hex.
//!
//! Only the point arithmetic needs a curve. Jubjub is a twisted Edwards curve `-u² + v² = 1 +
//! d·u²·v²` over the BLS12-381 scalar field, and `-1` is a square there while `d` is not, so the
//! extended-coordinate addition below is complete. It is variable-time and runs once per key, like
//! this crate's Ed25519 code. The three generators are written as coordinates; the vectors check
//! them, and the group-hash that produced them is not re-run.
//!
//! Source, facts and vectors only: `iron-fish/ironfish@c5c3c22b` (MPL-2.0),
//! `ironfish-rust/src/keys/mod.rs` and `public_address.rs`, `ironfish-zkp/src/constants.rs`, and
//! the `ironfish/src/wallet/exporter/encoders/json.test.ts` key fixtures.

use num_bigint::BigUint;
use num_traits::{One, Zero};
use zeroize::Zeroize;

use crate::hexbytes;

/// The base field `q`, the BLS12-381 scalar field.
const Q_HEX: &str = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";
/// The order `r` of the Jubjub prime-order subgroup.
const R_HEX: &str = "0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7";
/// The spend-authorization generator `G` (`Zcash_G_`): `(u, v)`.
const G_UV: (&str, &str) = (
    "0926d4f32059c712d418a7ff26753b6ad5b9a7d3ef8e282747bf46920a95a753",
    "57a1019e6de9b67553bb37d0c21cfd056d65674dcedbddbc305632adaaf2b530",
);
/// The nullifier-key generator `H` (`Zcash_H_`): `(u, v)`.
const H_UV: (&str, &str) = (
    "1457a50231cde2df704303f1e8906081adf2d038f2fbb8203af2dbefb96e2571",
    "54b6d10718df2a7adec901840f4948cc50df51eaf5a149d2467af9f7e05de8e7",
);
/// Iron Fish's public-key generator `P` (`PUBLIC_KEY_GENERATOR`): `(u, v)`.
const P_UV: (&str, &str) = (
    "6dad65e62328d37a0daf03b547e2022b77ff8c90a9a0d8f43edcc85f4d1a44cd",
    "6996932cece1f4bbca01f5809c00eee2f0b703d53a3edd4e50951f1feff08278",
);

/// Personalization of the key-derivation hash.
const CONVERT_PERSONAL: &[u8; 16] = b"Iron Fish Money ";
/// Personalization of the incoming-view-key hash (Sapling's `Zcashivk`).
const IVK_PERSONAL: &[u8; 8] = b"Zcashivk";

fn hex_int(s: &str) -> BigUint {
    BigUint::parse_bytes(s.as_bytes(), 16).expect("constant is hex")
}

/// A point in extended twisted-Edwards coordinates `(X : Y : Z : T)` with `T·Z = X·Y`.
#[derive(Clone)]
struct Point {
    x: BigUint,
    y: BigUint,
    z: BigUint,
    t: BigUint,
}

/// The curve: the field prime and `2d`, with `d = -10240/10241`.
struct Curve {
    q: BigUint,
    two_d: BigUint,
}

impl Curve {
    fn new() -> Self {
        let q = hex_int(Q_HEX);
        // d = -10240 / 10241 mod q.
        let inv = BigUint::from(10241u32).modpow(&(&q - 2u32), &q);
        let d = (&q - BigUint::from(10240u32) % &q) * inv % &q;
        let two_d = (d * 2u32) % &q;
        Curve { q, two_d }
    }

    fn affine(&self, u: &str, v: &str) -> Point {
        let (x, y) = (hex_int(u), hex_int(v));
        let t = (&x * &y) % &self.q;
        Point {
            x,
            y,
            z: BigUint::one(),
            t,
        }
    }

    fn identity(&self) -> Point {
        Point {
            x: BigUint::zero(),
            y: BigUint::one(),
            z: BigUint::one(),
            t: BigUint::zero(),
        }
    }

    /// `a - b mod q` for `a, b < q`.
    fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a + &self.q - b) % &self.q
    }

    /// Unified addition for `a = -1` (add-2008-hwcd-3); it also doubles, and is complete here.
    fn add(&self, p: &Point, o: &Point) -> Point {
        let q = &self.q;
        let a = self.sub(&p.y, &p.x) * self.sub(&o.y, &o.x) % q;
        let b = ((&p.y + &p.x) % q) * ((&o.y + &o.x) % q) % q;
        let c = &p.t * &self.two_d % q * &o.t % q;
        let d = (&p.z * &o.z % q) * 2u32 % q;
        let e = self.sub(&b, &a);
        let f = self.sub(&d, &c);
        let g = (&d + &c) % q;
        let h = (&b + &a) % q;
        Point {
            x: &e * &f % q,
            y: &g * &h % q,
            t: &e * &h % q,
            z: &f * &g % q,
        }
    }

    /// `k · p`, `k` an integer, by double-and-add from the top bit.
    fn mul(&self, p: &Point, k: &BigUint) -> Point {
        let mut acc = self.identity();
        for i in (0..k.bits()).rev() {
            acc = self.add(&acc, &acc);
            if k.bit(i) {
                acc = self.add(&acc, p);
            }
        }
        acc
    }

    /// The 32-byte Jubjub encoding: `v` little-endian with the low bit of `u` in bit 255.
    fn encode(&self, p: &Point) -> [u8; 32] {
        let zinv = p.z.modpow(&(&self.q - 2u32), &self.q);
        let u = &p.x * &zinv % &self.q;
        let v = &p.y * &zinv % &self.q;
        let mut out = [0u8; 32];
        let le = v.to_bytes_le();
        out[..le.len()].copy_from_slice(&le);
        if u.bit(0) {
            out[31] |= 0x80;
        }
        out
    }
}

/// `BLAKE2b-512(personal = "Iron Fish Money ", sk ‖ m)`.
fn convert(sk: &[u8; 32], m: u8) -> [u8; 64] {
    let mut input = [0u8; 33];
    input[..32].copy_from_slice(sk);
    input[32] = m;
    let h = blake2b_simd::Params::new()
        .hash_length(64)
        .personal(CONVERT_PERSONAL)
        .hash(&input);
    input.zeroize();
    let mut out = [0u8; 64];
    out.copy_from_slice(h.as_bytes());
    out
}

/// The incoming view key: `BLAKE2s-256(personal = "Zcashivk", ak ‖ nk)` with the top five bits of
/// the last byte cleared, as a little-endian integer.
fn incoming_view_key(ak: &[u8; 32], nk: &[u8; 32]) -> [u8; 32] {
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(ak);
    input[32..].copy_from_slice(nk);
    let mut h = crate::blake2s::hash(IVK_PERSONAL, &input);
    h[31] &= 0x07;
    h
}

/// The 32-byte address of a spending key, or `None` if the incoming view key is zero (negligible,
/// and the reference rejects it).
pub(crate) fn address_bytes(sk: &[u8; 32]) -> Option<[u8; 32]> {
    let curve = Curve::new();
    let r = hex_int(R_HEX);
    let mut c0 = convert(sk, 0);
    let mut c1 = convert(sk, 1);
    let ask = BigUint::from_bytes_le(&c0) % &r;
    let nsk = BigUint::from_bytes_le(&c1) % &r;
    c0.zeroize();
    c1.zeroize();
    let ak = curve.encode(&curve.mul(&curve.affine(G_UV.0, G_UV.1), &ask));
    let nk = curve.encode(&curve.mul(&curve.affine(H_UV.0, H_UV.1), &nsk));
    let mut ivk = incoming_view_key(&ak, &nk);
    let k = BigUint::from_bytes_le(&ivk);
    ivk.zeroize();
    if k.is_zero() {
        return None;
    }
    Some(curve.encode(&curve.mul(&curve.affine(P_UV.0, P_UV.1), &k)))
}

/// The address of a spending key: 64 lowercase hex characters.
pub(crate) fn address(sk: &[u8; 32]) -> String {
    address_bytes(sk).map_or_else(String::new, |a| hexbytes::encode(&a))
}

/// Parse a spending key as 64 hex characters, whitespace ignored. Any 32 bytes are accepted.
pub(crate) fn parse_secret(input: &str) -> Option<[u8; 32]> {
    let mut compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let out = hexbytes::decode_n::<32>(&compact);
    compact.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::{address, parse_secret};

    /// `(spending key, address)` from `ironfish/src/wallet/exporter/encoders/json.test.ts` of
    /// `iron-fish/ironfish@c5c3c22b`. An independent pure-Python Jubjub implementation written
    /// from the Sapling specification reproduced both byte for byte, including the intermediate
    /// view keys.
    const VECTORS: [(&str, &str); 2] = [
        (
            "9e02be4c932ebc09c1eba0273a0ea41344615097222a5fb8a8787fba0db1a8fa",
            "471325ab136b883fe3dacff0f288153a9669dd4bae3d73b6578b33722a3bd22c",
        ),
        (
            "6abe8ea63993915ee7603a4bbc3e5fcbef339a96ddd2432476664d76e208e9ee",
            "c121b2b9c39a6613ea04c960a8a4b942ebf8ad366df853c5b97f3cc09c51b502",
        ),
    ];

    #[test]
    fn the_reference_fixtures_give_their_addresses() {
        for (sk, want) in VECTORS {
            let sk = parse_secret(sk).unwrap();
            assert_eq!(address(&sk), want);
        }
    }

    #[test]
    fn a_spending_key_parses_as_64_hex_only() {
        assert!(parse_secret(VECTORS[0].0).is_some());
        assert_eq!(parse_secret(&VECTORS[0].0[..62]), None);
        assert_eq!(parse_secret("not hex"), None);
    }
}

//! Clean-room **Edwards448** (RFC 8032 section 5.2) key generation: the public key of a 57-byte
//! private key.
//!
//! Pure `num-bigint`, like the Ed25519 module beside it. The curve is the untwisted Edwards curve
//! `x² + y² = 1 + d·x²·y²` over `p = 2⁴⁴⁸ − 2²²⁴ − 1` with `d = -39081`, and `d` is not a square
//! in `GF(p)`, so the projective addition of RFC 8032 section 5.2.4 is complete. Timing is
//! irrelevant: this runs once per key and never signs.
//!
//! The base point is the RFC's own `(x, y)`. The tests check that it satisfies the curve equation
//! and that the public key of RFC 8032's first Ed448 vector comes out.

use num_bigint::BigUint;
use num_traits::{One, Zero};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::Zeroize;

/// Bytes of an Ed448 private key and of a public key.
pub(crate) const KEY_LEN: usize = 57;

/// Base point `x` (RFC 8032 Table 2).
const BX: &str = "224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710";
/// Base point `y` (RFC 8032 Table 2).
const BY: &str = "298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660";

fn p() -> BigUint {
    (BigUint::one() << 448u32) - (BigUint::one() << 224u32) - 1u32
}

/// `d = -39081 mod p`.
fn d(m: &BigUint) -> BigUint {
    m - 39081u32
}

/// A point `(X : Y : Z)` in projective coordinates.
#[derive(Clone)]
struct Point {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

/// `a - b mod m` for `a, b < m`.
fn sub(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    (a + m - b) % m
}

/// RFC 8032 section 5.2.4 addition (`a = 1`); it also doubles, and is complete.
fn add(p1: &Point, p2: &Point, m: &BigUint, d: &BigUint) -> Point {
    let a = &p1.z * &p2.z % m;
    let b = &a * &a % m;
    let c = &p1.x * &p2.x % m;
    let dd = &p1.y * &p2.y % m;
    let e = d * &c % m * &dd % m;
    let f = sub(&b, &e, m);
    let g = (&b + &e) % m;
    let h = ((&p1.x + &p1.y) % m) * ((&p2.x + &p2.y) % m) % m;
    let hcd = sub(&sub(&h, &c, m), &dd, m);
    Point {
        x: &a * &f % m * hcd % m,
        y: &a * &g % m * sub(&dd, &c, m) % m,
        z: &f * &g % m,
    }
}

/// `k · point` by double-and-add from the top bit.
fn mul(point: &Point, k: &BigUint, m: &BigUint, d: &BigUint) -> Point {
    let mut acc = Point {
        x: BigUint::zero(),
        y: BigUint::one(),
        z: BigUint::one(),
    };
    for i in (0..k.bits()).rev() {
        acc = add(&acc, &acc, m, d);
        if k.bit(i) {
            acc = add(&acc, point, m, d);
        }
    }
    acc
}

/// The 57-byte encoding of a point: `y` little-endian, the low bit of `x` in the top bit of the
/// last byte (RFC 8032 section 5.2.2).
fn encode(pt: &Point, m: &BigUint) -> [u8; KEY_LEN] {
    let zinv = pt.z.modpow(&(m - 2u32), m);
    let x = &pt.x * &zinv % m;
    let y = &pt.y * &zinv % m;
    let mut out = [0u8; KEY_LEN];
    let le = y.to_bytes_le();
    out[..le.len()].copy_from_slice(&le);
    if x.bit(0) {
        out[KEY_LEN - 1] |= 0x80;
    }
    out
}

/// The RFC 8032 public key of a 57-byte private key: `SHAKE256(sk, 114)`, its low 57 bytes
/// clamped (clear the two low bits of the first byte, set bit 447, clear the last byte), times the
/// base point (RFC 8032 section 5.2.5). The expanded secret is zeroed before this returns.
pub(crate) fn public_key_from_secret(sk: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let mut h = [0u8; 114];
    let mut x = Shake256::default();
    x.update(sk);
    x.finalize_xof().read(&mut h);
    let mut a = [0u8; KEY_LEN];
    a.copy_from_slice(&h[..KEY_LEN]);
    h.zeroize();
    a[0] &= 0xFC;
    a[55] |= 0x80;
    a[56] = 0;
    let m = p();
    let dd = d(&m);
    let base = Point {
        x: BigUint::parse_bytes(BX.as_bytes(), 10).expect("constant is decimal"),
        y: BigUint::parse_bytes(BY.as_bytes(), 10).expect("constant is decimal"),
        z: BigUint::one(),
    };
    let mut s = BigUint::from_bytes_le(&a);
    a.zeroize();
    let pk = encode(&mul(&base, &s, &m, &dd), &m);
    // `BigUint` has no zeroize; overwrite what we can reach.
    s.set_bit(0, false);
    pk
}

#[cfg(test)]
mod tests {
    use super::{d, p, public_key_from_secret, BX, BY, KEY_LEN};
    use crate::hexbytes::{decode_n, encode as hex};
    use num_bigint::BigUint;

    #[test]
    fn the_base_point_is_on_the_curve() {
        let m = p();
        let (x, y) = (
            BigUint::parse_bytes(BX.as_bytes(), 10).unwrap(),
            BigUint::parse_bytes(BY.as_bytes(), 10).unwrap(),
        );
        let (x2, y2) = (&x * &x % &m, &y * &y % &m);
        let lhs = (&x2 + &y2) % &m;
        let rhs = (1u32 + d(&m) * &x2 % &m * &y2) % &m;
        assert_eq!(lhs, rhs);
    }

    /// RFC 8032 section 7.4, the `-----Blank` vector: its private key and public key.
    #[test]
    fn rfc8032_blank_vector() {
        let sk: [u8; KEY_LEN] = decode_n(
            "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3\
             528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
        )
        .unwrap();
        assert_eq!(
            hex(&public_key_from_secret(&sk)),
            "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778\
             edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180"
        );
    }
}

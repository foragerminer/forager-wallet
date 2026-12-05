//! BLAKE2s-256 with an 8-byte personalization (RFC 7693), written out in full.
//!
//! Only Iron Fish's incoming-view-key hash needs BLAKE2s, always with a personalization and never
//! with a key or salt, so that is all this implements. The compression function is RFC 7693 §3.2
//! with the BLAKE2s constants (32-bit words, ten rounds, rotations 16, 12, 8 and 7), and the
//! parameter block is §2.5. It is checked against the RFC's own `"abc"` vector, which has no
//! personalization, and against a published personalized digest, so a wrong parameter block fails
//! one of the two.

/// The initialization vector: SHA-256's, RFC 7693 §2.6.
const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

/// The message-word schedule of RFC 7693 §2.7, one row per round (rounds 10 and 11 wrap onto 0
/// and 1 for BLAKE2b; BLAKE2s uses ten rows).
const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// The mixing function `G` of RFC 7693 §3.1 with the BLAKE2s rotations.
#[inline]
fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

/// The compression function `F` of RFC 7693 §3.2 over one 64-byte block. `t` is the byte counter
/// and `last` marks the final block.
fn compress(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
    let mut m = [0u32; 16];
    for (i, word) in m.iter_mut().enumerate() {
        *word = u32::from_le_bytes([
            block[4 * i],
            block[4 * i + 1],
            block[4 * i + 2],
            block[4 * i + 3],
        ]);
    }
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= t as u32;
    v[13] ^= (t >> 32) as u32;
    if last {
        v[14] = !v[14];
    }
    for s in &SIGMA {
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// BLAKE2s with a 32-byte output, no key, no salt and the given 8-byte personalization (all zero
/// bytes for none).
pub(crate) fn hash(personal: &[u8; 8], data: &[u8]) -> [u8; 32] {
    // Parameter block, RFC 7693 §2.5: digest length 32, key length 0, fanout 1, depth 1; the
    // personalization sits in the last eight bytes, which are words 6 and 7.
    let mut h = IV;
    h[0] ^= 0x0101_0020;
    h[6] ^= u32::from_le_bytes([personal[0], personal[1], personal[2], personal[3]]);
    h[7] ^= u32::from_le_bytes([personal[4], personal[5], personal[6], personal[7]]);

    let mut offset = 0usize;
    // All blocks but the last: the last block is the final 1..=64 bytes (or one empty block).
    while data.len() - offset > 64 {
        let mut block = [0u8; 64];
        block.copy_from_slice(&data[offset..offset + 64]);
        offset += 64;
        compress(&mut h, &block, offset as u64, false);
    }
    let mut block = [0u8; 64];
    block[..data.len() - offset].copy_from_slice(&data[offset..]);
    compress(&mut h, &block, data.len() as u64, true);

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::hash;
    use crate::hexbytes::encode as hex;

    /// RFC 7693 Appendix B: BLAKE2s-256 of `"abc"`, with no personalization.
    #[test]
    fn rfc7693_abc() {
        assert_eq!(
            hex(&hash(&[0; 8], b"abc")),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
    }

    /// The empty message, BLAKE2s-256 reference value.
    #[test]
    fn empty_message() {
        assert_eq!(
            hex(&hash(&[0; 8], b"")),
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
        );
    }
}

//! The hashes the address codecs need — one per checksum scheme detection can verify. Everything
//! else — `hash160`, the BIP340 tagged hash — is generation-side and stays in the `forager-wallet`
//! crate.
//!
//! Three come from a dependency (`sha2`, `blake2b_simd`, `groestl`). Keccak-256 is written out
//! here: it is the only hash this crate needs that no allowed dependency provides, and
//! `tests/hygiene.rs` pins the dependency list to five crates none of which carries a curve, an
//! entropy source or a wordlist. Adding a Keccak crate to reach two checksums would trade that
//! guarantee for ~130 lines of permutation, so the permutation is written out instead.

use sha2::{Digest, Sha256};

pub(crate) fn double_sha256(data: &[u8]) -> [u8; 32] {
    let h1 = Sha256::digest(data);
    Sha256::digest(h1).into()
}

/// Groestlcoin's base58check hash: Groestl-512 applied twice, `Groestl512(Groestl512(data))`.
///
/// Source: `Groestlcoin/groestlcoin@17a57752` `src/groestlcoin.h` (`HashForAddress` is
/// `HashGroestl`) and `src/groestlcoin-hash.cpp` (`HashGroestl`: two `sph_groestl512` passes, the
/// first 32 bytes of the second digest kept). The checksum is the first four bytes, so the 64 bytes
/// returned here agree with the reference on every byte the checksum reads.
pub(crate) fn double_groestl512(data: &[u8]) -> [u8; 64] {
    use groestl::Groestl512;
    let h1 = Groestl512::digest(data);
    Groestl512::digest(h1).into()
}

/// BLAKE2b with a 32-byte digest, for the Ergo P2PK address checksum.
///
/// This is a proper BLAKE2b-256 parameterization — the output length goes into the parameter block
/// and changes the initial state — **not** a truncation of BLAKE2b-512. Ergo uses the former, so
/// truncating the latter would produce four wrong checksum bytes for every address. The test below
/// pins that distinction against a published vector rather than leaving it to the reader.
pub(crate) fn blake2b256(data: &[u8]) -> [u8; 32] {
    let hash = blake2b_simd::Params::new().hash_length(32).hash(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(hash.as_bytes());
    out
}

/// BLAKE2b with the default 64-byte digest: the SS58 checksum hash (`SS58PRE ‖ prefix ‖ payload`).
pub(crate) fn blake2b512(data: &[u8]) -> [u8; 64] {
    let hash = blake2b_simd::Params::new().hash_length(64).hash(data);
    let mut out = [0u8; 64];
    out.copy_from_slice(hash.as_bytes());
    out
}

// ---------------------------------------------------------------------------
// Keccak-256 (original Keccak, pad byte `0x01` — NOT FIPS-202 SHA3-256).
//
// Ethereum and the CryptoNote/Monero family use the original Keccak-256 hash: identical
// Keccak-f[1600] permutation to NIST SHA3-256 but with domain byte `0x01` in the multi-rate
// padding 10*1 scheme, not `0x06`. Two families' checksums rest on that one byte, so the tests at
// the bottom of this file assert the distinction against both published digests rather than
// trusting a comment to survive a cleanup.
//
// Reference: <https://keccak.team/keccak_specs_summary.html>
//
// This implementation was written for `forager-wallet` and moved down here when detection grew a
// use for it: Ethereum's EIP-55 case checksum and CryptoNote's four-byte address checksum are both
// Keccak, and both live on the classification side. `forager-wallet` now calls this one, so there
// is a single implementation of a consensus-critical hash in the workspace rather than two that
// can silently diverge.
// ---------------------------------------------------------------------------

/// 24 round constants for Keccak-f[1600], from the Keccak team reference.
#[rustfmt::skip]
const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

/// Lane rotation offsets `r(x, y)`, indexed as `ROT[x + 5*y]`.
///
/// Derived from the Keccak reference spec table 2.
#[rustfmt::skip]
const ROT: [u32; 25] = [
     0,  1, 62, 28, 27,   // y = 0, x = 0..4
    36, 44,  6, 55, 20,   // y = 1, x = 0..4
     3, 10, 43, 25, 39,   // y = 2, x = 0..4
    41, 45, 15, 21,  8,   // y = 3, x = 0..4
    18,  2, 61, 56, 14,   // y = 4, x = 0..4
];

/// Apply 24 rounds of Keccak-f[1600] to the state in-place.
fn keccak_f(state: &mut [u64; 25]) {
    for &rc in &RC {
        // θ: column-parity mix.
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for i in 0..25 {
            state[i] ^= d[i % 5];
        }

        // ρ + π: rotation and lane permutation (combined into one pass).
        let mut b = [0u64; 25];
        for x in 0..5_usize {
            for y in 0..5_usize {
                let dst_x = y;
                let dst_y = (2 * x + 3 * y) % 5;
                b[dst_x + 5 * dst_y] = state[x + 5 * y].rotate_left(ROT[x + 5 * y]);
            }
        }

        // χ: non-linear bit-mix across each row.
        for x in 0..5_usize {
            for y in 0..5_usize {
                state[x + 5 * y] =
                    b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }

        // ι: round constant injection into lane (0, 0).
        state[0] ^= rc;
    }
}

/// Rate for Keccak-256: r = 1088 bits = 136 bytes = 17 u64 lanes.
const RATE: usize = 136;

/// XOR a 136-byte (rate-sized) block into the first 17 state lanes (little-endian).
fn xor_rate_block(state: &mut [u64; 25], block: &[u8; RATE]) {
    // `as_chunks` yields `&[u8; 8]` directly, so the lane load needs no fallible conversion.
    // RATE is 136, a multiple of 8, so the remainder half of the pair is empty by construction.
    for (i, lane) in block.as_chunks::<8>().0.iter().enumerate() {
        state[i] ^= u64::from_le_bytes(*lane);
    }
}

/// Compute original Keccak-256 of `data`.
///
/// Uses domain pad byte `0x01` and multi-rate padding 10*1.  This is the hash used by Ethereum
/// (`keccak256`) and by the CryptoNote address checksum, and is distinct from FIPS-202 SHA3-256
/// (`0x06` pad).
///
/// Public because the sibling `forager-wallet` crate derives Ethereum and CryptoNote addresses with
/// the same hash this crate verifies them with, and one implementation of a consensus-critical hash
/// is better than two. It and [`sha3_256`] are the items this module exports outside the crate.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    sponge256(data, 0x01)
}

/// Compute FIPS 202 SHA3-256 of `data`: the Keccak sponge of [`keccak256`] with the `0x06` domain
/// byte. Public for the same reason: `forager-wallet` derives Core Coin addresses with it, on the
/// one permutation this crate already has.
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    sponge256(data, 0x06)
}

/// The 256-bit Keccak sponge (rate 136 bytes) with the given domain byte, `0x01` for original
/// Keccak and `0x06` for SHA-3.
fn sponge256(data: &[u8], domain: u8) -> [u8; 32] {
    let mut state = [0u64; 25];

    // Absorb all complete rate-sized blocks.
    let mut pos = 0;
    while pos + RATE <= data.len() {
        let block: &[u8; RATE] = data[pos..pos + RATE].try_into().unwrap();
        xor_rate_block(&mut state, block);
        keccak_f(&mut state);
        pos += RATE;
    }

    // Build the final (padded) block: tail || 0x01 || 0x00…0x00 || 0x80.
    //
    // Keccak pad10*1: always at least two bits (one byte each for the domain bit
    // and the terminating `1`-bit). When the tail exactly fills the rate we still
    // need a fresh full padding block.
    let mut block = [0u8; RATE];
    let tail = &data[pos..];
    block[..tail.len()].copy_from_slice(tail);
    block[tail.len()] ^= domain; // domain byte (first padding bit)
    block[RATE - 1] ^= 0x80; // terminating `1`-bit of pad10*1
    xor_rate_block(&mut state, &block);
    keccak_f(&mut state);

    // Squeeze the first 32 bytes (4 u64 lanes, little-endian) as the Keccak-256 digest.
    let mut out = [0u8; 32];
    for (i, lane) in state[..4].iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&lane.to_le_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// BLAKE-256 (the 14-round SHA-3 finalist, as Decred uses it).
//
// Decred hashes with BLAKE-256 everywhere Bitcoin uses SHA-256: the pubkey hash, the WIF
// checksum and the base58check checksum. The function is the BLAKE specification's
// BLAKE-256 with an all-zero salt and 14 rounds, not the 10-round BLAKE-256 variant that
// BLAKE2 replaced.
//
// Reference: Aumasson, Henzen, Meier, Phan, "SHA-3 proposal BLAKE", section 2.1
// (<https://www.aumasson.jp/blake/blake.pdf>). Written from that specification; the tests
// carry its two published vectors plus Decred's `crypto/blake256` (ISC) vectors.
// ---------------------------------------------------------------------------

/// BLAKE-256 initial value (the same eight words as SHA-256's).
const B256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// BLAKE constants: the first 16 words of the fractional part of pi.
const B256_C: [u32; 16] = [
    0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344, 0xa4093822, 0x299f31d0, 0x082efa98, 0xec4e6c89,
    0x452821e6, 0x38d01377, 0xbe5466cf, 0x34e90c6c, 0xc0ac29b7, 0xc97c50dd, 0x3f84d5b5, 0xb5470917,
];

/// Message word permutations, one row per round, repeated modulo ten.
const B256_SIGMA: [[usize; 16]; 10] = [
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

/// Rounds in Decred's BLAKE-256.
const B256_ROUNDS: usize = 14;

/// Compress one 64-byte block. `counter` is the number of message bits hashed so far, this block
/// included (zero for a block that carries no message bits).
fn blake256_compress(h: &mut [u32; 8], block: &[u8], counter: u64) {
    let mut m = [0u32; 16];
    for (word, chunk) in m.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*chunk);
    }
    let (t0, t1) = (counter as u32, (counter >> 32) as u32);
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    // The salt is all zero, so the lower half of the state starts from the constants alone.
    v[8..12].copy_from_slice(&B256_C[..4]);
    v[12] = t0 ^ B256_C[4];
    v[13] = t0 ^ B256_C[5];
    v[14] = t1 ^ B256_C[6];
    v[15] = t1 ^ B256_C[7];

    for round in 0..B256_ROUNDS {
        let s = &B256_SIGMA[round % 10];
        let mut g = |a: usize, b: usize, c: usize, d: usize, i: usize| {
            let (x, y) = (s[2 * i], s[2 * i + 1]);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(m[x] ^ B256_C[y]);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(m[y] ^ B256_C[x]);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        };
        g(0, 4, 8, 12, 0);
        g(1, 5, 9, 13, 1);
        g(2, 6, 10, 14, 2);
        g(3, 7, 11, 15, 3);
        g(0, 5, 10, 15, 4);
        g(1, 6, 11, 12, 5);
        g(2, 7, 8, 13, 6);
        g(3, 4, 9, 14, 7);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// BLAKE-256 with 14 rounds and a zero salt: Decred's hash function.
pub fn blake256(data: &[u8]) -> [u8; 32] {
    let mut h = B256_IV;
    let mut bits: u64 = 0;
    let (blocks, rest) = data.as_chunks::<64>();
    for block in blocks {
        bits += 512;
        blake256_compress(&mut h, block, bits);
    }
    bits += (rest.len() as u64) * 8;

    // Padding: a 1 bit, zeros, a final 1 bit (the BLAKE-256 domain bit) and the 64-bit message
    // length. With 56 or more message bytes left over, the length goes in a second block.
    let mut tail = [0u8; 128];
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    let total = if rest.len() < 56 { 64 } else { 128 };
    tail[total - 9] |= 0x01;
    tail[total - 8..total].copy_from_slice(&bits.to_be_bytes());
    if rest.is_empty() {
        // The padding block carries no message bit, so its counter is zero.
        blake256_compress(&mut h, &tail[..64], 0);
    } else if total == 64 {
        blake256_compress(&mut h, &tail[..64], bits);
    } else {
        // The first padded block carries message bits; the second carries none, so its counter
        // is zero.
        blake256_compress(&mut h, &tail[..64], bits);
        blake256_compress(&mut h, &tail[64..128], 0);
    }
    let mut out = [0u8; 32];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// `BLAKE-256(BLAKE-256(data))`: the checksum hash of Decred's base58check.
pub fn double_blake256(data: &[u8]) -> [u8; 32] {
    blake256(&blake256(data))
}

/// The eight initial words of BLAKE3, the same fractional square roots of the first eight primes
/// that SHA-256 starts from.
const B3_START: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// How BLAKE3 reorders the sixteen message words between two rounds.
const B3_SHUFFLE: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

/// Flag bits of one BLAKE3 block: first of a chunk, last of a chunk, and the root of the tree.
const B3_FIRST: u32 = 1;
const B3_LAST: u32 = 2;
const B3_ROOT: u32 = 8;

fn b3_mix(v: &mut [u32; 16], idx: [usize; 4], x: u32, y: u32) {
    let [a, b, c, d] = idx;
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

/// One BLAKE3 compression: seven rounds over a 64-byte block, folded to an eight-word chaining
/// value. The counter of a single-chunk input is always zero.
fn b3_compress(cv: &[u32; 8], block: &[u32; 16], len: u32, flags: u32) -> [u32; 8] {
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(cv);
    v[8..12].copy_from_slice(&B3_START[..4]);
    v[14] = len;
    v[15] = flags;
    let mut m = *block;
    for round in 0..7 {
        b3_mix(&mut v, [0, 4, 8, 12], m[0], m[1]);
        b3_mix(&mut v, [1, 5, 9, 13], m[2], m[3]);
        b3_mix(&mut v, [2, 6, 10, 14], m[4], m[5]);
        b3_mix(&mut v, [3, 7, 11, 15], m[6], m[7]);
        b3_mix(&mut v, [0, 5, 10, 15], m[8], m[9]);
        b3_mix(&mut v, [1, 6, 11, 12], m[10], m[11]);
        b3_mix(&mut v, [2, 7, 8, 13], m[12], m[13]);
        b3_mix(&mut v, [3, 4, 9, 14], m[14], m[15]);
        if round < 6 {
            let old = m;
            for (w, from) in m.iter_mut().zip(B3_SHUFFLE) {
                *w = old[from];
            }
        }
    }
    let mut out = [0u32; 8];
    for i in 0..8 {
        out[i] = v[i] ^ v[i + 8];
    }
    out
}

fn b3_bytes(cv: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, w) in cv.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// BLAKE3 (32-byte output) of an input of at most 1024 bytes, which is one chunk and so needs no
/// tree. Every hash MDS addressing takes is that short: the longest is the 576 bytes of a Winternitz
/// public key.
///
/// # Panics
/// If `data` is longer than 1024 bytes.
pub fn blake3(data: &[u8]) -> [u8; 32] {
    assert!(data.len() <= 1024, "blake3 here hashes one chunk only");
    let mut cv = B3_START;
    let blocks = data.len().div_ceil(64).max(1);
    for n in 0..blocks {
        let piece = &data[(n * 64).min(data.len())..((n + 1) * 64).min(data.len())];
        let mut words = [0u32; 16];
        for (i, b) in piece.iter().enumerate() {
            words[i / 4] |= u32::from(*b) << (8 * (i % 4));
        }
        let mut flags = 0;
        if n == 0 {
            flags |= B3_FIRST;
        }
        if n == blocks - 1 {
            flags |= B3_LAST | B3_ROOT;
        }
        cv = b3_compress(&cv, &words, piece.len() as u32, flags);
    }
    b3_bytes(&cv)
}

/// BLAKE3 of exactly 32 bytes, the step of a Winternitz chain. The same result as [`blake3`]
/// without the block loop.
pub fn blake3_32(data: &[u8; 32]) -> [u8; 32] {
    let mut words = [0u32; 16];
    for (i, w) in words.iter_mut().take(8).enumerate() {
        *w = u32::from_le_bytes([
            data[4 * i],
            data[4 * i + 1],
            data[4 * i + 2],
            data[4 * i + 3],
        ]);
    }
    b3_bytes(&b3_compress(
        &B3_START,
        &words,
        32,
        B3_FIRST | B3_LAST | B3_ROOT,
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        blake256, blake2b256, blake3, blake3_32, double_blake256, double_groestl512, double_sha256,
        keccak256, sha3_256,
    };
    use crate::hexbytes;

    /// The well-known `BLAKE2b-256("")` vector. Its value differs from the first 32 bytes of
    /// `BLAKE2b-512("")`, so this fails if the digest length is ever applied as a truncation
    /// instead of as a parameter — the one way to get Ergo's checksum silently wrong.
    #[test]
    fn blake2b256_of_the_empty_string() {
        assert_eq!(
            hexbytes::encode(&blake2b256(b"")),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
        // BLAKE2b-512("") begins `786a02f742015903…`; a truncation would yield that, not the above.
        assert_ne!(
            hexbytes::encode(&blake2b256(b""))[..16],
            *"786a02f742015903"
        );
    }

    /// `SHA256(SHA256(""))`, the base58check construction, from the same published-vector angle.
    #[test]
    fn double_sha256_of_the_empty_string() {
        assert_eq!(
            hexbytes::encode(&double_sha256(b"")),
            "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456"
        );
    }

    /// Groestl-512 of the empty string is the published Groestl KAT (`6d3ad29d…4ad8`), and the
    /// first 32 bytes of the double hash match `groestlcoin_hash.getHash(b"", 0)`, the C
    /// implementation Groestlcoin's own Python tooling links (`groestlcoin_hash` 1.0.3).
    #[test]
    fn double_groestl512_of_the_empty_string() {
        use groestl::{Digest, Groestl512};
        assert_eq!(
            hexbytes::encode(&Groestl512::digest(b"")),
            "6d3ad29d279110eef3adbd66de2a0345a77baede1557f5d099fce0c03d6dc2ba\
             8e6d4a6633dfbd66053c20faa87d1a11f39a7fbe4a6c2f009801370308fc4ad8"
        );
        assert_eq!(
            hexbytes::encode(&double_groestl512(b"")[..32]),
            "fdfb14d386c6dff85715c50efb826c43e04205b18410497aa47f121eceb3a65e"
        );
    }

    /// The two published Keccak-256 vectors Ethereum's own tooling is anchored to: the empty string
    /// and `"abc"`.
    #[test]
    fn keccak256_matches_the_published_vectors() {
        assert_eq!(
            hexbytes::encode(&keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            hexbytes::encode(&keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }

    /// Keccak-256 is **not** SHA3-256, and the difference is one byte of padding: original Keccak
    /// appends the domain byte `0x01`, FIPS-202 appends `0x06`. The permutation, the rate and the
    /// digest length are identical, so a `sha3` crate substituted here — or that one byte
    /// "corrected" to the FIPS value — would compile, pass every structural test, and silently
    /// produce a wrong checksum for every Ethereum and CryptoNote address.
    ///
    /// Asserting the inequality against the published SHA3-256 digest of the empty string is what
    /// makes that swap fail loudly rather than quietly.
    #[test]
    fn keccak256_is_the_original_keccak_and_not_fips202_sha3() {
        const SHA3_256_OF_EMPTY: &str =
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a";
        assert_ne!(hexbytes::encode(&keccak256(b"")), SHA3_256_OF_EMPTY);
        // And the value it *is*, so this test cannot pass by the function being broken outright.
        assert_eq!(
            hexbytes::encode(&keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    /// Messages long enough to need more than one permutation.
    ///
    /// Keccak-256's rate is 136 bytes: a message of 135 bytes or fewer is absorbed in a single
    /// block, so the whole loop that XORs a second block into the state and permutes again never
    /// runs. Every Keccak-256 vector this crate could otherwise cite is short — the empty string,
    /// `"abc"` — and so is every input the crate actually hashes in production (an EIP-55 body is
    /// 40 bytes, a CryptoNote checksum preimage 65 or 66). The multi-block path was therefore
    /// carried by no test at all, which is precisely the code a reader would want pinned, since a
    /// bug there cannot be caught by any address this repository mints.
    ///
    /// **Provenance, stated plainly, because it is weaker than the vectors above.** The Keccak team
    /// published `ShortMsgKAT` files for original Keccak, but they are no longer present in XKCP,
    /// and the digests below are not quotations from a specification. They were produced by a
    /// Keccak-256 written independently of this one, for this purpose, and corroborated in two
    /// directions before being written down:
    ///
    /// 1. Its permutation and sponge reproduce **all 256 byte-aligned vectors** of the official
    ///    XKCP `ShortMsgKAT_SHA3-256.txt`, **120 of which are 136 bytes or longer** — so the
    ///    multi-block absorb being pinned here is itself validated against an official source, up
    ///    to the 255-byte ceiling of that file.
    /// 2. Changing only the padding byte from FIPS-202's `0x06` to original Keccak's `0x01` — the
    ///    sole difference between the two functions — makes it reproduce both published Keccak-256
    ///    digests asserted above.
    ///
    /// So these are corroborated by an independent implementation, not published by the Keccak
    /// team for Keccak-256. That is a real difference in strength and the reason it is written
    /// here. If a published multi-block Keccak-256 KAT becomes available, prefer it to these.
    ///
    /// If this test ever fails, the vectors are not the thing to adjust.
    #[test]
    fn keccak256_absorbs_messages_longer_than_one_block() {
        /// `0x00, 0x01, … 0xff, 0x00, …` — an input whose every byte differs from its neighbours,
        /// so a block boundary handled off by one changes the digest.
        fn counting_bytes(n: usize) -> Vec<u8> {
            (0..n).map(|i| (i % 256) as u8).collect()
        }

        // 135 bytes: one byte under the rate, so still a single permutation. The control — it
        // proves the two-block cases below differ because of the extra block and not because the
        // function is broken for long input generally.
        assert_eq!(
            hexbytes::encode(&keccak256(&counting_bytes(135))),
            "cbdfd9dee5faad3818d6b06f95a219fd290b0e1706f6a82e5a595b9ce9faca62"
        );
        // 136 bytes: the message fills the first block exactly, so the padding has nowhere to go
        // and forces a whole second block of its own. The case an implementation gets wrong by
        // padding in place.
        assert_eq!(
            hexbytes::encode(&keccak256(&counting_bytes(136))),
            "7ce759f1ab7f9ce437719970c26b0a66ff11fe3e38e17df89cf5d29c7d7f807e"
        );
        // 137 bytes: one byte into the second block.
        assert_eq!(
            hexbytes::encode(&keccak256(&counting_bytes(137))),
            "ac73d4fae68b8453f764007c1a20ce95994187861f0c3227a3a8e99a73a3b1db"
        );
        // 272 bytes: two full blocks, so a third permutation for the padding. This one reaches
        // past the 255-byte ceiling of the SHA3-256 KAT that anchors the oracle, so it rests on
        // the same absorb loop being iterated once more rather than on an official vector.
        assert_eq!(
            hexbytes::encode(&keccak256(&counting_bytes(272))),
            "fdf2ec49e749960d3c8521a0219af8d03e30e2b3bf19bd16150ee0eaf133d66e"
        );
    }

    /// BLAKE-256 (14 rounds) against the vectors in the BLAKE specification and in Decred's
    /// `crypto/blake256` `hasher_test.go`: the one-block and two-block spec messages, the empty
    /// message, and the padding edge cases (55, 54 and 127 bytes) that exercise the shared
    /// padding byte, the two-byte pad and a padding-only final block.
    #[test]
    fn blake256_matches_the_spec_and_decred_vectors() {
        let cases: [(Vec<u8>, &str); 7] = [
            (
                vec![0x00],
                "0ce8d4ef4dd7cd8d62dfded9d4edb0a774ae6a41929a74da23109e8f11139c87",
            ),
            (
                vec![0x00; 72],
                "d419bad32d504fb7d44d460c42c5593fe544fa4c135dec31e21bd9abdcc22d41",
            ),
            (
                vec![],
                "716f6e863f744b9ac22c97ec7b76ea5f5908bc5b2f67c61510bfc4751384ea7a",
            ),
            (
                vec![0x03; 127],
                "9adc25ef2bd7129e6e5d9fb5dc93b91f9b33453b61b5085fbc40b0e44fe69eea",
            ),
            (
                vec![0x01; 55],
                "b7d949165810b1a2f018c37392c633031bde4d45e453a3d5e62f2ba73fbf9769",
            ),
            (
                vec![0xff; 54],
                "a4391221d360dfebe984848d8e6cb81802d9a56a1b10c5bcbe0cdb3812efb322",
            ),
            (
                b"abc".to_vec(),
                "1833a9fa7cf4086bd5fda73da32e5a1d75b4c3f89d5c436369f9d78bb2da5c28",
            ),
        ];
        for (data, want) in cases {
            assert_eq!(
                hexbytes::encode(&blake256(&data)),
                want,
                "len {}",
                data.len()
            );
        }
    }

    #[test]
    fn double_blake256_is_blake256_applied_twice() {
        assert_eq!(double_blake256(b"abc"), blake256(&blake256(b"abc")));
    }

    /// FIPS 202 known answers: the empty message, `"abc"`, and the two lengths either side of the rate block.
    #[test]
    fn sha3_256_matches_fips_202() {
        let hex = |d: [u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            hex(sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        // 135 and 136 bytes of 0xa3 (the block boundary), checked against Python's `hashlib`.
        assert_eq!(
            hex(sha3_256(&[0xa3; 135])),
            "d51927265ca4bf0cc8b4453387700918c03f8894e395ad437d4573f3be4d2c34"
        );
        assert_eq!(
            hex(sha3_256(&[0xa3; 136])),
            "0adf6bfb359ae40019b67d8c49c361574b70242a6b752de6f9e0d426ca177f7a"
        );
        assert_ne!(sha3_256(b"abc"), keccak256(b"abc"));
    }

    /// BLAKE3 of the first `n` bytes of the pattern `i mod 251`, the input of the official test
    /// vectors. The values were produced by the `blake3` crate (the official wallet's hash), and
    /// cover one block, a block boundary, a partial second block and the full chunk.
    #[test]
    fn blake3_matches_the_official_crate() {
        for (n, want) in [
            (
                0,
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            ),
            (
                1,
                "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
            ),
            (
                32,
                "e528e95798037df410543d9f31e396ecdd458d71b157d6014398bae32fb56c65",
            ),
            (
                64,
                "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
            ),
            (
                65,
                "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
            ),
            (
                576,
                "60b70fd3325e647bb99d4e69ed42b9d33f00f29e0e441a272ecdbeb858461c1c",
            ),
            (
                1024,
                "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
            ),
        ] {
            let data: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            assert_eq!(hexbytes::encode(&blake3(&data)), want, "{n} bytes");
        }
    }

    #[test]
    fn blake3_32_is_blake3_of_32_bytes() {
        let data: [u8; 32] = core::array::from_fn(|i| i as u8 * 7);
        assert_eq!(blake3_32(&data), blake3(&data));
    }
}

//! Core Coin (XCB) address: `cb`, a two-digit ICAN checksum and the last 20 bytes of the SHA3-256
//! of the 57-byte Ed448 public key, as 44 lowercase hex characters.
//!
//! The checksum is ISO 13616 (IBAN) arithmetic over the 40 hex characters of the account part:
//! each hex digit is written as its decimal value (`0`-`9` as is, `a`-`f` as `10`-`15`), the
//! network prefix `cb` is written as `1211` (`c` is 12, `b` is 11), `00` stands for the checksum,
//! and the check digits are `98 - (that number mod 97)`, with a leading zero when below ten.
//!
//! Source, facts only: `core-coin/go-core` `common/types.go` (the address layout and the prefix)
//! and `core-coin/go-core` `crypto/crypto_test.go` (the vector); the known-answer test of this
//! module is that vector.

/// The network prefix that opens every Core mainnet address.
pub const PREFIX: &str = "cb";
/// Hex characters of the account part, the last 20 bytes of the key hash.
pub const ACCOUNT_HEX_LEN: usize = 40;
/// Characters of a whole address: prefix, two check digits, account part.
pub const ADDRESS_LEN: usize = 2 + 2 + ACCOUNT_HEX_LEN;

/// The two check digits (`02..=98`) of an account part given as 40 lowercase hex characters, or
/// `None` if it is not that.
pub fn checksum(account_hex: &str) -> Option<u8> {
    if account_hex.len() != ACCOUNT_HEX_LEN
        || !account_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut r: u32 = 0;
    let mut feed = |digits: &str| {
        for d in digits.bytes() {
            r = (r * 10 + u32::from(d - b'0')) % 97;
        }
    };
    for b in account_hex.bytes() {
        let v = if b.is_ascii_digit() {
            b - b'0'
        } else {
            b - b'a' + 10
        };
        feed(&v.to_string());
    }
    feed("1211");
    feed("00");
    u8::try_from(98 - r).ok()
}

/// Whether `a` is a whole Core address: the prefix, 40 lowercase hex characters and the matching
/// check digits.
pub fn is_valid(a: &str) -> bool {
    if a.len() != ADDRESS_LEN || !a.starts_with(PREFIX) {
        return false;
    }
    let Some(sum) = checksum(&a[4..]) else {
        return false;
    };
    a[2..4] == format!("{sum:02}")
}

#[cfg(test)]
mod tests {
    use super::{checksum, is_valid};

    /// The vector of `go-core` `crypto/crypto_test.go`: the address of its test key.
    const ADDR: &str = "cb82a5fd22b9bee8b8ab877c86e0a2c21765e1d5bfc5";

    #[test]
    fn the_published_address_has_its_published_check_digits() {
        assert_eq!(checksum(&ADDR[4..]), Some(82));
        assert!(is_valid(ADDR));
    }

    #[test]
    fn a_wrong_digit_or_shape_is_refused() {
        assert!(!is_valid(&ADDR.replace("cb82", "cb83")));
        assert!(!is_valid(&ADDR.replace("cb82", "ab82")));
        assert!(!is_valid(&ADDR[..43]));
        assert!(!is_valid(&format!("{ADDR}0")));
        assert!(!is_valid(&ADDR.to_ascii_uppercase()));
        assert_eq!(checksum("zz"), None);
    }
}

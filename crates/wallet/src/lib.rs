//! **Multi-coin secp256k1 payout-address keygen.**
//!
//! Supports Taproot (Pearl, Bitcoin P2TR), SegWit v0 P2WPKH (Bitcoin, Litecoin, …), P2PKH
//! (Dogecoin, Ravencoin, …), and Ethereum-family (ETC, ETH, …) payout addresses derived from a
//! random secp256k1 private key.  The coin table lives in [`coins`]; use [`supported()`] to
//! enumerate available coins, [`generate()`] to mint a fresh wallet, or
//! [`address_from_secret()`] / [`address_from_secret_kind()`] to derive an address from an
//! existing private key.
//!
//! Every address codec (bech32/bech32m, base58check, cashaddr, CryptoNote, EIP-55) is implemented
//! here against public BIP/EIP specs and gated against canonical known-answer tests.  secp256k1
//! point arithmetic is delegated to [`k256`](https://docs.rs/k256) (RustCrypto: pure Rust, audited,
//! constant-time scalar math) rather than hand-rolled; the BIP340/341 x-only and Taproot-tweak
//! *conventions* on top of it still live in [`curves::secp256k1`].  Ed25519 (CryptoNote) remains a
//! local clean-room implementation.
//!
//! ## HD (BIP39/BIP44) mode
//! The opt-in [`hd`] module adds standard hierarchical-deterministic keygen (BIP39 mnemonic →
//! BIP44 `m/44'/coin'/account'/0/index` → transparent P2PKH address + WIF) for the
//! Bitcoin/Zcash-family base58 coins, so the printed address is exactly what a standard BIP44
//! wallet reproduces from the same phrase.  It is *additive* — the single-key API above is
//! unchanged.  A phrase this crate *mints* is 24 words (256-bit entropy); a phrase it *accepts*
//! may be any length BIP39 defines (12/15/18/21/24).  The mnemonic↔seed half is this crate's own
//! clean-room [`bip39`]; BIP32 CKDpriv is delegated to the well-audited `bip32` crate (pure-Rust
//! `k256` backend); and this crate's own curve stays the single-key authority.
//!
//! ## Back-compat Pearl API
//! The original Pearl-only helpers ([`address_from_privkey`], [`address_from_hex`],
//! [`generate_pearl`]) remain public for callers that predate the generic API.

#![forbid(unsafe_code)]

pub mod bip39;
mod blake2s;
pub mod cli;
mod curves;
mod families;
mod hash;
pub mod hd;
mod mnemonic;
mod nock;
mod poseidon2b;
mod ripemd160;
mod secret;
// Two word lists, deliberately named so they cannot be confused: `wordlist_en` is Monero's
// 1626-word CryptoNote list (used by `mnemonic`), `wordlist_bip39_en` is the BIP-39 2048-word
// list (used by `bip39`). They share a language and nothing else.
mod wordlist_bip39_en;
mod wordlist_en;
mod wordlist_zano_en;

// Address classification and the coin table live in the `wallet-addr` crate, which deliberately
// depends on no curve, entropy or mnemonic code. They are re-exported here so that every existing
// `forager_wallet::…` path — and every intra-crate `crate::codec::` / `crate::coins::` / `crate::hexbytes::`
// reference — keeps resolving unchanged. See the repository README.
pub use forager_addr::{check, coins, detect_family, family_name, validate, Family, Verdict};
pub(crate) use forager_addr::{codec, hexbytes};

/// Which network an address targets (selects version bytes / HRP / prefix).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// Mainnet.
    Mainnet,
    /// Testnet.
    Testnet,
}

impl Network {
    /// Pearl bech32m HRP for this network (back-compat; Pearl-specific).
    pub fn hrp(self) -> &'static str {
        match self {
            Network::Mainnet => "prl",
            Network::Testnet => "tprl",
        }
    }
}

/// Standard secret-key encoding for a coin family.
// `MoneroMnemonic` carries a 25-element `[String; 25]`, so it is intentionally much larger than the
// other (single-`String`) variants.  Boxing it would buy nothing: a `Wallet` is minted only at
// keygen, never in a hot path or large collection.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretStd {
    /// Wallet Import Format (base58check) for P2PKH / SegWit v0 coins.
    Wif(String),
    /// `0x`-prefixed 64-char lowercase hex (Ethereum-family coins).
    EthHex(String),
    /// Monero full-wallet restore secret (CryptoNote coins): the 25-word English seed phrase
    /// (which encodes the private spend seed) plus the deterministic private view key as hex.
    MoneroMnemonic {
        /// The 25 English mnemonic words (24 data words + 1 checksum word).
        words: [String; 25],
        /// The deterministic private **view** key as 64-char lowercase hex.
        view_key_hex: String,
    },
    /// Raw 64-char lowercase hex without prefix (Taproot coins).
    RawHex(String),
    /// A BIP39 phrase, the wallet's restore secret (Nockchain): 24 words when this crate minted
    /// it, space-separated. The 64-char hex [`Wallet::secret_hex`] is the master secret key it
    /// derives, which the official wallet cannot import on its own.
    Mnemonic(String),
    /// A Tari CipherSeed: 24 words from the English list, space-separated. **Not BIP39**: the
    /// words encipher the seed's birthday, entropy and MAC, and only Tari wallets read them. The
    /// 32-char hex [`Wallet::secret_hex`] is the seed's 16 bytes of entropy, which alone fix the
    /// keys but which the official wallet cannot import.
    TariSeed(String),
    /// A Zano seed phrase: 26 words from Zano's own 1626-word list (not Monero's, not BIP39),
    /// space-separated, the secret the official wallet restores from. The 64-char hex
    /// [`Wallet::secret_hex`] is the 32-byte seed the first 24 words carry, which re-derives the
    /// address here but which no Zano wallet imports.
    ZanoSeed(String),
}

/// A generated or derived payout wallet.
#[derive(Debug, Clone)]
pub struct Wallet {
    /// Ticker of the coin this wallet was generated for (e.g. `"pearl"`, `"btc"`).
    pub coin: &'static str,
    /// Payout address in the coin's canonical encoding.
    pub address: String,
    /// Raw 32-byte secp256k1 private key (back this up — it controls the funds).
    pub privkey: [u8; 32],
    /// Private key as 64-char lowercase hex (no prefix).
    pub secret_hex: String,
    /// Private key in the coin's standard secret encoding (WIF, EthHex, or RawHex).
    pub secret_std: SecretStd,
}

/// Errors from key parsing / generation.
#[derive(Debug, PartialEq, Eq)]
pub enum WalletError {
    /// A private-key hex string was not exactly 64 hex chars / 32 bytes, or non-hex.
    BadPrivKeyHex,
    /// The private key was zero or ≥ the curve order (not a valid scalar).
    PrivKeyOutOfRange,
    /// The OS entropy source failed.
    Entropy,
    /// The requested ticker is not in the coin table.
    UnknownCoin(String),
    /// The coin does not support testnet (its testnet params are `None`).
    UnsupportedTestnet,
    /// A runtime `family:params` coin token was malformed (carries the parser message).
    BadCoinToken(String),
    /// A BIP39 phrase was rejected (carries the specific word, position or count).
    BadMnemonic(String),
    /// A Tari secret was not 32 hex characters (the CipherSeed's 16 bytes of entropy).
    BadTariEntropy,
    /// A QRL secret was not a 102-hex-character extended seed (hexseed) whose descriptor names
    /// XMSS, a known hash and an even tree height from 2 to 18.
    BadQrlSeed,
    /// A valid secp256k1 key whose Quai address (carried) is outside the Cyprus1 zone or in the Qi
    /// ledger, so a Cyprus1 Quai pool cannot pay it.
    QuaiOutOfScope(String),
}

impl std::fmt::Display for WalletError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalletError::BadPrivKeyHex => {
                f.write_str("private key must be 64 hex characters (32 bytes) or a WIF")
            }
            WalletError::PrivKeyOutOfRange => {
                f.write_str("private key out of range (must be 1..n-1)")
            }
            WalletError::Entropy => f.write_str("failed to read OS entropy"),
            WalletError::UnknownCoin(t) => write!(f, "unknown coin ticker: {t}"),
            WalletError::UnsupportedTestnet => {
                f.write_str("this coin does not support testnet addresses")
            }
            WalletError::BadCoinToken(m) => write!(f, "bad coin token: {m}"),
            WalletError::BadMnemonic(m) => write!(f, "invalid mnemonic: {m}"),
            WalletError::QuaiOutOfScope(a) => write!(
                f,
                "this key's Quai address {a} is not a Cyprus1 Quai-ledger address (it needs first \
                 byte 0x00 and second byte below 0x80), so a Quai pool cannot pay it. Generate a \
                 key with `new --coin quai`, which only prints one that qualifies"
            ),
            WalletError::BadQrlSeed => f.write_str(
                "a QRL secret is the 102-hex-character hexseed (3-byte descriptor, 48-byte seed) \
                 of an XMSS tree with SHA2-256, SHAKE128 or SHAKE256 and an even height from 2 to 18",
            ),
            WalletError::BadTariEntropy => f.write_str(
                "a Tari secret is the seed entropy, 32 hex characters (16 bytes); restore the \
                 24 words with --mnemonic",
            ),
        }
    }
}

impl std::error::Error for WalletError {}

// ---------------------------------------------------------------------------
// Generic public API.
// ---------------------------------------------------------------------------

/// Return all coins supported by the wallet crate.
pub fn supported() -> &'static [coins::CoinSpec] {
    coins::COINS
}

/// Resolve a `--coin` argument to a [`coins::CoinSpec`].
///
/// A plain ticker (`btc`, `xdag`) hits the KAT-gated [`COINS`] table.  A `family:params` token
/// (contains `:`) is parsed on the fly via [`coins::parse_token`] — an UNVERIFIED ad-hoc spec the
/// caller must flag (see [`is_custom_token`]).  Anything else is [`WalletError::UnknownCoin`].
pub(crate) fn resolve_spec(coin: &str) -> Result<coins::CoinSpec, WalletError> {
    if let Some(s) = coins::lookup(coin) {
        return Ok(*s);
    }
    if coin.contains(':') {
        return coins::parse_token(coin).map_err(WalletError::BadCoinToken);
    }
    Err(WalletError::UnknownCoin(coin.into()))
}

/// Whether a `--coin` argument is a runtime `family:params` token rather than a table ticker.
/// Runtime tokens are UNVERIFIED (no KAT) — callers print a warning before trusting the address.
pub fn is_custom_token(coin: &str) -> bool {
    coins::lookup(coin).is_none() && coin.contains(':')
}

/// Derive the payout address and secret encoding for `coin` from a 64-hex-char private key.
///
/// For SegWit v0 coins the default (non-legacy) path produces a bech32 P2WPKH address.
/// Use [`address_from_secret_kind`] with `legacy = true` to get the P2PKH form instead.
pub fn address_from_secret(
    coin: &str,
    secret_hex: &str,
    net: Network,
) -> Result<Wallet, WalletError> {
    address_from_secret_kind(coin, secret_hex, net, false)
}

/// Like [`address_from_secret`] but `legacy = true` selects the P2PKH address form for
/// dual-address SegWit v0 coins (ignored for other families).
pub fn address_from_secret_kind(
    coin: &str,
    secret_hex: &str,
    net: Network,
    legacy: bool,
) -> Result<Wallet, WalletError> {
    let spec = resolve_spec(coin)?;
    // A Parano1d master secret is not a secp256k1 scalar: every 32-byte string is one, the zero
    // string included, so no range check applies. It is read the way the official import reads it.
    if spec.family() == Family::Noid {
        let master =
            families::noid::parse_master_secret(secret_hex).ok_or(WalletError::BadPrivKeyHex)?;
        return Ok(noid_wallet(&spec, &master));
    }
    // A Proxima secret is an Ed25519 seed: any 32 bytes, so no range applies. The key store's
    // 64-byte `seed || public key` form is read too.
    if spec.family() == Family::Proxima {
        let seed = families::proxima::parse_secret(secret_hex).ok_or(WalletError::BadPrivKeyHex)?;
        return Ok(proxima_wallet(&spec, &seed));
    }
    // A Midstate secret is the entropy of a 24-word phrase (64 hex), with an optional `@height`.
    if spec.family() == Family::Midstate {
        let (entropy, height) =
            families::midstate::parse_secret(secret_hex).ok_or(WalletError::BadPrivKeyHex)?;
        let phrase = bip39::entropy_to_phrase(&*entropy)
            .map_err(|e| WalletError::BadMnemonic(e.to_string()))?;
        return midstate_wallet(&spec, &phrase, height);
    }
    // A Core private key is a 57-byte Ed448 key, 114 hex characters.
    if spec.family() == Family::Core {
        let sk = families::core::parse_secret(secret_hex).ok_or(WalletError::BadPrivKeyHex)?;
        return Ok(core_wallet(&spec, &sk));
    }
    // An Iron Fish spending key is any 32 bytes, written as 64 hex.
    if spec.family() == Family::IronFish {
        let sk = families::ironfish::parse_secret(secret_hex).ok_or(WalletError::BadPrivKeyHex)?;
        return ironfish_wallet(&spec, &sk);
    }
    // A Snap secret is an Ed25519 seed, as 64 hex characters or as Snap's own base-36 text.
    if spec.family() == Family::Snap {
        let seed = families::snap::parse_secret(secret_hex).ok_or(WalletError::BadPrivKeyHex)?;
        return Ok(snap_wallet(&spec, &seed));
    }
    // A NEB seed is any 32 bytes: an RFC 8032 Ed25519 seed has no range, and the official wallet
    // applies no check, so none applies here either.
    if spec.family() == Family::Neb {
        let seed = families::neb::parse_seed(secret_hex).ok_or(WalletError::BadPrivKeyHex)?;
        return Ok(neb_wallet(&spec, &seed));
    }
    // A Nockchain master secret key is a scalar of its own curve, range-checked against that
    // curve's order and not secp256k1's.
    if spec.family() == Family::Nock {
        let sk =
            families::nock::parse_secret_key(secret_hex).ok_or(WalletError::PrivKeyOutOfRange)?;
        return nock_wallet(&spec, &sk, None);
    }
    // Likewise a Quantus seed: any 32 bytes are a valid ML-DSA-87 seed.
    if spec.family() == Family::Quantus {
        let seed = families::quantus::parse_seed(secret_hex).ok_or(WalletError::BadPrivKeyHex)?;
        return Ok(quantus_wallet(&spec, &seed));
    }
    // A Xelis private key is a curve25519 scalar, little-endian, range-checked against that group's
    // order and not secp256k1's.
    if spec.family() == Family::Xelis {
        let sk = families::xelis::parse_secret_key(secret_hex).ok_or(WalletError::BadPrivKeyHex)?;
        return xelis_wallet(&spec, &sk, net);
    }
    // A Zano secret given as hex is the 32-byte seed its phrase carries; the phrase itself goes
    // through `address_from_mnemonic`. The address is the normal (`Zx…`) one.
    if spec.family() == Family::Zano {
        if net == Network::Testnet {
            return Err(WalletError::UnsupportedTestnet);
        }
        let mut seed =
            hexbytes::decode_n::<32>(secret_hex.trim()).ok_or(WalletError::BadPrivKeyHex)?;
        let w = zano_wallet(&spec, &seed, false, None);
        zeroize::Zeroize::zeroize(&mut seed);
        return Ok(w);
    }
    // A QRL secret is the 51-byte extended seed (hexseed). The address form is the same on every
    // network, so `net` changes nothing.
    if spec.family() == Family::Qrl {
        let mut seed =
            families::qrl::parse_extended_seed(secret_hex).ok_or(WalletError::BadQrlSeed)?;
        let w = qrl_wallet(&spec, &seed);
        zeroize::Zeroize::zeroize(&mut seed);
        return w;
    }
    // A Tari secret is the CipherSeed's 16 bytes of entropy, from which both keys are hashed.
    if spec.family() == Family::Tari {
        if net == Network::Testnet {
            return Err(WalletError::UnsupportedTestnet);
        }
        let mut entropy =
            families::tari::parse_entropy(secret_hex).ok_or(WalletError::BadTariEntropy)?;
        let w = tari_wallet(&spec, &entropy, None);
        zeroize::Zeroize::zeroize(&mut entropy);
        return Ok(w);
    }
    // A Groestlcoin WIF carries a double-Groestl-512 checksum, so the SHA256d WIF reader in
    // `parse_secret` cannot read it, and a Bitcoin WIF is refused rather than guessed at.
    let priv32 = if matches!(spec.params, coins::FamilyParams::Groestlcoin) {
        let s = secret_hex.trim();
        hexbytes::decode_n::<32>(s)
            .or_else(|| families::groestlcoin::from_wif(s))
            .ok_or(WalletError::BadPrivKeyHex)?
    } else if spec.family() == Family::Decred {
        // A Decred WIF has its own two-byte prefix, a signature-type byte and a BLAKE-256
        // checksum, so the generic WIF reader cannot take it.
        parse_decred_secret(secret_hex)?
    } else {
        parse_secret(secret_hex)?
    };
    let d = curves::secp256k1::scalar_in_range(&priv32)?;
    build_wallet(&spec, &d, &priv32, net, legacy)
}

/// Generate a fresh payout [`Wallet`] for `coin` on `net` from OS entropy.
pub fn generate(coin: &str, net: Network) -> Result<Wallet, WalletError> {
    let spec = resolve_spec(coin)?;
    if spec.family() == Family::Noid {
        // 32 uniform bytes, as the official wallet's "Create a new 256-bit key" draws them
        // (`Keystore::create_plain`). No rejection sampling: there is no range to sample into.
        let mut master = [0u8; 32];
        getrandom::fill(&mut master).map_err(|_| WalletError::Entropy)?;
        let w = noid_wallet(&spec, &master);
        zeroize::Zeroize::zeroize(&mut master);
        return Ok(w);
    }
    if spec.family() == Family::Proxima {
        // 32 uniform bytes, as the key store draws an Ed25519 seed. No rejection sampling.
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| WalletError::Entropy)?;
        let w = proxima_wallet(&spec, &seed);
        zeroize::Zeroize::zeroize(&mut seed);
        return Ok(w);
    }
    if spec.family() == Family::Midstate {
        // 256 bits of entropy become a 24-word BIP39 phrase, which the official wallet imports.
        let mut entropy = [0u8; 32];
        getrandom::fill(&mut entropy).map_err(|_| WalletError::Entropy)?;
        let phrase = bip39::entropy_to_phrase(&entropy);
        zeroize::Zeroize::zeroize(&mut entropy);
        let phrase = phrase.map_err(|e| WalletError::BadMnemonic(e.to_string()))?;
        return midstate_wallet(&spec, &phrase, families::midstate::DEFAULT_HEIGHT);
    }
    if spec.family() == Family::Core {
        // 57 uniform bytes, as an Ed448 private key is drawn. No rejection sampling.
        let mut sk = [0u8; curves::ed448::KEY_LEN];
        getrandom::fill(&mut sk).map_err(|_| WalletError::Entropy)?;
        let w = core_wallet(&spec, &sk);
        zeroize::Zeroize::zeroize(&mut sk);
        return Ok(w);
    }
    if spec.family() == Family::IronFish {
        // 32 uniform bytes, as Iron Fish draws a spending key. A key whose incoming view key is
        // zero has probability about 2^-251; draw again rather than report it.
        loop {
            let mut sk = [0u8; 32];
            getrandom::fill(&mut sk).map_err(|_| WalletError::Entropy)?;
            let w = ironfish_wallet(&spec, &sk);
            zeroize::Zeroize::zeroize(&mut sk);
            if let Ok(w) = w {
                return Ok(w);
            }
        }
    }
    if spec.family() == Family::Snap {
        // 32 uniform bytes, as Snap draws an Ed25519 seed. No rejection sampling.
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| WalletError::Entropy)?;
        let w = snap_wallet(&spec, &seed);
        zeroize::Zeroize::zeroize(&mut seed);
        return Ok(w);
    }
    if spec.family() == Family::Neb {
        // 32 uniform bytes, as the official wallet draws a seed. No rejection sampling: every
        // Ed25519 seed is valid.
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| WalletError::Entropy)?;
        let w = neb_wallet(&spec, &seed);
        zeroize::Zeroize::zeroize(&mut seed);
        return Ok(w);
    }
    if spec.family() == Family::Nock {
        // 256 bits of entropy become a 24-word BIP39 phrase, which the official wallet imports.
        let mut entropy = [0u8; 32];
        getrandom::fill(&mut entropy).map_err(|_| WalletError::Entropy)?;
        let phrase = bip39::entropy_to_phrase(&entropy);
        zeroize::Zeroize::zeroize(&mut entropy);
        let phrase = phrase.map_err(|e| WalletError::BadMnemonic(e.to_string()))?;
        return address_from_mnemonic(coin, &phrase);
    }
    if spec.family() == Family::Quantus {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| WalletError::Entropy)?;
        let w = quantus_wallet(&spec, &seed);
        zeroize::Zeroize::zeroize(&mut seed);
        return Ok(w);
    }
    if spec.family() == Family::Xelis {
        // 64 uniform bytes reduced modulo the group order, as Xelis's own `Scalar::random` draws a
        // key; the zero scalar is redrawn.
        let mut wide = [0u8; 64];
        loop {
            getrandom::fill(&mut wide).map_err(|_| WalletError::Entropy)?;
            let Some(mut sk) = families::xelis::secret_from_wide(&wide) else {
                continue;
            };
            zeroize::Zeroize::zeroize(&mut wide);
            let w = xelis_wallet(&spec, &sk, net);
            zeroize::Zeroize::zeroize(&mut sk);
            return w;
        }
    }
    if spec.family() == Family::Zano {
        if net == Network::Testnet {
            return Err(WalletError::UnsupportedTestnet);
        }
        // `account_base::generate`: 32 random bytes are the seed, and the phrase records the
        // creation time, which a restoring wallet scans from.
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| WalletError::Entropy)?;
        let phrase = families::zano::phrase(&seed, families::zano::now()).ok_or_else(|| {
            WalletError::BadMnemonic(
                "the clock is past the last week a Zano timestamp word can hold".into(),
            )
        });
        let w = phrase.map(|p| zano_wallet(&spec, &seed, false, Some(p)));
        zeroize::Zeroize::zeroize(&mut seed);
        return w;
    }
    if spec.family() == Family::Qrl {
        // 48 bytes of OS entropy under the web wallet's default descriptor (XMSS, SHAKE128,
        // height 10). qrllib's own `getRandomSeed` passes OS entropy through SHAKE256 first; the
        // seed's only requirement is that it be uniform, which OS entropy already is.
        let mut seed = [0u8; families::qrl::EXTENDED_SEED_LEN];
        seed[..3].copy_from_slice(&families::qrl::DEFAULT_DESCRIPTOR);
        getrandom::fill(&mut seed[3..]).map_err(|_| WalletError::Entropy)?;
        let w = qrl_wallet(&spec, &seed);
        zeroize::Zeroize::zeroize(&mut seed);
        return w;
    }
    if spec.family() == Family::Tari {
        if net == Network::Testnet {
            return Err(WalletError::UnsupportedTestnet);
        }
        // `CipherSeed::random`: 16 bytes of entropy, a 5-byte salt, and today as the birthday. The
        // words are enciphered once (Argon2, 46 MiB) and the wallet is built from the entropy.
        let mut seed = families::tari::CipherSeed {
            birthday: families::tari::birthday_today(),
            entropy: [0u8; families::tari::ENTROPY_LEN],
            salt: [0u8; families::tari::SALT_LEN],
        };
        getrandom::fill(&mut seed.entropy).map_err(|_| WalletError::Entropy)?;
        getrandom::fill(&mut seed.salt).map_err(|_| WalletError::Entropy)?;
        let phrase = seed.to_phrase();
        return Ok(tari_wallet(&spec, &seed.entropy, Some(phrase.to_string())));
    }
    loop {
        let mut buf = [0u8; 32];
        getrandom::fill(&mut buf).map_err(|_| WalletError::Entropy)?;
        // Rejection sampling: `scalar_in_range` is the single range authority (0 < d < n).
        let Ok(d) = curves::secp256k1::scalar_in_range(&buf) else {
            continue;
        };
        // A Quai key is redrawn until its address is in Cyprus1 and the Quai ledger, about one key
        // in 512, as quais.js's `deriveNextAddressNode` steps the index until one is.
        return match build_wallet(&spec, &d, &buf, net, false) {
            Err(WalletError::QuaiOutOfScope(_)) => {
                zeroize::Zeroize::zeroize(&mut buf);
                continue;
            }
            w => w,
        };
    }
}

/// Run [`dispatch`] and assemble the [`Wallet`] — the shared tail of [`address_from_secret_kind`]
/// and [`generate`], so the two paths cannot report a key differently.
fn build_wallet(
    spec: &coins::CoinSpec,
    d: &curves::secp256k1::Secret,
    priv32: &[u8; 32],
    net: Network,
    legacy: bool,
) -> Result<Wallet, WalletError> {
    let (address, secret_std, canon_priv) = dispatch(spec, d, priv32, net, legacy)?;
    Ok(Wallet {
        coin: spec.ticker,
        address,
        privkey: *priv32,
        // `dispatch` returns the canonical private key it actually used: identical to the input for
        // secp256k1 families, but the sc_reduce'd spend scalar for CryptoNote.  Print that so
        // `secret_hex` and `secret_std` always agree on the same canonical scalar.
        secret_hex: hexbytes::encode(&canon_priv),
        secret_std,
    })
}

/// Assemble the [`Wallet`] for a Parano1d master secret. The address comes from the same
/// `families::noid::address` that [`dispatch`]'s `Noid` arm calls, and the secret is the master
/// secret as the 64 lowercase hex characters the official wallet exports and imports.
/// Parano1d addresses are network-agnostic, so there is no `net` to pass.
fn noid_wallet(spec: &coins::CoinSpec, master: &[u8; 32]) -> Wallet {
    Wallet {
        coin: spec.ticker,
        address: families::noid::address(master),
        privkey: *master,
        secret_hex: hexbytes::encode(master),
        secret_std: SecretStd::RawHex(hexbytes::encode(master)),
    }
}

/// Assemble the [`Wallet`] for a Proxima Ed25519 seed, as the 64 lowercase hex characters of the
/// seed. Proxima addresses are network-agnostic, so there is no `net`.
fn proxima_wallet(spec: &coins::CoinSpec, seed: &[u8; 32]) -> Wallet {
    Wallet {
        coin: spec.ticker,
        address: families::proxima::address(seed),
        privkey: *seed,
        secret_hex: hexbytes::encode(seed),
        secret_std: SecretStd::RawHex(hexbytes::encode(seed)),
    }
}

/// Assemble the [`Wallet`] for a Midstate phrase: the address of MSS tree 0 at `height`, the way the
/// official wallet's `restore` and `generate-mss` derive it. The secret is the phrase. The tree
/// takes about a minute of CPU time at the default height, so call this once.
fn midstate_wallet(
    spec: &coins::CoinSpec,
    phrase: &str,
    height: u32,
) -> Result<Wallet, WalletError> {
    let master = families::midstate::master_seed(phrase)
        .map_err(|e| WalletError::BadMnemonic(e.to_string()))?;
    let entropy =
        bip39::phrase_to_entropy(phrase).map_err(|e| WalletError::BadMnemonic(e.to_string()))?;
    let mut privkey = [0u8; 32];
    if entropy.len() == 32 {
        privkey.copy_from_slice(&entropy);
    }
    Ok(Wallet {
        coin: spec.ticker,
        address: families::midstate::address(&master, 0, height),
        privkey,
        secret_hex: hexbytes::encode(&entropy),
        secret_std: SecretStd::Mnemonic(phrase.split_whitespace().collect::<Vec<_>>().join(" ")),
    })
}

/// Assemble the [`Wallet`] for a Core Ed448 private key, as its 114 lowercase hex characters. The
/// key is 57 bytes, which [`Wallet::privkey`] cannot hold, so that field is zero and
/// [`Wallet::secret_hex`] is the secret (as for Tari, whose seed is shorter). Core addresses are
/// network-agnostic here: the `cb` prefix is mainnet, and no other network is modelled.
fn core_wallet(spec: &coins::CoinSpec, sk: &[u8; curves::ed448::KEY_LEN]) -> Wallet {
    Wallet {
        coin: spec.ticker,
        address: families::core::address(sk),
        privkey: [0u8; 32],
        secret_hex: hexbytes::encode(sk),
        secret_std: SecretStd::RawHex(hexbytes::encode(sk)),
    }
}

/// Assemble the [`Wallet`] for an Iron Fish spending key, as the 64 lowercase hex characters the
/// official wallet exports. Iron Fish addresses are network-agnostic, so there is no `net`. Fails
/// only for the one key whose incoming view key is zero, which no honest generator produces.
fn ironfish_wallet(spec: &coins::CoinSpec, sk: &[u8; 32]) -> Result<Wallet, WalletError> {
    let addr = families::ironfish::address_bytes(sk).ok_or(WalletError::PrivKeyOutOfRange)?;
    Ok(Wallet {
        coin: spec.ticker,
        address: hexbytes::encode(&addr),
        privkey: *sk,
        secret_hex: hexbytes::encode(sk),
        secret_std: SecretStd::RawHex(hexbytes::encode(sk)),
    })
}

/// Assemble the [`Wallet`] for a Snap Ed25519 seed, as the 64 lowercase hex characters of the
/// seed. Snap writes the same key in base 36, which the CLI prints. Snap addresses are
/// network-agnostic, so there is no `net`.
fn snap_wallet(spec: &coins::CoinSpec, seed: &[u8; 32]) -> Wallet {
    Wallet {
        coin: spec.ticker,
        address: families::snap::address(seed),
        privkey: *seed,
        secret_hex: hexbytes::encode(seed),
        secret_std: SecretStd::RawHex(hexbytes::encode(seed)),
    }
}

/// Assemble the [`Wallet`] for a NEB seed: the 32-byte Ed25519 seed as the 64 lowercase hex
/// characters the official wallet imports. NEB addresses are network-agnostic, so there is no `net`.
fn neb_wallet(spec: &coins::CoinSpec, seed: &[u8; 32]) -> Wallet {
    Wallet {
        coin: spec.ticker,
        address: families::neb::address(seed),
        privkey: *seed,
        secret_hex: hexbytes::encode(seed),
        secret_std: SecretStd::RawHex(hexbytes::encode(seed)),
    }
}

/// Derive the payout [`Wallet`] of a wallet restored from a bare phrase.
///
/// For Nockchain the phrase is BIP39 (12 to 24 words, empty passphrase, the official wallet's
/// import), and the address is the master key's v1 pkh. For Tari it is the 24-word CipherSeed
/// (no passphrase), and the address is the one-sided mainnet dual address; deciphering runs
/// Argon2 over 46 MiB once. For Zano it is the 26-word seed phrase of Zano's own word list (or the
/// old 25-word form), with no password, and the address is the normal or, if the phrase says so,
/// the auditable one.
///
/// Only those three families take a bare phrase. Every other coin derives from a BIP44 path instead
/// (see [`hd::derive`]), so it reports [`WalletError::BadMnemonic`] here.
pub fn address_from_mnemonic(coin: &str, phrase: &str) -> Result<Wallet, WalletError> {
    let spec = resolve_spec(coin)?;
    // A Zano phrase is 26 words of Zano's own list (25 for the old form), not BIP39. An auditable
    // flag in its last word restores the auditable (`aZx…`) address, as the official wallet does.
    if spec.family() == Family::Zano {
        let r = families::zano::from_phrase(phrase).map_err(WalletError::BadMnemonic)?;
        let canonical = phrase.split_whitespace().collect::<Vec<_>>().join(" ");
        return Ok(zano_wallet(&spec, &r.seed, r.auditable, Some(canonical)));
    }
    // A Tari phrase is a CipherSeed, not BIP39: it is deciphered (CRC, Argon2, MAC) to its entropy.
    if spec.family() == Family::Tari {
        let seed = families::tari::CipherSeed::from_phrase(phrase)
            .map_err(|e| WalletError::BadMnemonic(e.to_string()))?;
        let canonical = phrase
            .split_whitespace()
            .map(str::to_ascii_lowercase)
            .collect::<Vec<_>>()
            .join(" ");
        return Ok(tari_wallet(&spec, &seed.entropy, Some(canonical)));
    }
    // A Midstate phrase is BIP39 (the official wallet takes any valid length), and the address is
    // the first MSS tree at the official default height.
    if spec.family() == Family::Midstate {
        return midstate_wallet(&spec, phrase, families::midstate::DEFAULT_HEIGHT);
    }
    if spec.family() != Family::Nock {
        return Err(WalletError::BadMnemonic(format!(
            "{coin} does not derive from a bare BIP39 phrase (see `new --hd`)"
        )));
    }
    let sk = families::nock::secret_key_from_phrase(phrase)
        .map_err(|e| WalletError::BadMnemonic(e.to_string()))?;
    let canonical = phrase.split_whitespace().collect::<Vec<_>>().join(" ");
    nock_wallet(&spec, &sk, Some(canonical))
}

/// Assemble the [`Wallet`] for a Nockchain master secret key. `phrase` is the mnemonic it came
/// from, when there is one: a wallet built from the bare key can only print the key.
fn nock_wallet(
    spec: &coins::CoinSpec,
    sk: &[u8; 32],
    phrase: Option<String>,
) -> Result<Wallet, WalletError> {
    let address = families::nock::address(sk).ok_or(WalletError::PrivKeyOutOfRange)?;
    let secret_hex = hexbytes::encode(sk);
    Ok(Wallet {
        coin: spec.ticker,
        address,
        privkey: *sk,
        secret_std: match phrase {
            Some(p) => SecretStd::Mnemonic(p),
            None => SecretStd::RawHex(secret_hex.clone()),
        },
        secret_hex,
    })
}

/// Assemble the [`Wallet`] for a Quantus seed: the 32-byte `xi` of ML-DSA-87 key generation, as 64
/// lowercase hex characters. Quantus addresses are network-agnostic.
fn quantus_wallet(spec: &coins::CoinSpec, seed: &[u8; 32]) -> Wallet {
    Wallet {
        coin: spec.ticker,
        address: families::quantus::address(seed),
        privkey: *seed,
        secret_hex: hexbytes::encode(seed),
        secret_std: SecretStd::RawHex(hexbytes::encode(seed)),
    }
}

/// Assemble the [`Wallet`] for a Xelis private key: the 32-byte little-endian scalar as 64 lowercase
/// hex characters, the form the official wallet's `recover_private_key` reads.
fn xelis_wallet(
    spec: &coins::CoinSpec,
    sk: &[u8; 32],
    net: Network,
) -> Result<Wallet, WalletError> {
    let address = families::xelis::address(sk, net == Network::Testnet)
        .ok_or(WalletError::PrivKeyOutOfRange)?;
    Ok(Wallet {
        coin: spec.ticker,
        address,
        privkey: *sk,
        secret_hex: hexbytes::encode(sk),
        secret_std: SecretStd::RawHex(hexbytes::encode(sk)),
    })
}

/// Assemble the [`Wallet`] for a Zano seed. `phrase` is the seed phrase, when there is one; a
/// wallet built from the bare seed prints the seed. `privkey` holds the spend private key, and
/// `secret_hex` the 64-char hex seed.
fn zano_wallet(
    spec: &coins::CoinSpec,
    seed: &[u8; 32],
    auditable: bool,
    phrase: Option<String>,
) -> Wallet {
    let (spend, mut view) = families::zano::private_keys(seed);
    let address = families::zano::address_from_keys(&spend, &view, auditable);
    zeroize::Zeroize::zeroize(&mut view);
    let secret_hex = hexbytes::encode(seed);
    Wallet {
        coin: spec.ticker,
        address,
        privkey: spend,
        secret_std: match phrase {
            Some(p) => SecretStd::ZanoSeed(p),
            None => SecretStd::RawHex(secret_hex.clone()),
        },
        secret_hex,
    }
}

/// Assemble the [`Wallet`] for a Tari seed's entropy. `phrase` is the 24-word CipherSeed it came
/// from, when there is one; a wallet built from the bare entropy prints the entropy. `privkey` holds
/// the spend private key (32 little-endian bytes), and `secret_hex` the 32-char hex entropy.
/// Assemble the [`Wallet`] for a QRL extended seed. The secret is the hexseed, which the official
/// wallets import (web wallet "Open wallet", `qrl wallet_recover --seed-type hexseed`). `privkey`
/// holds the first 32 bytes of the seed proper, since XMSS has no single 32-byte private key; it
/// re-derives nothing on its own.
fn qrl_wallet(
    spec: &coins::CoinSpec,
    seed: &[u8; families::qrl::EXTENDED_SEED_LEN],
) -> Result<Wallet, WalletError> {
    let address = families::qrl::address(seed).ok_or(WalletError::BadQrlSeed)?;
    let secret_hex = hexbytes::encode(seed);
    let mut privkey = [0u8; 32];
    privkey.copy_from_slice(&seed[3..35]);
    Ok(Wallet {
        coin: spec.ticker,
        address,
        privkey,
        secret_std: SecretStd::RawHex(secret_hex.clone()),
        secret_hex,
    })
}

fn tari_wallet(
    spec: &coins::CoinSpec,
    entropy: &[u8; families::tari::ENTROPY_LEN],
    phrase: Option<String>,
) -> Wallet {
    let (mut view, spend) = families::tari::private_keys(entropy);
    zeroize::Zeroize::zeroize(&mut view);
    let secret_hex = hexbytes::encode(entropy);
    Wallet {
        coin: spec.ticker,
        address: families::tari::address(entropy),
        privkey: spend,
        secret_std: match phrase {
            Some(p) => SecretStd::TariSeed(p),
            None => SecretStd::RawHex(secret_hex.clone()),
        },
        secret_hex,
    }
}

/// Select the mainnet or testnet form of a per-network parameter.
///
/// Every family whose address encoding differs per network threads its parameter through here, so
/// the "testnet is unsupported for this coin" error is raised in exactly one place.
fn pick<T>(net: Network, mainnet: T, testnet: Option<T>) -> Result<T, WalletError> {
    match net {
        Network::Mainnet => Ok(mainnet),
        Network::Testnet => testnet.ok_or(WalletError::UnsupportedTestnet),
    }
}

/// Dispatch address + secret derivation for one [`coins::CoinSpec`].
///
/// Returns `(address, secret_std, canonical_private_key)`.  The canonical private key equals the
/// input for secp256k1 families, but is the `sc_reduce`'d spend scalar for CryptoNote — callers
/// print it as `secret_hex` so it always agrees with `secret_std`.
pub(crate) fn dispatch(
    spec: &coins::CoinSpec,
    d: &curves::secp256k1::Secret,
    priv32: &[u8; 32],
    net: Network,
    legacy: bool,
) -> Result<(String, SecretStd, [u8; 32]), WalletError> {
    // The five raw-hex-secret families (Taproot, Kaspa, Ergo, Alephium, XDAG) differ only in how
    // they render the address, so they fall through to the shared `RawHex` tail below.  The three
    // families with their own secret encoding (SegWit/P2PKH → WIF, Ethereum → 0x-hex, CryptoNote →
    // 25-word phrase) return early.
    let address = match spec.params {
        coins::FamilyParams::Taproot {
            hrp,
            hrp_testnet,
            wif,
            wif_testnet,
        } => {
            let hrp = pick(net, hrp, hrp_testnet)?;
            let internal = curves::secp256k1::internal_xonly(d);
            let output = curves::secp256k1::taptweak_output(&internal);
            let address = codec::bech32::encode(hrp, 1, &output);
            // A row that names its wallet's WIF byte prints the key in the form that wallet
            // imports (Pearl's `importprivkey`); otherwise the shared raw-hex tail below.
            let wif = match net {
                Network::Mainnet => wif,
                Network::Testnet => wif_testnet,
            };
            if let Some(byte) = wif {
                return Ok((
                    address,
                    SecretStd::Wif(secret::wif(priv32, byte, true)),
                    *priv32,
                ));
            }
            address
        }
        coins::FamilyParams::KaspaAddr {
            prefix,
            prefix_testnet,
        } => {
            let prefix = pick(net, prefix, prefix_testnet)?;
            // Kaspa/Karlsen `Version::PubKey` addresses carry the *untweaked* BIP340 x-only
            // pubkey — unlike Taproot, there is no `TapTweak` step.
            let xonly = curves::secp256k1::internal_xonly(d);
            codec::cashaddr::encode(prefix, 0, &xonly)
        }
        // Ergo's network prefix is a protocol constant for both networks, so it has no
        // `UnsupportedTestnet` case.  Alephium, XDAG and Warthog addresses are network-agnostic
        // outright: `net` is accepted and changes nothing.
        coins::FamilyParams::Ergo => families::ergo::address(d, net == Network::Testnet),
        coins::FamilyParams::Alephium => families::alephium::address(d),
        coins::FamilyParams::Xdag => families::xdag::address(d),
        coins::FamilyParams::Warthog => families::warthog::address(d),
        // Epic's version bytes are a mainnet constant; floonet (`[1, 0x88]`) is not modelled, and
        // the pool validates `[1, 0]` only, so a testnet request is refused rather than faked.
        coins::FamilyParams::Epic => match net {
            Network::Mainnet => families::epic::address(d),
            Network::Testnet => return Err(WalletError::UnsupportedTestnet),
        },
        // Parano1d is network-agnostic too, and has no curve: `d` is unused, and the input bytes
        // are the wallet master secret. The public entry points route around this arm (see
        // `noid_wallet`) so that a master secret outside the secp256k1 range still derives; this
        // arm keeps `dispatch` total and agrees with them byte for byte.
        coins::FamilyParams::Noid => families::noid::address(priv32),
        // Proxima likewise: the input bytes are the Ed25519 seed, `d` is unused, and the public
        // entry points route around this arm (see `proxima_wallet`).
        coins::FamilyParams::Proxima => families::proxima::address(priv32),
        // Iron Fish likewise: the input bytes are the spending key, `d` is unused, and the public
        // entry points route around this arm (see `ironfish_wallet`).
        coins::FamilyParams::IronFish => families::ironfish::address(priv32),
        // Snap likewise: the input bytes are the Ed25519 seed, `d` is unused, and the public entry
        // points route around this arm (see `snap_wallet`).
        coins::FamilyParams::Snap => families::snap::address(priv32),
        // NEB likewise: the input bytes are the Ed25519 seed, `d` is unused, and the public entry
        // points route around this arm (see `neb_wallet`). It agrees with them byte for byte.
        coins::FamilyParams::Neb => families::neb::address(priv32),
        // Quantus likewise: the input bytes are the ML-DSA-87 seed, and `d` is unused.
        coins::FamilyParams::Quantus => families::quantus::address(priv32),
        // Nockchain: the input bytes are the master secret key, range-checked against the Cheetah
        // group order here and not against secp256k1's.
        coins::FamilyParams::Nock => {
            families::nock::address(priv32).ok_or(WalletError::PrivKeyOutOfRange)?
        }
        // Xelis: the input bytes are the little-endian curve25519 scalar, range-checked against
        // that group's order here; `d` is unused.
        coins::FamilyParams::Xelis => families::xelis::address(priv32, net == Network::Testnet)
            .ok_or(WalletError::PrivKeyOutOfRange)?,
        // Tari: the secret is 16 bytes of seed entropy, not a 32-byte key, so no 32-byte input
        // has a Tari address. `address_from_secret_kind` and `generate` route Tari before here.
        coins::FamilyParams::Tari => return Err(WalletError::BadTariEntropy),
        // Core's key is 57 bytes and Midstate's secret is a phrase, so neither can arrive as
        // `priv32`; the public entry points route around this arm (see `core_wallet` and
        // `midstate_wallet`).
        coins::FamilyParams::Core | coins::FamilyParams::Midstate => {
            return Err(WalletError::BadPrivKeyHex)
        }
        // QRL: the secret is a 51-byte extended seed, so no 32-byte input has a QRL address.
        // `address_from_secret_kind` and `generate` route QRL before here.
        coins::FamilyParams::Qrl => return Err(WalletError::BadQrlSeed),
        // Zano: the input bytes are the 32-byte seed; `d` is unused. Mainnet only.
        // `address_from_secret_kind` and `generate` route Zano before here; this arm agrees.
        coins::FamilyParams::Zano => match net {
            Network::Mainnet => families::zano::address(priv32, false),
            Network::Testnet => return Err(WalletError::UnsupportedTestnet),
        },
        // Decred: mainnet only, and the secret is its own two-byte-prefixed WIF, so the arm returns
        // early like the P2PKH one. A testnet request is refused rather than faked: the `Ts` form
        // is not modelled.
        coins::FamilyParams::Decred => {
            if net == Network::Testnet {
                return Err(WalletError::UnsupportedTestnet);
            }
            return Ok((
                families::decred::address(d),
                SecretStd::Wif(families::decred::wif(priv32)),
                *priv32,
            ));
        }

        // Nexa: mainnet only. The WIF carries its own version byte (35), so the arm returns early.
        coins::FamilyParams::Nexa => {
            if net == Network::Testnet {
                return Err(WalletError::UnsupportedTestnet);
            }
            return Ok((
                families::nexa::address(d),
                SecretStd::Wif(families::nexa::wif(priv32)),
                *priv32,
            ));
        }

        coins::FamilyParams::SegwitV0 {
            hrp,
            hrp_testnet,
            wif,
            p2pkh_version,
            p2pkh_version_testnet,
        } => {
            let addr = if legacy {
                let ver = pick(net, p2pkh_version, p2pkh_version_testnet)?;
                families::p2pkh::address(d, ver, true)
            } else {
                families::segwitv0::address(d, pick(net, hrp, hrp_testnet)?)
            };
            return Ok((
                addr,
                SecretStd::Wif(secret::wif(priv32, wif, true)),
                *priv32,
            ));
        }
        // Groestlcoin: SegWit v0 with Bitcoin's bytes replaced by its own and base58check's
        // SHA256d replaced by double Groestl-512, in the legacy address and the WIF alike. Testnet
        // has its own HRP, version and WIF bytes.
        coins::FamilyParams::Groestlcoin => {
            let testnet = net == Network::Testnet;
            return Ok((
                families::groestlcoin::address(d, testnet, legacy),
                SecretStd::Wif(families::groestlcoin::wif(priv32, testnet)),
                *priv32,
            ));
        }
        coins::FamilyParams::P2pkh {
            version,
            version_testnet,
            wif,
            compressed,
        } => {
            let ver = pick(net, version, version_testnet)?;
            let addr = families::p2pkh::address(d, ver, compressed);
            return Ok((
                addr,
                SecretStd::Wif(secret::wif(priv32, wif, compressed)),
                *priv32,
            ));
        }
        // Quai: Ethereum's address and secret form, refused outside Cyprus1 / the Quai ledger.
        // Network-agnostic like Ethereum.
        coins::FamilyParams::Quai => {
            let addr = families::quai::address(d).map_err(WalletError::QuaiOutOfScope)?;
            return Ok((addr, SecretStd::EthHex(secret::eth_hex(priv32)), *priv32));
        }
        coins::FamilyParams::Ethereum => {
            // Ethereum addresses are network-agnostic at the derivation level.
            let addr = families::ethereum::address(d);
            return Ok((addr, SecretStd::EthHex(secret::eth_hex(priv32)), *priv32));
        }
        coins::FamilyParams::Conflux { hrp, hrp_testnet } => {
            // The secret is printed in Ethereum's bare-hex form, because that is what Conflux
            // tooling imports: the chain reuses secp256k1 and the keystore format, and only the
            // address encoding differs.
            let prefix = match net {
                Network::Mainnet => hrp,
                Network::Testnet => hrp_testnet,
            };
            let addr = families::conflux::address(d, prefix);
            return Ok((addr, SecretStd::EthHex(secret::eth_hex(priv32)), *priv32));
        }
        coins::FamilyParams::CryptoNote {
            network_byte,
            network_byte_testnet,
        } => {
            let nb = pick(net, network_byte, network_byte_testnet)?;
            // The input is a 32-byte Monero spend secret; `d` (a secp256k1 scalar) is unused here.
            // reduce_scalar_mod_l ensures the spend scalar is canonical (< l), so the printed key is
            // importable by standard Monero wallet tooling.  Idempotent: already-canonical keys
            // round-trip unchanged, so existing KATs on canonical inputs still pass.
            let spend_reduced = curves::ed25519::reduce_scalar_mod_l(priv32);
            let (addr, view_secret) = families::cryptonote::address(&spend_reduced, nb);
            // The 25-word seed encodes the canonical spend scalar (same value used for the
            // address, so phrase and address agree); the view key is the deterministic Monero
            // hash_to_scalar(spend).  Together they are the full-wallet restore secret.
            let s = SecretStd::MoneroMnemonic {
                words: mnemonic::monero_25(&spend_reduced),
                view_key_hex: hexbytes::encode(&view_secret),
            };
            return Ok((addr, s, spend_reduced));
        }
        // Salvium: the Carrot main address by default, the legacy CryptoNote address under
        // `--legacy`. Both come from the same spend secret, so the restore secret is the same
        // 25-word phrase either way. The view key printed is the legacy one, which can watch only
        // the legacy address; Carrot has no single watch key of that shape.
        coins::FamilyParams::Carrot {
            network_byte,
            legacy_network_byte,
        } => {
            if net == Network::Testnet {
                return Err(WalletError::UnsupportedTestnet);
            }
            let spend_reduced = curves::ed25519::reduce_scalar_mod_l(priv32);
            let (legacy_addr, view_secret) =
                families::cryptonote::address(&spend_reduced, legacy_network_byte);
            let addr = if legacy {
                legacy_addr
            } else {
                families::carrot::address(&spend_reduced, network_byte)
            };
            let s = SecretStd::MoneroMnemonic {
                words: mnemonic::monero_25(&spend_reduced),
                view_key_hex: hexbytes::encode(&view_secret),
            };
            return Ok((addr, s, spend_reduced));
        }
    };

    Ok((
        address,
        SecretStd::RawHex(hexbytes::encode(priv32)),
        *priv32,
    ))
}

// ---------------------------------------------------------------------------
// Back-compat Pearl-specific API (predates generic API; used by wallet_cmd.rs until Task 13).
// ---------------------------------------------------------------------------

/// Derive the Pearl bech32m P2TR payout address from a raw 32-byte private key.
pub fn address_from_privkey(priv32: &[u8; 32], net: Network) -> Result<String, WalletError> {
    let d = curves::secp256k1::scalar_in_range(priv32)?;
    let internal = curves::secp256k1::internal_xonly(&d);
    let output = curves::secp256k1::taptweak_output(&internal);
    Ok(codec::bech32::encode(net.hrp(), 1, &output))
}

/// Parse a 64-char hex Pearl private key and derive its address on `net`.
pub fn address_from_hex(priv_hex: &str, net: Network) -> Result<String, WalletError> {
    let priv32 = parse_privkey_hex(priv_hex)?;
    address_from_privkey(&priv32, net)
}

/// Parse a 64-hex-char (32-byte) private key into raw bytes.
pub fn parse_privkey_hex(priv_hex: &str) -> Result<[u8; 32], WalletError> {
    hexbytes::decode_n(priv_hex.trim()).ok_or(WalletError::BadPrivKeyHex)
}

/// Parse a private key given as **either** 64-char hex **or** Wallet Import Format.
///
/// The generator prints a WIF as the importable secret, so it must also accept one: a user holding
/// the secret this tool gave them should be able to re-derive their address from it.
pub fn parse_secret(input: &str) -> Result<[u8; 32], WalletError> {
    let s = input.trim();
    if let Some(k) = hexbytes::decode_n::<32>(s) {
        return Ok(k);
    }
    secret::from_wif(s).ok_or(WalletError::BadPrivKeyHex)
}

/// Parse a Decred private key given as 64-char hex or as a mainnet ECDSA secp256k1 Decred WIF.
fn parse_decred_secret(input: &str) -> Result<[u8; 32], WalletError> {
    let s = input.trim();
    if let Some(k) = hexbytes::decode_n::<32>(s) {
        return Ok(k);
    }
    families::decred::from_wif(s).ok_or(WalletError::BadPrivKeyHex)
}

/// Generate a fresh Pearl payout wallet (back-compat wrapper; prefer `generate("pearl", net)`).
pub fn generate_pearl(net: Network) -> Result<Wallet, WalletError> {
    generate("pearl", net)
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::bech32::encode as bech32m_encode;
    use crate::curves::secp256k1::taptweak_output;
    use crate::hexbytes::hex32;

    // ---- Canonical BIP86 Taproot test vector (the standard anchor). ----
    // m/86'/0'/0'/0/0 from the BIP86 mnemonic.
    const BIP86_INTERNAL: &str = "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115";
    const BIP86_OUTPUT: &str = "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c";
    const BIP86_ADDRESS: &str = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";

    #[test]
    fn taptweak_matches_bip86_output_key() {
        let out = taptweak_output(&hex32(BIP86_INTERNAL));
        assert_eq!(hexbytes::encode(&out), BIP86_OUTPUT);
    }

    #[test]
    fn bech32m_matches_bip86_mainnet_address() {
        let out = taptweak_output(&hex32(BIP86_INTERNAL));
        assert_eq!(bech32m_encode("bc", 1, &out), BIP86_ADDRESS);
    }

    // ---- Pearl determinism (fixed key → fixed address). ----
    // Cross-checked against the validated Python reference.
    const KAT_PRIV: &str = "511d49d0d994f96fc1d8f5fd7e6f1c4060fc5867b45ca222b3a15301d0cc03d2";
    const KAT_PRL: &str = "prl1p03jfezmv4gfzdr2yheuw80gsewtepsvygfy3h5vrf8ctg3c9fauqlepk9f";
    const KAT_TPRL: &str = "tprl1p03jfezmv4gfzdr2yheuw80gsewtepsvygfy3h5vrf8ctg3c9fauq5k9g6u";

    #[test]
    fn prl_address_is_deterministic() {
        assert_eq!(
            address_from_hex(KAT_PRIV, Network::Mainnet).unwrap(),
            KAT_PRL
        );
        assert_eq!(
            address_from_hex(KAT_PRIV, Network::Testnet).unwrap(),
            KAT_TPRL
        );
    }

    #[test]
    fn generate_roundtrips_and_is_well_formed() {
        let w = generate("pearl", Network::Mainnet).unwrap();
        assert!(w.address.starts_with("prl1p"), "{}", w.address);
        // 3-char HRP + '1' + witver(1) + 52 (32-byte program in 5-bit groups) + 6 checksum.
        assert_eq!(w.address.len(), 63);
        assert_eq!(
            address_from_privkey(&w.privkey, Network::Mainnet).unwrap(),
            w.address
        );
        assert_eq!(w.coin, "pearl");
        assert_eq!(w.secret_hex.len(), 64);
    }

    #[test]
    fn rejects_bad_and_out_of_range_keys() {
        assert_eq!(parse_privkey_hex("xyz"), Err(WalletError::BadPrivKeyHex));
        assert_eq!(
            address_from_privkey(&[0u8; 32], Network::Mainnet),
            Err(WalletError::PrivKeyOutOfRange)
        );
    }

    // ---- Generic API tests (Task 9) ----

    // Privkey = 1 (0x000...001) is a well-established secp256k1 test vector.
    const PRIV1: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    /// BTC SegWit v0 P2WPKH for privkey=1.
    /// KAT source: BIP173 / bitcoin/src/test/key_tests.cpp; segwit_addr reference impl.
    /// Verified independently: same hash160 as produces 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH (BTC
    /// P2PKH), encoded bech32 with HRP "bc".
    #[test]
    fn btc_segwit_v0_privkey_one() {
        let w = address_from_secret("btc", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        assert_eq!(w.coin, "btc");
        match &w.secret_std {
            SecretStd::Wif(s) => {
                assert_eq!(s, "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn");
            }
            _ => panic!("expected SecretStd::Wif"),
        }
    }

    /// BTC P2PKH legacy address for privkey=1 (via `legacy=true`).
    /// KAT source: Bitcoin Core key_tests; address is 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH.
    #[test]
    fn btc_legacy_path() {
        let w = address_from_secret_kind("btc", PRIV1, Network::Mainnet, true).unwrap();
        assert_eq!(w.address, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
    }

    /// XDAG modern account address through the public seam. KAT input is xdagj's hardcoded
    /// `SampleKeys.PRIVATE_KEY_STRING` (MIT); expected address cross-derived from xdagj's
    /// derivation and gated bit-for-bit in `families::xdag`. Confirms the `xdag` ticker resolves,
    /// dispatches to the no-version Base58Check family, and exports a raw-hex secret.
    #[test]
    fn xdag_address_from_xdagj_sample_key() {
        const XDAG_PRIV: &str = "a392604efc2fad9c0b3da43b5f698a2e3f270f170d859912be0d54742275c5f6";
        let w = address_from_secret("xdag", XDAG_PRIV, Network::Mainnet).unwrap();
        assert_eq!(w.address, "N3RC53vbaDNrziTdWmctBEeQ4fo38moXu");
        assert_eq!(w.coin, "xdag");
        match &w.secret_std {
            SecretStd::RawHex(s) => assert_eq!(s, XDAG_PRIV),
            _ => panic!("expected SecretStd::RawHex"),
        }
    }

    /// ETC and ETH share Ethereum address derivation (EIP-55, keccak160 of uncompressed pubkey).
    /// KAT source: eth_privkey_one test in families/ethereum.rs (priv=1 → well-known checksum addr).
    #[test]
    fn etc_eth_address_privkey_one() {
        let w = address_from_secret("etc", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
        assert_eq!(w.coin, "etc");
        match &w.secret_std {
            SecretStd::EthHex(s) => assert!(s.starts_with("0x")),
            _ => panic!("expected SecretStd::EthHex"),
        }
    }

    /// ETH ticker should produce the same address as ETC.
    #[test]
    fn eth_address_privkey_one() {
        let w = address_from_secret("eth", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
    }

    /// Pearl back-compat: the generic API produces the same address as the old Pearl-specific path.
    /// KAT source: KAT_PRL constant above (cross-checked against Python reference).
    #[test]
    fn pearl_back_compat() {
        let w = address_from_secret("pearl", KAT_PRIV, Network::Mainnet).unwrap();
        assert_eq!(w.address, KAT_PRL);
        assert_eq!(w.coin, "pearl");
        assert_eq!(w.secret_hex.len(), 64);
        assert!(matches!(w.secret_std, SecretStd::Wif(_)));
    }

    /// Pearl prints its key as the WIF Oyster's `importprivkey` reads: compressed, PrivateKeyID
    /// 0x80 on mainnet and 0xef on testnet (pearl-research-labs/pearl@94aaa613
    /// `node/chaincfg/params.go` L461 and the testnet params). Those are Bitcoin's bytes, so for
    /// privkey=1 the strings are Bitcoin's published privkey=1 WIFs, and `restore` reads them back
    /// to the same `prl1p…` / `tprl1p…` address.
    #[test]
    fn pearl_wif_is_what_oyster_imports() {
        for (net, expect) in [
            (
                Network::Mainnet,
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                Network::Testnet,
                "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA",
            ),
        ] {
            let w = address_from_secret("pearl", PRIV1, net).unwrap();
            match &w.secret_std {
                SecretStd::Wif(s) => assert_eq!(s, expect, "{net:?}"),
                _ => panic!("expected SecretStd::Wif"),
            }
            let again = address_from_secret("pearl", expect, net).unwrap();
            assert_eq!(again.address, w.address, "{net:?}");
        }
    }

    /// Unknown coin ticker → WalletError::UnknownCoin.
    #[test]
    fn unknown_coin_errors() {
        assert!(matches!(
            address_from_secret("nope", PRIV1, Network::Mainnet),
            Err(WalletError::UnknownCoin(_))
        ));
    }

    /// SCASH — Bitcoin's base58 bytes under its own bech32 HRP "scash"
    /// (scashnetwork/scash@adf24717 src/kernel/chainparams.cpp L644, `CScashMainParams`).
    ///
    /// The expected address is BIP173's privkey=1 witness program
    /// `751e76e8199196d454941c45d1b3a323f1433bd6` (the program of BIP173's own
    /// `bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4`) encoded under HRP `scash` by a from-scratch
    /// transcription of BIP173's Python reference encoder (sipa/bech32 `segwit_addr.py`), which
    /// reproduces that BIP173 vector under `bc` and decodes the live Scash address
    /// `scash1qy48v7frkutlthqq7uqs8lk5fam24tghjdxqtf5` (a Scash web wallet's published donation
    /// address) with a valid checksum.  Legacy P2PKH (version 0x00) stays Bitcoin's.
    #[test]
    fn scash_hrp_over_bitcoin_hash160() {
        let w = address_from_secret("scash", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, "scash1qw508d6qejxtdg4y5r3zarvary0c5xw7kzck46d");
        let l = address_from_secret_kind("scash", PRIV1, Network::Mainnet, true).unwrap();
        assert_eq!(l.address, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
        // Same WIF as Bitcoin (SECRET_KEY 128, L640): the restore path is unchanged.
        match w.secret_std {
            SecretStd::Wif(s) => {
                assert_eq!(s, "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn");
            }
            _ => panic!("expected SecretStd::Wif"),
        }
    }

    /// ALPHA (Unicity) — Bitcoin params except bech32 HRP "alpha".  The witness program (5-bit
    /// data) is HRP-independent and equals Bitcoin's for privkey=1; only the "alpha1" HRP and the
    /// trailing 6-char checksum differ.  The legacy P2PKH form (version 0x00) is Bitcoin-identical,
    /// pinning the non-HRP bytes.  Source: unicitynetwork/alpha (MIT) src/kernel/chainparams.cpp.
    #[test]
    fn alpha_hrp_over_bitcoin_hash160() {
        let w = address_from_secret("alpha", PRIV1, Network::Mainnet).unwrap();
        // HRP + HRP-independent data prefix (same witness program as BTC's bc1qw508d6…).
        assert!(
            w.address
                .starts_with("alpha1qw508d6qejxtdg4y5r3zarvary0c5xw7k"),
            "unexpected alpha address: {}",
            w.address
        );
        let l = address_from_secret_kind("alpha", PRIV1, Network::Mainnet, true).unwrap();
        assert_eq!(l.address, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
    }

    // ---- runtime `family:params` coin tokens (UNVERIFIED escape hatch) ----

    /// A `p2pkh:` token with Bitcoin's bytes reproduces Bitcoin's legacy address for privkey=1.
    #[test]
    fn token_p2pkh_reproduces_bitcoin_legacy() {
        assert!(is_custom_token("p2pkh:ver=0x00,wif=0x80"));
        let w = address_from_secret("p2pkh:ver=0x00,wif=0x80", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
        assert_eq!(w.coin, "p2pkh:ver=0x00,wif=0x80");
    }

    /// A `segwit:` token with HRP "bc" reproduces Bitcoin's bech32 address for privkey=1.
    #[test]
    fn token_segwit_reproduces_bitcoin_bech32() {
        let w = address_from_secret("segwit:hrp=bc,wif=0x80", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
    }

    /// A `cryptonote:net=18` token reproduces Monero's mainnet address for a fixed spend key —
    /// same encoder as the `xmr` table row (network byte 18), so the address matches byte-for-byte.
    #[test]
    fn token_cryptonote_matches_xmr_row() {
        let key = "0000000000000000000000000000000000000000000000000000000000000001";
        let from_row = address_from_secret("xmr", key, Network::Mainnet).unwrap();
        let from_token = address_from_secret("cryptonote:net=18", key, Network::Mainnet).unwrap();
        assert_eq!(from_row.address, from_token.address);
    }

    /// Decimal and 0x-hex integer forms are equivalent (18 == 0x12).
    #[test]
    fn token_int_decimal_and_hex_equivalent() {
        let key = "0000000000000000000000000000000000000000000000000000000000000001";
        let dec = address_from_secret("cryptonote:net=18", key, Network::Mainnet).unwrap();
        let hex = address_from_secret("cryptonote:net=0x12", key, Network::Mainnet).unwrap();
        assert_eq!(dec.address, hex.address);
    }

    /// A `taproot:hrp=prl` token reproduces the Pearl row's address — same encoder, same HRP.
    #[test]
    fn token_taproot_matches_pearl_row() {
        let row = address_from_secret("pearl", KAT_PRIV, Network::Mainnet).unwrap();
        let token = address_from_secret("taproot:hrp=prl", KAT_PRIV, Network::Mainnet).unwrap();
        assert_eq!(token.address, row.address);
        assert_eq!(token.address, KAT_PRL);
    }

    /// A `kaspa:prefix=kaspa` token reproduces the `kas` row's address.
    #[test]
    fn token_kaspa_matches_kas_row() {
        let row = address_from_secret("kas", PRIV1, Network::Mainnet).unwrap();
        let token = address_from_secret("kaspa:prefix=kaspa", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(token.address, row.address);
    }

    /// The four zero-parameter family tokens reproduce their table rows exactly — nothing is read out
    /// of the token, so the token and the row must agree byte-for-byte.
    #[test]
    fn token_zero_parameter_families_match_their_rows() {
        for (token, ticker) in [
            ("ethereum:", "eth"),
            ("ergo:", "erg"),
            ("alephium:", "alph"),
            ("xdag:", "xdag"),
            ("noid:", "noid"),
            ("quantus:", "quan"),
            ("xelis:", "xel"),
            ("neb:", "neb"),
            ("groestlcoin:", "grs"),
        ] {
            let t = address_from_secret(token, PRIV1, Network::Mainnet).unwrap();
            let r = address_from_secret(ticker, PRIV1, Network::Mainnet).unwrap();
            assert_eq!(t.address, r.address, "{token}");
            assert!(is_custom_token(token), "{token} must be flagged UNVERIFIED");
        }
    }

    /// Malformed tokens surface `BadCoinToken`, not a silent wrong address.
    #[test]
    fn token_errors_are_typed() {
        assert!(matches!(
            address_from_secret("segwit:wif=0x80", PRIV1, Network::Mainnet), // missing hrp
            Err(WalletError::BadCoinToken(_))
        ));
        assert!(matches!(
            // Unrecognised parameter — ignoring it would mint a wrong-parameter address.
            address_from_secret("cryptonote:net=18,net_tets=53", PRIV1, Network::Mainnet),
            Err(WalletError::BadCoinToken(_))
        ));
        assert!(matches!(
            address_from_secret("bogus:x=1", PRIV1, Network::Mainnet), // unknown family
            Err(WalletError::BadCoinToken(_))
        ));
        assert!(matches!(
            address_from_secret("p2pkh:ver=999,wif=0x80", PRIV1, Network::Mainnet), // byte oob
            Err(WalletError::BadCoinToken(_))
        ));
    }

    /// LTC SegWit v0 P2WPKH for privkey=1.
    /// KAT source: same hash160 as BTC privkey=1 (algorithm-identical), encoded bech32 HRP "ltc".
    /// Chain params confirmed: litecoin-project/litecoin/src/chainparams.cpp
    ///   PUBKEY_ADDRESS=48(0x30), SECRET_KEY=176(0xb0), bech32_hrp="ltc".
    /// Address computed via independent JS bech32 implementation and cross-verified.
    #[test]
    fn ltc_segwit_v0_privkey_one() {
        let w = address_from_secret("ltc", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, "ltc1qw508d6qejxtdg4y5r3zarvary0c5xw7kgmn4n9");
        assert_eq!(w.coin, "ltc");
        match &w.secret_std {
            SecretStd::Wif(s) => {
                // LTC WIF for privkey=1, compressed, wif_byte=0xb0.
                assert_eq!(s, "T33ydQRKp4FCW5LCLLUB7deioUMoveiwekdwUwyfRDeGZm76aUjV");
            }
            _ => panic!("expected SecretStd::Wif"),
        }
    }

    /// VTC SegWit v0 for privkey=1, plus the `--legacy` `V…` form.
    /// Chain params confirmed: vertcoin-project/vertcoin-core/src/chainparams.cpp
    ///   PUBKEY_ADDRESS=71(0x47), SECRET_KEY=128(0x80), bech32_hrp="vtc".
    /// Addresses computed via an independent JS bech32 + base58check oracle, itself validated
    /// against two published constants (BIP173's `bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4`
    /// and BTC legacy `1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH`) before deriving these.
    #[test]
    fn vtc_segwit_v0_and_legacy_privkey_one() {
        let w = address_from_secret("vtc", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, "vtc1qw508d6qejxtdg4y5r3zarvary0c5xw7kuk9r06");
        assert_eq!(w.coin, "vtc");
        match &w.secret_std {
            // VTC shares Bitcoin's WIF byte (0x80), so the WIF is Bitcoin's for the same key.
            SecretStd::Wif(s) => {
                assert_eq!(s, "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn");
            }
            _ => panic!("expected SecretStd::Wif"),
        }

        let legacy = address_from_secret_kind("vtc", PRIV1, Network::Mainnet, true).unwrap();
        assert_eq!(legacy.address, "Vkg6Ts44mskyD668xZkxFkjqovjXX9yUzZ");

        let testnet = address_from_secret("vtc", PRIV1, Network::Testnet).unwrap();
        assert_eq!(
            testnet.address,
            "tvtc1qw508d6qejxtdg4y5r3zarvary0c5xw7ktyx2us"
        );
    }

    /// FIRO P2PKH for privkey=1.
    /// Chain params confirmed: firoorg/firo/src/chainparams.cpp
    ///   PUBKEY_ADDRESS=82(0x52), SECRET_KEY=210(0xd2); testnet PUBKEY_ADDRESS=65(0x41).
    /// Address computed via the same independent JS base58check oracle described above.
    #[test]
    fn firo_p2pkh_privkey_one() {
        let w = address_from_secret("firo", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, "aBPjJ4LEarrcCrd6EBRTb8jVjUZuHQFVnD");
        assert_eq!(w.coin, "firo");
        match &w.secret_std {
            SecretStd::Wif(s) => {
                assert_eq!(s, "Y4mR4tfumHPsdfnK8utYBYsHGFBzJswfBmpNWPkt7VGU91p8Yd1d");
            }
            _ => panic!("expected SecretStd::Wif"),
        }

        let testnet = address_from_secret("firo", PRIV1, Network::Testnet).unwrap();
        assert_eq!(testnet.address, "TLeUZDGLWnyiJVFcp3m3M1782uBsGWa8uf");
    }

    /// MEWC P2PKH for privkey=1.
    /// Chain params confirmed: Meowcoin-Foundation/Meowcoin/src/kernel/chainparams.cpp
    ///   PUBKEY_ADDRESS=50(0x32), SECRET_KEY=112(0x70); testnet PUBKEY_ADDRESS=109(0x6d).
    /// Address computed via the same independent JS base58check oracle described above.
    #[test]
    fn mewc_p2pkh_privkey_one() {
        let w = address_from_secret("mewc", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, "MJaRnao1s62a2zAKSkmG582KbLKianqb7v");
        assert_eq!(w.coin, "mewc");
        match &w.secret_std {
            SecretStd::Wif(s) => {
                assert_eq!(s, "HZwd35MkcDcQ8xV2wVD2AVbYsfW4VsNREUmbfsobzbQiYaKZBbVi");
            }
            _ => panic!("expected SecretStd::Wif"),
        }

        let testnet = address_from_secret("mewc", PRIV1, Network::Testnet).unwrap();
        assert_eq!(testnet.address, "m3X1szP1kjNGHZPRtWR4gX5jj6XNYKHWwN");
    }

    /// EVR P2PKH for privkey=1.
    /// Chain params confirmed: EvrmoreOrg/Evrmore/src/chainparams.cpp
    ///   PUBKEY_ADDRESS=33(0x21), SECRET_KEY=128(0x80); testnet PUBKEY_ADDRESS=111(0x6f).
    /// Address computed via the same independent JS base58check oracle described above. That run
    /// also reproduced BTC version 0 as 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH and MEWC version 50 as
    /// the address the test above asserts, so the oracle is pinned to two rows this tree already
    /// trusts before it is believed about a third.
    ///
    /// Evrmore keeps Bitcoin's WIF byte, so the secret renders as Bitcoin's privkey=1 WIF. That is
    /// not a copy-paste error: a WIF carries the key and the compression flag, not the chain.
    /// The testnet version byte is Bitcoin's too, so the testnet address is Bitcoin's as well.
    #[test]
    fn evr_p2pkh_privkey_one() {
        let w = address_from_secret("evr", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, "ETqB3jj7o29g8cnr2d6qpzPwtkwgTuXt3Q");
        assert_eq!(w.coin, "evr");
        match &w.secret_std {
            SecretStd::Wif(s) => {
                assert_eq!(s, "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn");
            }
            _ => panic!("expected SecretStd::Wif"),
        }

        let testnet = address_from_secret("evr", PRIV1, Network::Testnet).unwrap();
        assert_eq!(testnet.address, "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r");
    }

    /// CFX Core Space for the keypair `Conflux-Chain/js-conflux-sdk` publishes as its canonical
    /// vector (`test/util/sign.test.js`: `KEY` and `ADDRESS`). The same assertion lives in
    /// `families::conflux`; this one goes through the public `address_from_secret` seam, so it also
    /// pins the coin row, the network choice and the secret rendering.
    ///
    /// The secret is printed as bare Ethereum hex rather than a WIF, because Conflux reuses
    /// secp256k1 and Ethereum's keystore format and its tooling imports that form.
    #[test]
    fn cfx_conflux_sdk_vector() {
        const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let testnet = address_from_secret("cfx", KEY, Network::Testnet).unwrap();
        assert_eq!(
            testnet.address,
            "cfxtest:aasm4c231py7j34fghntcfkdt2nm9xv1tu6jd3r1s7"
        );
        assert_eq!(testnet.coin, "cfx");

        let w = address_from_secret("cfx", KEY, Network::Mainnet).unwrap();
        assert_eq!(w.address, "cfx:aasm4c231py7j34fghntcfkdt2nm9xv1tu0dukn7m1");
        match &w.secret_std {
            SecretStd::EthHex(h) => assert_eq!(h, &format!("0x{KEY}")),
            _ => panic!("expected SecretStd::EthHex"),
        }

        // The two networks carry the same 20 bytes under different checksums, so neither string
        // decodes on the other network. This is the mistake a prefix swap would make.
        assert!(coins_conflux_decode(&w.address).is_some());
        assert_eq!(
            coins_conflux_decode(&w.address).unwrap().addr,
            coins_conflux_decode(&testnet.address).unwrap().addr
        );
        assert_eq!(detect_family(&w.address), Some(Family::Conflux));
        assert_eq!(check(&w.address, Family::Conflux), Verdict::Ok);
        // An Ethereum address must not be read as Conflux, nor the reverse: the same key has a
        // valid `0x…` eSpace address and it is a different payout target.
        let eth = address_from_secret("eth", KEY, Network::Mainnet).unwrap();
        assert_eq!(detect_family(&eth.address), Some(Family::Ethereum));
        assert!(matches!(
            check(&eth.address, Family::Conflux),
            Verdict::Mismatch { .. }
        ));
    }

    fn coins_conflux_decode(a: &str) -> Option<forager_addr::codec::conflux::Decoded> {
        forager_addr::codec::conflux::decode(a)
    }

    /// KAD P2PKH for privkey=1.
    /// Chain params confirmed: kadikamateam/kadikama/src/chainparams.cpp
    ///   PUBKEY_ADDRESS=45(0x2d), SECRET_KEY=176(0xb0); testnet PUBKEY_ADDRESS=46(0x2e).
    /// Address computed via the same independent base58check oracle described above, which was
    /// re-checked in the same run against BTC version 0 and reproduced
    /// 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH.
    ///
    /// Mainnet and testnet both render a leading `K`: version 45 spans K7D9…KWYk and version 46
    /// spans KWYk…KutM, adjacent ranges. So the leading character does NOT separate the networks
    /// here, and only the decoded version byte does — which is why the testnet assertion below is
    /// a whole address and not a prefix test.
    #[test]
    fn kad_p2pkh_privkey_one() {
        let w = address_from_secret("kad", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, "KHtQs3JaKBiBwpTtKf6feVfPSp3131uG3M");
        assert_eq!(w.coin, "kad");
        match &w.secret_std {
            SecretStd::Wif(s) => {
                assert_eq!(s, "T33ydQRKp4FCW5LCLLUB7deioUMoveiwekdwUwyfRDeGZm76aUjV");
            }
            _ => panic!("expected SecretStd::Wif"),
        }

        let testnet = address_from_secret("kad", PRIV1, Network::Testnet).unwrap();
        assert_eq!(testnet.address, "KhE1r9bs2NB4mFbyM5Rz8cwB5KHwmcP829");
    }

    /// DOGE P2PKH for privkey=1.
    /// Chain params confirmed: dogecoin/dogecoin/src/chainparams.cpp
    ///   PUBKEY_ADDRESS=30(0x1e), SECRET_KEY=158(0x9e).
    /// Address computed via independent JS base58check implementation from privkey=1 hash160.
    #[test]
    fn doge_p2pkh_privkey_one() {
        let w = address_from_secret("doge", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, "DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE");
        assert_eq!(w.coin, "doge");
        match &w.secret_std {
            SecretStd::Wif(s) => {
                assert_eq!(s, "QNcdLVw8fHkixm6NNyN6nVwxKek4u7qrioRbQmjxac5TVoTtZuot");
            }
            _ => panic!("expected SecretStd::Wif"),
        }
    }

    /// Mainnet address and WIF for privkey=1, for every base58 P2PKH row added from the coin's own
    /// chain parameters (each row in `coins.rs` cites the repository, commit, file and lines).
    ///
    /// Expected values come from an independent from-scratch Python oracle (secp256k1, HASH160,
    /// base58check, WIF), not from this crate. Before it was trusted with these rows, the same run
    /// reproduced BTC `1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH` /
    /// `KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn`, the Zcash-family
    /// `t1UYsZVJkLPeMjxEtACvSxfWuNmddpWfxzs`, and the `btc` BIP44 vector in `tests/hd_kat.rs`.
    ///
    /// Several rows deliberately repeat another coin's bytes, and the repeated strings are the
    /// check that they do: `rtm`, `avn` and `xbtx` are Ravencoin's (0x3c, 0x80), `vrsc` is
    /// Komodo's (0x3c, 0xbc), `xvg` and `dnr` are Dogecoin's (0x1e, 0x9e), `zcl` is Zcash's and
    /// `glink` is Ycash's. A row that carries the same bytes as another mints the same address for
    /// the same key; detection reports the family, never the coin.
    ///
    /// What ties each row to its chain is not this test but `forager-addr`'s
    /// `live_chain_addresses_decode_under_their_coin_rows`, which decodes addresses the networks
    /// issued under the same rows.
    #[test]
    fn source_verified_p2pkh_rows_privkey_one() {
        for (ticker, address, wif) in [
            (
                "tls",
                "Tjz5YKZdDySb7vPhqU6Mq8NufQSowbLGS9",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                "rtm",
                "RKxTdfmtxtfLDKZBgx6SvNkBtNu9jRYnLh",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                "xvg",
                "DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE",
                "QNcdLVw8fHkixm6NNyN6nVwxKek4u7qrioRbQmjxac5TVoTtZuot",
            ),
            (
                "vrsc",
                "RKxTdfmtxtfLDKZBgx6SvNkBtNu9jRYnLh",
                "Up1YVLk7uuErCHVQyFCtfinZngmdwfyfc47WCQ8oJxgowjVzNeqs",
            ),
            (
                "zny",
                "Zn48Jx2wsgPjPRV1Cm6971Ti6yJxgCpKbb",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                "ytn",
                "Ya3KMd95k916w84k8W6BedeMDTY8YNzwWo",
                "KCKZKrKeXuguredV2KYqvQducSiEgUMR2Ld2pscePrhYeDYFHX5t",
            ),
            (
                "avn",
                "RKxTdfmtxtfLDKZBgx6SvNkBtNu9jRYnLh",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                "lcc",
                "CT9A8CEgF7qJ3T6QuXSFQN31kEexxxa2oX",
                "T33ydQRKp4FCW5LCLLUB7deioUMoveiwekdwUwyfRDeGZm76aUjV",
            ),
            (
                "ftc",
                "6pQiLg4eJbM2bP9CZemnccDzwB3kz2Ae1x",
                "N1LYBvAjrq6XNUt5Xm3p3iSALhXdYRWE7jTWTWCSix24zWLX171A",
            ),
            (
                "btx",
                "2Ph5WUnUVcFPbccFJ37HHEEM1dDP8UVadZ",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                "dnr",
                "DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE",
                "QNcdLVw8fHkixm6NNyN6nVwxKek4u7qrioRbQmjxac5TVoTtZuot",
            ),
            (
                "scc",
                "sUvfdj9d7cnHNVcpHDkASXSKoAeTsKojEm",
                "eRhXeqAbHtnnXvMLvArwR2wDxvq3CsbvBmbyZvexE4g5FFMGBQju",
            ),
            (
                "grlc",
                "GUXByHDZLvU4DnVH9imSFckt3HEQ5cFgE5",
                "T33ydQRKp4FCW5LCLLUB7deioUMoveiwekdwUwyfRDeGZm76aUjV",
            ),
            (
                "xmg",
                "9ESLFKrNZg8HVyyiiAmhXMriiCbRK8FVhb",
                "NtpKctL8ukbMDaxgrDRApm15qJjYYw8b6PCHpEH1fpYLgVWRA3wC",
            ),
            (
                "xbtx",
                "RKxTdfmtxtfLDKZBgx6SvNkBtNu9jRYnLh",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                "yec",
                "s1Xt1mrPG6QvByYAQdnxZ8cKck8XoTt3xBY",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                "zcl",
                "t1UYsZVJkLPeMjxEtACvSxfWuNmddpWfxzs",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                "glink",
                "s1Xt1mrPG6QvByYAQdnxZ8cKck8XoTt3xBY",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                "ltz",
                "L1JRPTaJj5C4b9W5GFtRG2Gvo1n8EGatNiz",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                "urx",
                "UYfHWYACeLNLknfstJkzoNvUvQxhMqow4w",
                "2mxZrwKo6qzehDADdujiZ68qzDQq22FixJUZiTA8tk3YPUVYWdgM",
            ),
            (
                "krgn",
                "KHtQs3JaKBiBwpTtKf6feVfPSp3131uG3M",
                "XBHddvWWiMu3nZhhpTXBQWJMmdz5JNKJD85b9fgKAckCT2coW3Y4",
            ),
            (
                "vips",
                "VMLVUkkn4hJ6Pex3w9RdmdU4BRUarszhHH",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                "pepew",
                "PKGSi8HTQzLx89rkZrRrVkPFjrcSC55NP9",
                "XBHddvWWiMu3nZhhpTXBQWJMmdz5JNKJD85b9fgKAckCT2coW3Y4",
            ),
            (
                "juno",
                "t1UYsZVJkLPeMjxEtACvSxfWuNmddpWfxzs",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                "yda",
                "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
        ] {
            let w = address_from_secret(ticker, PRIV1, Network::Mainnet).unwrap();
            assert_eq!(w.address, address, "{ticker}");
            assert_eq!(w.coin, ticker);
            match &w.secret_std {
                SecretStd::Wif(s) => assert_eq!(s, wif, "{ticker} wif"),
                _ => panic!("{ticker}: expected SecretStd::Wif"),
            }
            // No testnet bytes were source-verified for these rows, so testnet must refuse.
            assert!(
                address_from_secret(ticker, PRIV1, Network::Testnet).is_err(),
                "{ticker} must refuse --testnet"
            );
        }
    }

    /// The SegWit v0 rows added from source: default bech32 address, `--legacy` base58 address and
    /// WIF for privkey=1, from the same independent Python oracle as the P2PKH rows above (its
    /// bech32 encoder reproduced BIP173's `bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4` first).
    ///
    /// `qtc` is Bitcoin's bytes exactly, so every one of its strings is Bitcoin's. `lpepe`'s
    /// base58 bytes are Litecoin's, so its legacy address and WIF are Litecoin's; only the HRP
    /// differs.
    #[test]
    fn source_verified_segwit_rows_privkey_one() {
        for (ticker, bech, legacy, wif) in [
            (
                "qtc",
                "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                "kcn",
                "kc1qw508d6qejxtdg4y5r3zarvary0c5xw7krw57ta",
                "CT9A8CEgF7qJ3T6QuXSFQN31kEexxxa2oX",
                "AcgzAVRUNzYwLdrvwvf3kK9fBF4QGCdFaiVUNXX9v6zGK22GbZxJ",
            ),
            (
                "rin",
                "rin1qw508d6qejxtdg4y5r3zarvary0c5xw7kjxphaw",
                "RKxTdfmtxtfLDKZBgx6SvNkBtNu9jRYnLh",
                "Up1YVLk7uuErCHVQyFCtfinZngmdwfyfc47WCQ8oJxgowjVzNeqs",
            ),
            (
                "lpepe",
                "lpep1qw508d6qejxtdg4y5r3zarvary0c5xw7kgve39y",
                "LVuDpNCSSj6pQ7t9Pv6d6sUkLKoqDEVUnJ",
                "T33ydQRKp4FCW5LCLLUB7deioUMoveiwekdwUwyfRDeGZm76aUjV",
            ),
            (
                "sugar",
                "sugar1qw508d6qejxtdg4y5r3zarvary0c5xw7kjjlkp2",
                "SXyGazfm6S3xfcySmD6QNkZYmtfysC2jvc",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                "advc",
                "advc1qw508d6qejxtdg4y5r3zarvary0c5xw7kgv5ylw",
                "AST9CekEhDWuxHPynRmeyjg5biNFSijvb3",
                "KCKZKrKeXuguredV2KYqvQducSiEgUMR2Ld2pscePrhYeDYFHX5t",
            ),
            (
                "mgpc",
                "mgpc1qw508d6qejxtdg4y5r3zarvary0c5xw7ku8f2z9",
                "Mhv2mh6JaGVSrRJQUB6aZFJ7DqafF638qD",
                "YDM3e42owSK1cBo5gzHRyixmWgPe9JDPMDSW4r6yby2BRM1XYTbV",
            ),
            (
                "mwc",
                "mwc1qw508d6qejxtdg4y5r3zarvary0c5xw7ksv33l9",
                "9ESLFKrNZg8HVyyiiAmhXMriiCbRK8FVhb",
                "KCKZKrKeXuguredV2KYqvQducSiEgUMR2Ld2pscePrhYeDYFHX5t",
            ),
            (
                "cpu",
                "cpu1qw508d6qejxtdg4y5r3zarvary0c5xw7kdd9rr0",
                "CT9A8CEgF7qJ3T6QuXSFQN31kEexxxa2oX",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                "lync",
                "lc1qw508d6qejxtdg4y5r3zarvary0c5xw7kxflmtz",
                "2dLmQxZe2WHHnWjpFwx3uJC75Q9jHRDnqBm",
                "Ke4T3LQM4NSKnCfngYjXJvvNMkKCBjAbWfVRWEevsHxgVD9XQvN5",
            ),
            (
                "mbc",
                "mbc1qw508d6qejxtdg4y5r3zarvary0c5xw7ktef2l2",
                "BeTx9ye6pkuYQapErgmcS7VSVE95Wwkeiz",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            ),
            (
                "bcbo",
                "bb1qw508d6qejxtdg4y5r3zarvary0c5xw7kzhnxsh",
                "BF8MAsLp7aSfb9g9qGSHwzDerit8nAZAJX",
                "PdiUUh8dnXB36B2XcbPdodUX5Ujoj2VDubJwcW1V8DJu69XHZWGg",
            ),
        ] {
            let w = address_from_secret(ticker, PRIV1, Network::Mainnet).unwrap();
            assert_eq!(w.address, bech, "{ticker}");
            match &w.secret_std {
                SecretStd::Wif(s) => assert_eq!(s, wif, "{ticker} wif"),
                _ => panic!("{ticker}: expected SecretStd::Wif"),
            }
            let l = address_from_secret_kind(ticker, PRIV1, Network::Mainnet, true).unwrap();
            assert_eq!(l.address, legacy, "{ticker} --legacy");
            assert!(
                address_from_secret(ticker, PRIV1, Network::Testnet).is_err(),
                "{ticker} must refuse --testnet"
            );
        }
    }

    /// OPCA (Opacra) for privkey=1: Monero's derivation under network prefix 30598. The expected
    /// address comes from an independent Python oracle (from-scratch ed25519 and Keccak-256) that
    /// first reproduced the moneroexamples vector `families::cryptonote` pins
    /// (`46HSxE7Koi…EupMt6`). The prefix itself is tied to the chain by the Opacra dev-fund address
    /// in `forager-addr`'s live-address test.
    #[test]
    fn opca_cryptonote_privkey_one() {
        let w = address_from_secret("opca", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(
            w.address,
            "Pa2TGYJimYM4zuYqTSgeyw8td1YJh8u9DCwzWsmp5HmnEgsSJCQKh3Riv8m55AmRu4fua7NxW3FJ6depfE7esfL88dQMGBBgJN"
        );
        assert_eq!(w.address.len(), 98);
        assert!(address_from_secret("opca", PRIV1, Network::Testnet).is_err());
    }

    /// QU (Quinvium) and PINCH use Ethereum's address unchanged, so privkey=1 gives the address
    /// every Ethereum tool prints for it (the EIP-55 form of
    /// `7e5f4552091a69125d5dfcb7b8c2659029395bdf`). Neither chain has a network parameter to model.
    #[test]
    fn qu_and_pinch_are_ethereum_addresses() {
        for ticker in ["qu", "pinch"] {
            let w = address_from_secret(ticker, PRIV1, Network::Mainnet).unwrap();
            assert_eq!(
                w.address, "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
                "{ticker}"
            );
        }
    }

    /// RVN P2PKH for privkey=1.
    /// Chain params confirmed: RavenProject/Ravencoin/src/chainparams.cpp
    ///   PUBKEY_ADDRESS=60(0x3c), SECRET_KEY=128(0x80).
    /// Address computed via independent JS base58check implementation from privkey=1 hash160.
    #[test]
    fn rvn_p2pkh_privkey_one() {
        let w = address_from_secret("rvn", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, "RKxTdfmtxtfLDKZBgx6SvNkBtNu9jRYnLh");
        assert_eq!(w.coin, "rvn");
        match &w.secret_std {
            SecretStd::Wif(s) => {
                // RVN uses wif_byte=0x80 (same as BTC), so WIF is identical.
                assert_eq!(s, "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn");
            }
            _ => panic!("expected SecretStd::Wif"),
        }
    }

    /// KLS (Karlsen) address for privkey=1.
    ///
    /// This is a wiring test, not an independent oracle: the two primitives `dispatch` composes
    /// are each independently KAT-verified elsewhere — `internal_xonly` against the BIP86
    /// Taproot vector above, `codec::cashaddr::encode` against the upstream
    /// `karlsen-network/rusty-karlsen` / `kaspanet/rusty-kaspa` bech32 test vectors (see
    /// `codec/cashaddr.rs`). This only proves `dispatch` wires them together correctly: right
    /// prefix, right version byte (0 = PubKey), and no accidental Taproot tweak (Kaspa/Karlsen
    /// addresses carry the *untweaked* x-only key, unlike BIP341).
    #[test]
    fn kls_address_matches_manual_xonly_plus_cashaddr() {
        let priv32 = hex32(PRIV1);
        let d = curves::secp256k1::scalar_in_range(&priv32).unwrap();
        let xonly = curves::secp256k1::internal_xonly(&d);
        let expected = crate::codec::cashaddr::encode("karlsen", 0, &xonly);

        let w = address_from_secret("kls", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, expected);
        assert!(w.address.starts_with("karlsen:"), "{}", w.address);
        match &w.secret_std {
            SecretStd::RawHex(s) => assert_eq!(s.len(), 64),
            _ => panic!("expected SecretStd::RawHex"),
        }
    }

    #[test]
    fn kls_testnet_prefix() {
        let w = address_from_secret("kls", PRIV1, Network::Testnet).unwrap();
        assert!(w.address.starts_with("karlsentest:"), "{}", w.address);
    }

    #[test]
    fn kls_generate_roundtrips() {
        let w = generate("kls", Network::Mainnet).unwrap();
        assert!(w.address.starts_with("karlsen:"), "{}", w.address);
        assert_eq!(w.coin, "kls");
        assert_eq!(w.secret_hex.len(), 64);
    }

    /// KAS (Kaspa) address for privkey=1 — same wiring test rationale as `kls` above, just the
    /// upstream `kaspa`/`kaspatest` prefix instead of the Karlsen fork's.
    #[test]
    fn kas_address_matches_manual_xonly_plus_cashaddr() {
        let priv32 = hex32(PRIV1);
        let d = curves::secp256k1::scalar_in_range(&priv32).unwrap();
        let xonly = curves::secp256k1::internal_xonly(&d);
        let expected = crate::codec::cashaddr::encode("kaspa", 0, &xonly);

        let w = address_from_secret("kas", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, expected);
        assert!(w.address.starts_with("kaspa:"), "{}", w.address);
    }

    #[test]
    fn kas_testnet_prefix() {
        let w = address_from_secret("kas", PRIV1, Network::Testnet).unwrap();
        assert!(w.address.starts_with("kaspatest:"), "{}", w.address);
    }

    /// SPR (Spectre) address for privkey=1 — same wiring-test rationale as `kls`/`kas` above, with
    /// the `spectre`/`spectretest` prefixes from `spectre-project/rusty-spectre`
    /// `crypto/addresses/src/lib.rs` (`Prefix::as_str`). Spectre is a rusty-kaspa fork that left the
    /// address crate untouched, so version 0 (`PubKey`) over the *untweaked* x-only key still holds.
    #[test]
    fn spr_address_matches_manual_xonly_plus_cashaddr() {
        let priv32 = hex32(PRIV1);
        let d = curves::secp256k1::scalar_in_range(&priv32).unwrap();
        let xonly = curves::secp256k1::internal_xonly(&d);
        let expected = crate::codec::cashaddr::encode("spectre", 0, &xonly);

        let w = address_from_secret("spr", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, expected);
        assert!(w.address.starts_with("spectre:"), "{}", w.address);
    }

    #[test]
    fn spr_testnet_prefix() {
        let w = address_from_secret("spr", PRIV1, Network::Testnet).unwrap();
        assert!(w.address.starts_with("spectretest:"), "{}", w.address);
    }

    #[test]
    fn spr_generate_roundtrips() {
        let w = generate("spr", Network::Mainnet).unwrap();
        assert!(w.address.starts_with("spectre:"), "{}", w.address);
        assert_eq!(w.coin, "spr");
        assert_eq!(w.secret_hex.len(), 64);
    }

    /// UBQ (Ubiq) shares Ethereum's address derivation (it's an Ethereum fork) — should match
    /// ETC/ETH's already-KAT-verified address for the same privkey.
    #[test]
    fn ubq_address_matches_eth() {
        let w = address_from_secret("ubq", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
        assert_eq!(w.coin, "ubq");
    }

    /// ERG (Ergo) address for privkey=1, against the independent Python-oracle vectors computed
    /// in `families::ergo::tests` (see that module for how they were derived).
    #[test]
    fn erg_mainnet_address_privkey_one() {
        let w = address_from_secret("erg", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(
            w.address,
            "9fSgJ7BmUxBQJ454prQDQ7fQMBkXPLaAmDnimgTtjym6FYPHjAV"
        );
        assert_eq!(w.coin, "erg");
        match &w.secret_std {
            SecretStd::RawHex(s) => assert_eq!(s.len(), 64),
            _ => panic!("expected SecretStd::RawHex"),
        }
    }

    #[test]
    fn erg_testnet_address_privkey_one() {
        let w = address_from_secret("erg", PRIV1, Network::Testnet).unwrap();
        assert_eq!(
            w.address,
            "3WwXpssaZwcNzaGMv3AgxBdTPJQBt5gCmqBsg3DykQ39bYdhJBsN"
        );
    }

    /// ALPH (Alephium) address, against the official `alephium/alephium-web3` KAT (see
    /// `families::alephium::tests` for the source). Also confirms mainnet/testnet produce the
    /// identical address (network-agnostic scheme).
    #[test]
    fn alph_address_matches_official_kat() {
        let priv_hex = "91411e484289ec7e8b3058697f53f9b26fa7305158b4ef1a81adfbabcf090e45";
        let w = address_from_secret("alph", priv_hex, Network::Mainnet).unwrap();
        assert_eq!(w.address, "1ACCkgFfmTif46T3qK12znuWjb5Bk9jXpqaeWt2DXx8oc");
        assert_eq!(w.coin, "alph");

        let w_testnet = address_from_secret("alph", priv_hex, Network::Testnet).unwrap();
        assert_eq!(w_testnet.address, w.address);
    }

    /// NOID (Parano1d) through the public seam. The vector is the reference node's own key store
    /// (see `families::noid::tests::MASTER_VECTORS`): this master secret, imported into the official
    /// wallet, shows this address as address 0. The test pins the row, the routing around the
    /// secp256k1 range check, the printed secret and network agnosticism.
    #[test]
    fn noid_master_secret_through_the_public_seam() {
        const MASTER: &str = "d008285e7bbc3fc1374e12978cbb5a434a5e9e8129e26b883761f6ec6f2b385a";
        const ADDR: &str = "o1vckl9ly5walhz8p5yzze98s5t6y6ruaeck236npdvx0dkxfcj25sl74e5v";
        let w = address_from_secret("noid", MASTER, Network::Mainnet).unwrap();
        assert_eq!(w.address, ADDR);
        assert_eq!(w.coin, "noid");
        assert_eq!(w.secret_hex, MASTER);
        match &w.secret_std {
            SecretStd::RawHex(s) => assert_eq!(s, MASTER),
            _ => panic!("expected SecretStd::RawHex"),
        }
        // Network-agnostic: the reference has one HRP.
        let t = address_from_secret("noid", MASTER, Network::Testnet).unwrap();
        assert_eq!(t.address, ADDR);
        // The official import's normalisation: upper case and whitespace are the same secret.
        let spaced = "D008285E 7BBC3FC1 374E1297 8CBB5A43 4A5E9E81 29E26B88 3761F6EC 6F2B385A";
        assert_eq!(
            address_from_secret("noid", spaced, Network::Mainnet)
                .unwrap()
                .address,
            ADDR
        );
        // `dispatch`'s arm agrees with the routed path.
        let priv32 = hex32(MASTER);
        let d = curves::secp256k1::scalar_in_range(&priv32).unwrap();
        let spec = *coins::lookup("noid").unwrap();
        let (addr, _, canon) = dispatch(&spec, &d, &priv32, Network::Mainnet, false).unwrap();
        assert_eq!(addr, ADDR);
        assert_eq!(canon, priv32);
    }

    /// NEB through the public seam: RFC 8032 test 1 as the seed, the address the official
    /// `neb-wallet` v1.0.9 prints for it. The all-zero and all-0xff seeds are valid and outside the
    /// secp256k1 range, so they pin the routing around that check.
    #[test]
    fn neb_seed_through_the_public_seam() {
        const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        const ADDR: &str = "neb1dscsgyng73ckp8re7hedhnpcujj2kt6dg9ssnf8qnl84plg0qp3qltgsvu";
        let w = address_from_secret("neb", SEED, Network::Mainnet).unwrap();
        assert_eq!(w.address, ADDR);
        assert_eq!(w.coin, "neb");
        assert_eq!(w.secret_hex, SEED);
        match &w.secret_std {
            SecretStd::RawHex(s) => assert_eq!(s, SEED),
            _ => panic!("expected SecretStd::RawHex"),
        }
        // Network-agnostic.
        let t = address_from_secret("neb", SEED, Network::Testnet).unwrap();
        assert_eq!(t.address, ADDR);
        assert_eq!(
            address_from_secret("neb", &"0".repeat(64), Network::Mainnet)
                .unwrap()
                .address,
            "neb128cnvkkajp7rmjh2mrawjr872kgzvwpysdmmfhgak5qmz92543rqcacfxq"
        );
        assert_eq!(
            address_from_secret("neb", &"f".repeat(64), Network::Mainnet)
                .unwrap()
                .address,
            "neb1sraf6hdwkxsr6z9juqmx3zzkfl5gzzypguyl3kwqt59eq6fc4e3sypfqm9"
        );
        assert_eq!(
            address_from_secret("neb", &"0".repeat(63), Network::Mainnet).err(),
            Some(WalletError::BadPrivKeyHex)
        );
        // `dispatch`'s arm agrees with the routed path.
        let priv32 = hex32(SEED);
        let d = curves::secp256k1::scalar_in_range(&priv32).unwrap();
        let spec = *coins::lookup("neb").unwrap();
        let (addr, _, canon) = dispatch(&spec, &d, &priv32, Network::Mainnet, false).unwrap();
        assert_eq!(addr, ADDR);
        assert_eq!(canon, priv32);
    }

    #[test]
    fn neb_generate_round_trips() {
        let w = generate("neb", Network::Mainnet).unwrap();
        assert!(w.address.starts_with("neb1"), "{}", w.address);
        assert_eq!(w.address.len(), 62);
        assert_eq!(w.secret_hex.len(), 64);
        let again = address_from_secret("neb", &w.secret_hex, Network::Mainnet).unwrap();
        assert_eq!(again.address, w.address);
        assert_eq!(detect_family(&w.address), Some(Family::Neb));
    }

    /// The all-zero master secret is a valid Parano1d wallet (the official import takes any 64 hex
    /// characters), and it is outside the secp256k1 scalar range. It must derive, not fail with
    /// `PrivKeyOutOfRange`; so must a value at or above the curve order.
    #[test]
    fn noid_accepts_master_secrets_outside_the_secp256k1_range() {
        let zero = "0".repeat(64);
        let w = address_from_secret("noid", &zero, Network::Mainnet).unwrap();
        assert_eq!(
            w.address,
            "o1rujxarvejc9jhfgwnh7hxf9kg2s94hhky2hrsjf4hwfep543y7lsl4x52t"
        );
        let all_ff = "f".repeat(64);
        assert!(address_from_secret("noid", &all_ff, Network::Mainnet).is_ok());
        // Not hex, or not 32 bytes: refused.
        assert_eq!(
            address_from_secret("noid", &"0".repeat(63), Network::Mainnet).err(),
            Some(WalletError::BadPrivKeyHex)
        );
    }

    #[test]
    fn noid_generate_round_trips() {
        let w = generate("noid", Network::Mainnet).unwrap();
        assert!(w.address.starts_with("o1"), "{}", w.address);
        assert_eq!(w.address.len(), 60);
        assert_eq!(w.secret_hex.len(), 64);
        let again = address_from_secret("noid", &w.secret_hex, Network::Mainnet).unwrap();
        assert_eq!(again.address, w.address);
        assert_eq!(detect_family(&w.address), Some(Family::Noid));
    }

    /// The 24 words of `hoon/tests/wallet/helpers.hoon` in `zorp-corp/nockchain@ed1edfcc`, and the
    /// master secret key `hoon/tests/wallet/mod/keygen.hoon` derives from them.
    const NOCK_HOON_PHRASE: &str = "ranch matter impact bright candy cattle quarter boost concert toilet wedding identify belt monitor honey suggest cherry cereal ribbon screen cabbage push urban glove";
    const NOCK_HOON_SK: &str = "15d912dd505f79e3edb96fa0456bd808af56dd15c91f1ce4511fe03783ed89f6";

    /// Nockchain through the public seam. The phrase, the secret key it derives, and the fact that
    /// the three entry points (phrase, secret key hex, `generate`) agree. The official-wallet
    /// vectors follow.
    #[test]
    fn nock_phrase_and_secret_key_agree_through_the_public_seam() {
        let from_phrase = address_from_mnemonic("nock", NOCK_HOON_PHRASE).unwrap();
        assert_eq!(from_phrase.coin, "nock");
        assert_eq!(from_phrase.secret_hex, NOCK_HOON_SK);
        assert_eq!(
            from_phrase.secret_std,
            SecretStd::Mnemonic(NOCK_HOON_PHRASE.to_string())
        );
        assert!(
            (54..=55).contains(&from_phrase.address.len()),
            "{}",
            from_phrase.address
        );
        assert_eq!(detect_family(&from_phrase.address), Some(Family::Nock));

        let from_key = address_from_secret("nock", NOCK_HOON_SK, Network::Mainnet).unwrap();
        assert_eq!(from_key.address, from_phrase.address);
        // The address is network-agnostic.
        let testnet = address_from_secret("nock", NOCK_HOON_SK, Network::Testnet).unwrap();
        assert_eq!(testnet.address, from_phrase.address);
        // Whitespace in a phrase does not matter.
        let spaced = format!(
            "  {}
",
            NOCK_HOON_PHRASE.replace(' ', "   ")
        );
        assert_eq!(
            address_from_mnemonic("nock", &spaced).unwrap().address,
            from_phrase.address
        );
    }

    /// Every official-wallet vector through the three public entry points. The derivation itself is
    /// checked stage by stage in `nock::tests`.
    #[test]
    fn nock_official_wallet_vectors_through_the_public_seam() {
        let mut n = 0;
        for line in nock::tests::WALLET_VECTORS.lines() {
            let f: Vec<&str> = line.split(" ; ").collect();
            let (phrase, sk, v1) = (f[0], f[1], f[4]);
            let w = address_from_mnemonic("nock", phrase).unwrap();
            assert_eq!(w.address, v1, "{phrase}");
            assert_eq!(w.secret_hex, sk);
            assert_eq!(w.secret_std, SecretStd::Mnemonic(phrase.to_string()));
            let from_key = address_from_secret("nock", sk, Network::Mainnet).unwrap();
            assert_eq!(from_key.address, v1);
            assert_eq!(check(v1, Family::Nock), Verdict::Ok);
            n += 1;
        }
        assert_eq!(n, 4);
    }

    #[test]
    fn nock_rejects_bad_phrases_and_out_of_range_keys() {
        assert!(matches!(
            address_from_mnemonic("nock", "not a phrase"),
            Err(WalletError::BadMnemonic(_))
        ));
        // A valid BIP39 phrase with a bad checksum.
        let bad = NOCK_HOON_PHRASE.replacen("glove", "ranch", 1);
        assert!(matches!(
            address_from_mnemonic("nock", &bad),
            Err(WalletError::BadMnemonic(_))
        ));
        // A coin that is not Nockchain does not take a bare phrase.
        assert!(matches!(
            address_from_mnemonic("btc", NOCK_HOON_PHRASE),
            Err(WalletError::BadMnemonic(_))
        ));
        // 0 and the Cheetah group order are not keys; secp256k1's range is irrelevant.
        let order = "7af2599b3b3f22d0563fbf0f990a37b5327aa72330157722d443623eaed4accf";
        for bad in ["0".repeat(64), order.to_string(), "f".repeat(64)] {
            assert_eq!(
                address_from_secret("nock", &bad, Network::Mainnet).err(),
                Some(WalletError::PrivKeyOutOfRange),
                "{bad}"
            );
        }
        // A key above the secp256k1 order but below the Cheetah one is a Nockchain key.
        let high = "7a".to_string() + &"11".repeat(31);
        assert!(address_from_secret("nock", &high, Network::Mainnet).is_ok());
        assert_eq!(
            address_from_secret("nock", "xyz", Network::Mainnet).err(),
            Some(WalletError::PrivKeyOutOfRange)
        );
    }

    #[test]
    fn nock_generate_round_trips() {
        let w = generate("nock", Network::Mainnet).unwrap();
        let SecretStd::Mnemonic(phrase) = &w.secret_std else {
            panic!("a minted Nockchain wallet carries its phrase")
        };
        assert_eq!(phrase.split_whitespace().count(), 24);
        let again = address_from_mnemonic("nock", phrase).unwrap();
        assert_eq!(again.address, w.address);
        assert_eq!(again.secret_hex, w.secret_hex);
        assert_eq!(
            address_from_secret("nock", &w.secret_hex, Network::Mainnet)
                .unwrap()
                .address,
            w.address
        );
        assert_eq!(detect_family(&w.address), Some(Family::Nock));
    }

    /// Quantus through the public seam: the quantus-cli no-derivation vector, whose seed is the
    /// first 32 bytes of the BIP-39 seed of the published mnemonic.
    #[test]
    fn quantus_seed_through_the_public_seam() {
        let s = bip39::seed(
            "orchard answer curve patient visual flower maze noise retreat penalty cage small \
             earth domain scan pitch bottom crunch theme club client swap slice raven",
            "",
        )
        .unwrap();
        let seed_hex = hexbytes::encode(&s.as_bytes()[..32]);
        let w = address_from_secret("quan", &seed_hex, Network::Mainnet).unwrap();
        assert_eq!(
            w.address,
            "qzmTAz3UUw1WGUuVh8nbFmPwcftomduwy6twq6NDR6y9qqtEs"
        );
        assert_eq!(w.coin, "quan");
        assert_eq!(w.secret_hex, seed_hex);
        // Network-agnostic, and the zero seed is valid.
        let t = address_from_secret("quan", &seed_hex, Network::Testnet).unwrap();
        assert_eq!(t.address, w.address);
        assert!(address_from_secret("quan", &"0".repeat(64), Network::Mainnet).is_ok());
        assert_eq!(
            address_from_secret("quan", &"0".repeat(63), Network::Mainnet).err(),
            Some(WalletError::BadPrivKeyHex)
        );
        let g = generate("quan", Network::Mainnet).unwrap();
        assert!(g.address.starts_with("qz"), "{}", g.address);
        assert_eq!(
            address_from_secret("quan", &g.secret_hex, Network::Mainnet)
                .unwrap()
                .address,
            g.address
        );
        assert_eq!(detect_family(&g.address), Some(Family::Quantus));
    }

    /// Tari through the public seam: the two official vectors of `families::tari`, from their 24
    /// words and from their entropy, the `tari:` token, a generated seed's round trip, and the
    /// refusals (testnet, a 64-hex key, a corrupted phrase).
    #[test]
    fn tari_seed_through_the_public_seam() {
        use families::tari::tests::{FIXED_ADDRESS, VECTORS};
        for v in &VECTORS {
            let w = address_from_mnemonic("xtm", v.words).unwrap();
            assert_eq!(w.coin, "xtm");
            assert_eq!(w.address, v.one_sided);
            assert_eq!(w.secret_hex, v.entropy);
            let canonical = v.words.split_whitespace().collect::<Vec<_>>().join(" ");
            assert_eq!(w.secret_std, SecretStd::TariSeed(canonical));
            assert_eq!(detect_family(&w.address), Some(Family::Tari));
            assert_eq!(detect_family(v.default), Some(Family::Tari));

            let e = address_from_secret("xtm", v.entropy, Network::Mainnet).unwrap();
            assert_eq!(e.address, v.one_sided);
            assert_eq!(e.secret_std, SecretStd::RawHex(v.entropy.to_string()));
            let t = address_from_secret("tari:", v.entropy, Network::Mainnet).unwrap();
            assert_eq!(t.address, v.one_sided);
            assert!(is_custom_token("tari:"));
        }
        assert_eq!(
            address_from_secret("xtm", "000102030405060708090a0b0c0d0e0f", Network::Mainnet)
                .unwrap()
                .address,
            FIXED_ADDRESS
        );
        assert_eq!(
            address_from_secret("xtm", VECTORS[0].entropy, Network::Testnet).err(),
            Some(WalletError::UnsupportedTestnet)
        );
        assert_eq!(
            generate("xtm", Network::Testnet).err(),
            Some(WalletError::UnsupportedTestnet)
        );
        assert_eq!(
            address_from_secret("xtm", PRIV1, Network::Mainnet).err(),
            Some(WalletError::BadTariEntropy)
        );
        let mut words: Vec<&str> = VECTORS[0].words.split_whitespace().collect();
        words.swap(2, 3);
        assert!(matches!(
            address_from_mnemonic("xtm", &words.join(" ")),
            Err(WalletError::BadMnemonic(_))
        ));

        let g = generate("xtm", Network::Mainnet).unwrap();
        let SecretStd::TariSeed(phrase) = &g.secret_std else {
            panic!("a minted Tari wallet carries its seed words")
        };
        assert_eq!(phrase.split_whitespace().count(), 24);
        assert!(g.address.starts_with("12"), "{}", g.address);
        assert_eq!(
            address_from_mnemonic("xtm", phrase).unwrap().address,
            g.address
        );
        assert_eq!(
            address_from_secret("xtm", &g.secret_hex, Network::Mainnet)
                .unwrap()
                .address,
            g.address
        );
        assert_eq!(detect_family(&g.address), Some(Family::Tari));
    }

    /// QRL through the public seam: `restore` of the QRL node's height-8 wallet vector
    /// (`theQRL/QRL@0c2b205d` `tests/data/wallet_ver1/wallet.json`, address asserted in
    /// `tests/core/test_Wallet.py` L33), a fresh wallet's round trip, and the refusals.
    #[test]
    fn qrl_through_the_public_seam() {
        let w = address_from_secret(
            "qrl",
            "010400589c3e0bf438bcdc5575c9cb367e9dbb96c7182c9ed5fd6711f832b94d1d5782b345f77d71c1f2f4fa4aa609f040b69f",
            Network::Mainnet,
        )
        .unwrap();
        assert_eq!(
            w.address,
            "Q010400d9f1efe5b272e042dcc8ef690f0e90ca8b0b6edba0d26f81e7aff12a6754b21788169f7f"
        );
        assert_eq!(detect_family(&w.address), Some(Family::Qrl));

        let g = generate("qrl", Network::Mainnet).unwrap();
        assert!(g.address.starts_with("Q010500"), "{}", g.address);
        assert_eq!(g.secret_hex.len(), 102);
        assert!(g.secret_hex.starts_with("010500"));
        assert_eq!(g.secret_std, SecretStd::RawHex(g.secret_hex.clone()));
        assert_eq!(detect_family(&g.address), Some(Family::Qrl));
        let again = address_from_secret("qrl", &g.secret_hex, Network::Mainnet).unwrap();
        assert_eq!(again.address, g.address);

        for bad in [PRIV1, "010500", "zz"] {
            assert_eq!(
                address_from_secret("qrl", bad, Network::Mainnet).err(),
                Some(WalletError::BadQrlSeed),
                "{bad}"
            );
        }
    }

    /// Zano through the public seam: the C++ unit-test phrase and its auditable twin, the generated
    /// phrase vector from its words and from its seed hex, the `zano:` token, a fresh phrase's
    /// round trip, and the refusals (testnet, a corrupted phrase).
    #[test]
    fn zano_through_the_public_seam() {
        use families::zano::tests::{
            SEQ_ADDRESS, SEQ_PHRASE, SEQ_SEED, UNIT_ADDRESS, UNIT_AUDITABLE_PHRASE, UNIT_PHRASE,
        };
        let line = |p: &str| p.split_whitespace().collect::<Vec<_>>().join(" ");
        let w = address_from_mnemonic("zano", &line(UNIT_PHRASE)).unwrap();
        assert_eq!(w.address, UNIT_ADDRESS);
        assert_eq!(w.secret_std, SecretStd::ZanoSeed(line(UNIT_PHRASE)));
        let a = address_from_mnemonic("zano", &line(UNIT_AUDITABLE_PHRASE)).unwrap();
        assert!(a.address.starts_with("aZx"), "{}", a.address);
        assert_eq!(detect_family(&a.address), Some(Family::Zano));

        let w = address_from_mnemonic("zano", &line(SEQ_PHRASE)).unwrap();
        assert_eq!(w.address, SEQ_ADDRESS);
        assert_eq!(w.secret_hex, SEQ_SEED);
        let h = address_from_secret("zano", SEQ_SEED, Network::Mainnet).unwrap();
        assert_eq!(h.address, SEQ_ADDRESS);
        assert_eq!(h.secret_std, SecretStd::RawHex(SEQ_SEED.into()));
        let t = address_from_secret("zano:", SEQ_SEED, Network::Mainnet).unwrap();
        assert_eq!(t.address, SEQ_ADDRESS);
        assert_eq!(
            address_from_secret("zano", SEQ_SEED, Network::Testnet).err(),
            Some(WalletError::UnsupportedTestnet)
        );
        let mut words: Vec<String> = line(SEQ_PHRASE).split(' ').map(String::from).collect();
        words.swap(3, 4);
        assert!(matches!(
            address_from_mnemonic("zano", &words.join(" ")),
            Err(WalletError::BadMnemonic(_))
        ));

        let g = generate("zano", Network::Mainnet).unwrap();
        let SecretStd::ZanoSeed(phrase) = &g.secret_std else {
            panic!("a minted Zano wallet carries its seed phrase")
        };
        assert_eq!(phrase.split(' ').count(), 26);
        assert!(g.address.starts_with("Zx"), "{}", g.address);
        assert_eq!(
            address_from_mnemonic("zano", phrase).unwrap().address,
            g.address
        );
        assert_eq!(
            address_from_secret("zano", &g.secret_hex, Network::Mainnet)
                .unwrap()
                .address,
            g.address
        );
        assert_eq!(detect_family(&g.address), Some(Family::Zano));
    }

    /// Quai through the public seam: the quais.js Cyprus1 key derives its address with an `0x` hex
    /// secret, the `quai:` token agrees, Ethereum's private-key-1 address is refused by name, and
    /// every generated key lands in Cyprus1 and the Quai ledger.
    #[test]
    fn quai_through_the_public_seam() {
        use families::quai::tests::{VECTOR_ADDRESS, VECTOR_KEY};
        let w = address_from_secret("quai", VECTOR_KEY, Network::Mainnet).unwrap();
        assert_eq!(w.address, VECTOR_ADDRESS);
        assert_eq!(w.secret_std, SecretStd::EthHex(format!("0x{VECTOR_KEY}")));
        let t = address_from_secret("quai:", VECTOR_KEY, Network::Mainnet).unwrap();
        assert_eq!(t.address, VECTOR_ADDRESS);
        assert!(is_custom_token("quai:"));
        assert_eq!(
            address_from_secret("quai", PRIV1, Network::Mainnet).err(),
            Some(WalletError::QuaiOutOfScope(
                "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf".into()
            ))
        );
        // `eth` keeps minting it: the scope is Quai's rule, not Ethereum's.
        assert!(address_from_secret("eth", PRIV1, Network::Mainnet).is_ok());
        for _ in 0..4 {
            let g = generate("quai", Network::Mainnet).unwrap();
            let bytes: [u8; 20] = hexbytes::decode_n(&g.address[2..]).unwrap();
            assert!(coins::quai_payout_scope(&bytes), "{}", g.address);
            assert_eq!(detect_family(&g.address), Some(Family::Ethereum));
            assert_eq!(
                address_from_secret("quai", &g.secret_hex, Network::Mainnet)
                    .unwrap()
                    .address,
                g.address
            );
        }
    }

    /// Groestlcoin through the public seam: the `groestlcoinjs-lib` private-key-1 and
    /// `2bfe58ab…` fixtures in both address forms, the Groestl WIF read back, a Bitcoin WIF
    /// refused, and a generated key round-tripping through detection.
    #[test]
    fn groestlcoin_through_the_public_seam() {
        for (key, wif, p2pkh, p2wpkh) in families::groestlcoin::tests::MAINNET {
            let w = address_from_secret("grs", key, Network::Mainnet).unwrap();
            assert_eq!(w.address, p2wpkh);
            assert_eq!(w.secret_std, SecretStd::Wif(wif.to_string()));
            assert_eq!(w.secret_hex, key);
            let l = address_from_secret_kind("grs", key, Network::Mainnet, true).unwrap();
            assert_eq!(l.address, p2pkh);
            assert_eq!(
                address_from_secret_kind("grs", wif, Network::Mainnet, true)
                    .unwrap()
                    .address,
                p2pkh
            );
            assert_eq!(detect_family(p2wpkh), Some(Family::SegwitV0));
            assert_eq!(detect_family(p2pkh), Some(Family::P2pkh));
        }
        // A Bitcoin WIF for key 1 checksums with SHA256d and is not a Groestlcoin secret.
        assert_eq!(
            address_from_secret(
                "grs",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
                Network::Mainnet
            )
            .err(),
            Some(WalletError::BadPrivKeyHex)
        );
        let g = generate("grs", Network::Mainnet).unwrap();
        assert!(g.address.starts_with("grs1q"), "{}", g.address);
        let SecretStd::Wif(wif) = &g.secret_std else {
            panic!("a Groestlcoin wallet prints a WIF")
        };
        assert_eq!(
            address_from_secret("grs", wif, Network::Mainnet)
                .unwrap()
                .address,
            g.address
        );
    }

    /// Xelis through the public seam: vector 1 of `families::xelis` (private key 1, little-endian),
    /// whose public key is the generator `H` itself, on both networks.
    #[test]
    fn xelis_key_through_the_public_seam() {
        let one = "0100000000000000000000000000000000000000000000000000000000000000";
        let w = address_from_secret("xel", one, Network::Mainnet).unwrap();
        assert_eq!(
            w.address,
            "xel:3jfypdzk48ndcewrw7ssfrt5t722prxm0azvhntmgme5qjy8zy6qqckgjqg"
        );
        assert_eq!(w.coin, "xel");
        assert_eq!(w.secret_hex, one);
        assert_eq!(w.secret_std, SecretStd::RawHex(one.to_string()));
        let t = address_from_secret("xel", one, Network::Testnet).unwrap();
        assert_eq!(
            t.address,
            "xet:3jfypdzk48ndcewrw7ssfrt5t722prxm0azvhntmgme5qjy8zy6qqq9zzvk"
        );
        // Zero and a non-canonical scalar are out of range; a malformed string is bad hex.
        for bad in ["00".repeat(32), "11".repeat(32)] {
            assert_eq!(
                address_from_secret("xel", &bad, Network::Mainnet).err(),
                Some(WalletError::PrivKeyOutOfRange)
            );
        }
        assert_eq!(
            address_from_secret("xel", &"0".repeat(63), Network::Mainnet).err(),
            Some(WalletError::BadPrivKeyHex)
        );
        for net in [Network::Mainnet, Network::Testnet] {
            let g = generate("xel", net).unwrap();
            assert_eq!(g.address.len(), 63, "{}", g.address);
            assert_eq!(
                address_from_secret("xel", &g.secret_hex, net)
                    .unwrap()
                    .address,
                g.address
            );
            assert_eq!(detect_family(&g.address), Some(Family::Xelis));
        }
    }

    // ---- Zcash-family transparent P2PKH rows (single-key path) ----

    /// The five Zcash-family rows through the public seam.
    ///
    /// These are **wiring tests**, in the same sense as the `kas`/`kls`/`spr` tests above: the two
    /// pieces they compose are each independently verified elsewhere. The version and WIF bytes are
    /// locked by `tests/hd_kat.rs`, whose expected addresses come from a from-scratch Python oracle
    /// anchored to the published BIP39 and BIP32 vectors — and both paths now read the *same*
    /// `COINS` row, so those KATs pin these bytes too. The base58check encoder is pinned by
    /// `codec::base58` and by every Bitcoin-family KAT above.
    ///
    /// What is left to prove is that the ticker resolves to those bytes and renders the address
    /// prefix each chain documents (`t1…` for the Zcash-derived chains, `G…` for Bitcoin Gold,
    /// `R…` for Komodo) — the independent check, since a wrong version byte moves the prefix.
    #[test]
    fn zcash_family_rows_render_documented_prefixes() {
        for (ticker, prefix) in [
            ("zec", "t1"),
            ("btcz", "t1"),
            ("zer", "t1"),
            ("btg", "G"),
            ("kmd", "R"),
        ] {
            let w = address_from_secret(ticker, PRIV1, Network::Mainnet).unwrap();
            assert!(
                w.address.starts_with(prefix),
                "{ticker} address {} should start with {prefix}",
                w.address
            );
            assert_eq!(w.coin, ticker);
            // Composed from the row's own bytes: proves `dispatch` applied the version prefix and
            // hash160 in the documented order, with no extra byte.
            let (version, _) = coins::lookup(ticker).unwrap().params.p2pkh_parts().unwrap();
            let d = curves::secp256k1::scalar_in_range(&hex32(PRIV1)).unwrap();
            let expected = families::p2pkh::address_from_pubkey(
                &curves::secp256k1::pubkey_compressed(&d),
                version,
            );
            assert_eq!(w.address, expected, "{ticker}");
            assert!(matches!(w.secret_std, SecretStd::Wif(_)), "{ticker}");
        }
    }

    /// The Zcash-family rows carry no source-verified testnet prefix, so `--testnet` must error
    /// rather than emit a wrong-network address.
    #[test]
    fn zcash_family_rows_reject_testnet() {
        for ticker in ["zec", "btcz", "zer", "btg", "kmd"] {
            assert_eq!(
                address_from_secret(ticker, PRIV1, Network::Testnet).err(),
                Some(WalletError::UnsupportedTestnet),
                "{ticker}"
            );
        }
    }

    /// Detection recognises a two-byte-prefix t-address as the P2PKH family — the case the previous
    /// first-byte-only match could not model.
    #[test]
    fn detects_zcash_t_address_family() {
        let w = address_from_secret("zec", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(detect_family(&w.address), Some(Family::P2pkh));
    }

    /// ETHW (EthereumPoW) and OCTA (OctaSpace) are EVM chains that inherit Ethereum's address
    /// derivation unchanged, and the family takes no per-coin parameters — so the KAT is that both
    /// reproduce the address `etc_eth_address_privkey_one` already pins for privkey=1.
    #[test]
    fn ethw_and_octa_match_ethereum_bytes() {
        for ticker in ["ethw", "octa"] {
            let w = address_from_secret(ticker, PRIV1, Network::Mainnet).unwrap();
            assert_eq!(
                w.address, "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
                "{ticker}"
            );
            assert_eq!(w.coin, ticker);
            assert!(matches!(w.secret_std, SecretStd::EthHex(_)), "{ticker}");
        }
    }

    /// ZEPH (Zephyr) is a CryptoNote fork differing from Monero only in the network prefix, which
    /// the project chose so its addresses render with a fixed human tag.
    ///
    /// KAT source: the tag itself. `families::cryptonote`'s
    /// `multibyte_prefix_renders_fork_address_tag` gates the same prefix against that documented
    /// tag, and the ZEPH prefix is live-verified — an address minted from this row was accepted as
    /// the login address by `zephyr.herominers.com` on 2026-07-27 (docs/coins.md).
    ///
    /// The row is also compared against the `cryptonote:net=` token for the same prefix, so it
    /// cannot carry a prefix other than the one asserted here.
    #[test]
    fn zeph_renders_documented_prefix() {
        let xmr = address_from_secret("xmr", PRIV1, Network::Mainnet).unwrap();
        let w = address_from_secret("zeph", PRIV1, Network::Mainnet).unwrap();
        assert!(w.address.starts_with("ZEPHYR"), "{}", w.address);
        assert_eq!(w.coin, "zeph");
        let token =
            address_from_secret("cryptonote:net=26375690432", PRIV1, Network::Mainnet).unwrap();
        assert_eq!(w.address, token.address);
        // Truncating the multi-byte prefix to one byte would collide with Monero's own `4…` tag.
        assert_ne!(w.address, xmr.address);
        assert!(matches!(w.secret_std, SecretStd::MoneroMnemonic { .. }));
    }

    /// SAL (Salvium) mints the Carrot main address (`SC1…`) by default and the legacy CryptoNote
    /// address (`SaLv…`) under `--legacy`, both from one spend secret.
    ///
    /// KAT source: the official `salvium-wallet-cli` v1.1.3c, run `--offline
    /// --generate-from-spend-key` on these public spend keys and reopened; `wallet_info` printed
    /// both the `CN Address:` and the `Carrot Address:` copied here (see `families::carrot` for the
    /// binary's provenance). The legacy form is also the `cryptonote:net=0x3ef318` token's.
    #[test]
    fn sal_carrot_and_legacy_match_the_official_wallet() {
        for (spend, carrot, legacy) in [
            (
                PRIV1,
                "SC11m8TiQVCGGFJkhhmEF5Eq2V26AanXsRvyEgqz6NmPZokZop2WGqEhB2mQRDm6e6J9769moZ7tzRx8WaAabHQ49fynLPrUEC",
                "SaLvdTkfXMxepPZY3xgauGNmx8EXjN8Hj74xDqyDXzb5Ld9Za7bLhBH3AusnVy7aAh5fkR8P5r1iaSQCCjC7pGq6bRPJCeoZYeH",
            ),
            (
                "af6082af29108abda69cc385dfed2102b892a871695367cb22a4b9b6df8b3206",
                "SC11Y8SKmyz7JXbh6pbfKjbWwcoVE8DPvK9DHEHTx2Hb6tpo1T8n2XXQgUW2i8FJ2BASr4FbGEhK9BMV1Tb1VQfP5KtBfQ2kX3",
                "SaLvdW7JhWadoHoGRwZva4erYnYtHyFcxempy4E5rQqob8Yx9yjSF3X1syCDe8rEKW8T3dLvespiCcpKpZkf7eRbDCDbZp1rF71",
            ),
        ] {
            let w = address_from_secret("sal", spend, Network::Mainnet).unwrap();
            assert_eq!(w.address, carrot);
            assert_eq!(w.coin, "sal");
            let l = address_from_secret_kind("sal", spend, Network::Mainnet, true).unwrap();
            assert_eq!(l.address, legacy);
            let token =
                address_from_secret(&format!("cryptonote:net={}", 0x3ef318), spend, Network::Mainnet)
                    .unwrap();
            assert_eq!(token.address, legacy);
            // One secret, one phrase: the legacy and Carrot forms restore from the same words.
            match (&w.secret_std, &l.secret_std) {
                (
                    SecretStd::MoneroMnemonic { words: a, .. },
                    SecretStd::MoneroMnemonic { words: b, .. },
                ) => assert_eq!(a, b),
                _ => panic!("expected MoneroMnemonic"),
            }
        }
        assert!(matches!(
            address_from_secret("sal", PRIV1, Network::Testnet),
            Err(WalletError::UnsupportedTestnet)
        ));
    }

    /// Neither fork's testnet prefix is source-verified, so `--testnet` must error rather than emit a
    /// wrong-network address — the same policy as the Zcash-family rows.
    #[test]
    fn zeph_and_sal_reject_testnet() {
        for ticker in ["zeph", "sal"] {
            assert_eq!(
                address_from_secret(ticker, PRIV1, Network::Testnet).err(),
                Some(WalletError::UnsupportedTestnet),
                "{ticker}"
            );
        }
    }

    /// supported() returns the COINS slice.
    #[test]
    fn supported_is_non_empty() {
        assert!(!supported().is_empty());
        assert!(supported().iter().any(|c| c.ticker == "pearl"));
        assert!(supported().iter().any(|c| c.ticker == "btc"));
    }

    /// Test that attempting to derive a testnet address for a coin without testnet support
    /// returns WalletError::UnsupportedTestnet.
    #[test]
    fn unsupported_testnet_error_taproot() {
        // Construct a synthetic Taproot coin with no testnet HRP.
        let test_spec = coins::CoinSpec {
            ticker: "test_no_testnet",
            name: "Test Coin (No Testnet)",
            params: coins::FamilyParams::Taproot {
                hrp: "test",
                hrp_testnet: None, // <-- testnet unsupported
                wif: None,
                wif_testnet: None,
            },
            hd_slip44: None,
        };

        // Use privkey=1 (a well-known secp256k1 test vector).
        let d = curves::secp256k1::scalar_in_range(&hex32(PRIV1)).unwrap();
        let priv32 = hex32(PRIV1);

        // Attempt to dispatch with Network::Testnet should error with UnsupportedTestnet.
        let result = dispatch(&test_spec, &d, &priv32, Network::Testnet, false);
        assert_eq!(result, Err(WalletError::UnsupportedTestnet));
    }

    /// Test that attempting to derive a testnet address for a SegWit v0 coin without testnet support
    /// returns WalletError::UnsupportedTestnet.
    #[test]
    fn unsupported_testnet_error_segwit_v0() {
        // Construct a synthetic SegWit v0 coin with no testnet HRP.
        let test_spec = coins::CoinSpec {
            ticker: "test_no_testnet_segwit",
            name: "Test Coin SegWit (No Testnet)",
            params: coins::FamilyParams::SegwitV0 {
                hrp: "test",
                hrp_testnet: None, // <-- testnet unsupported
                wif: 0x80,
                p2pkh_version: &[0x00],
                p2pkh_version_testnet: None, // <-- testnet unsupported for legacy path too
            },
            hd_slip44: None,
        };

        let d = curves::secp256k1::scalar_in_range(&hex32(PRIV1)).unwrap();
        let priv32 = hex32(PRIV1);

        // Attempt to dispatch with Network::Testnet should error with UnsupportedTestnet.
        let result = dispatch(&test_spec, &d, &priv32, Network::Testnet, false);
        assert_eq!(result, Err(WalletError::UnsupportedTestnet));
    }

    /// Test that attempting to derive a testnet address for a P2PKH coin without testnet support
    /// returns WalletError::UnsupportedTestnet.
    #[test]
    fn unsupported_testnet_error_p2pkh() {
        // Construct a synthetic P2PKH coin with no testnet version byte.
        let test_spec = coins::CoinSpec {
            ticker: "test_no_testnet_p2pkh",
            name: "Test Coin P2PKH (No Testnet)",
            params: coins::FamilyParams::P2pkh {
                version: &[0x00],
                version_testnet: None, // <-- testnet unsupported
                wif: 0x80,
                compressed: true,
            },
            hd_slip44: None,
        };

        let d = curves::secp256k1::scalar_in_range(&hex32(PRIV1)).unwrap();
        let priv32 = hex32(PRIV1);

        // Attempt to dispatch with Network::Testnet should error with UnsupportedTestnet.
        let result = dispatch(&test_spec, &d, &priv32, Network::Testnet, false);
        assert_eq!(result, Err(WalletError::UnsupportedTestnet));
    }

    /// Decred through the public seam. The key and WIF are `priv1` and its mainnet ECDSA WIF from
    /// `decred/dcrd` `dcrutil/wif_test.go`. The address is this tool's output for that key; the
    /// derivation behind it is pinned to dcrd's published addresses in `families::decred::tests`.
    #[test]
    fn decred_key_wif_and_address_through_the_public_seam() {
        const SK: &str = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d";
        const WIF: &str = "PmQdMn8xafwaQouk8ngs1CccRCB1ZmsqQxBaxNR4vhQi5a5QB5716";
        let from_hex = address_from_secret("dcr", SK, Network::Mainnet).unwrap();
        assert_eq!(from_hex.address, "DsoJs2JhHNbY8pHT5SNK7ftaWnKMiZDJ9o4");
        assert_eq!(from_hex.secret_std, SecretStd::Wif(WIF.to_string()));
        assert_eq!(detect_family(&from_hex.address), Some(Family::Decred));
        assert_eq!(check(&from_hex.address, Family::Decred), Verdict::Ok);

        // The printed WIF restores the same wallet, and a Bitcoin WIF does not.
        let from_wif = address_from_secret("dcr", WIF, Network::Mainnet).unwrap();
        assert_eq!(from_wif.address, from_hex.address);
        assert_eq!(
            address_from_secret(
                "dcr",
                "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
                Network::Mainnet
            )
            .err(),
            Some(WalletError::BadPrivKeyHex)
        );
        // Testnet is not modelled and is refused rather than faked.
        assert_eq!(
            address_from_secret("dcr", SK, Network::Testnet).err(),
            Some(WalletError::UnsupportedTestnet)
        );
        // A zero or out-of-range scalar is not a key.
        assert_eq!(
            address_from_secret("dcr", &"0".repeat(64), Network::Mainnet).err(),
            Some(WalletError::PrivKeyOutOfRange)
        );
    }

    #[test]
    fn decred_generate_round_trips() {
        let w = generate("dcr", Network::Mainnet).unwrap();
        assert!(w.address.starts_with("Ds"), "{}", w.address);
        assert_eq!(w.address.len(), 35, "{}", w.address);
        let SecretStd::Wif(wif) = &w.secret_std else {
            panic!("a minted Decred wallet carries a WIF")
        };
        assert!(wif.starts_with("Pm"), "{wif}");
        let again = address_from_secret("dcr", wif, Network::Mainnet).unwrap();
        assert_eq!(again.address, w.address);
        assert_eq!(detect_family(&w.address), Some(Family::Decred));
    }

    /// XMR canonicity: a spend key that is non-canonical for ed25519 (> l) must be
    /// sc_reduce'd before the address and secret_hex are emitted.
    ///
    /// Key chosen: big-endian 0x0100…0020.
    /// - As big-endian: 2^248 + 32 — well below secp256k1 n, so `scalar_in_range` passes.
    /// - As little-endian ed25519 scalar: 0x20 * 2^248 + 1 = 2^253 + 1 > l (≈ 2^252), so
    ///   the key IS non-canonical and requires reduction.
    ///
    /// Assertions:
    /// (a) printed `secret_hex` is a reduce_scalar_mod_l fixpoint (canonical, importable by Monero).
    /// (b) re-deriving from the printed canonical key gives the same address — proves the
    ///     printed key and the emitted address are self-consistent (stable round-trip).
    #[test]
    fn xmr_generated_spend_key_is_canonical() {
        // 0x0100…0020: secp256k1-valid (big-endian < n), ed25519-non-canonical (LE > l).
        const NON_CANONICAL_HEX: &str =
            "0100000000000000000000000000000000000000000000000000000000000020";
        let w =
            address_from_secret_kind("xmr", NON_CANONICAL_HEX, Network::Mainnet, false).unwrap();

        // Parse the printed (reduced) secret back to bytes.
        let printed = hex32(&w.secret_hex);

        // (a) Printed secret must be a reduce_scalar_mod_l fixpoint — i.e. already canonical.
        let reduced_again = curves::ed25519::reduce_scalar_mod_l(&printed);
        assert_eq!(
            printed, reduced_again,
            "printed spend key must be canonical (reduce_scalar_mod_l fixpoint)"
        );

        // (b) Re-derive from the printed canonical key — must produce the same address.
        //     This proves self-consistency: the printed key, when imported into Monero wallet
        //     tooling (which uses the key verbatim), gives back the same address.
        let w2 = address_from_secret_kind("xmr", &w.secret_hex, Network::Mainnet, false).unwrap();
        assert_eq!(
            w.address, w2.address,
            "re-deriving from the printed canonical key must give the same address"
        );
    }

    /// Nexa through the public seam: the WIF and address of `libnexa-ts@5cbf6a3f`'s own test, in
    /// both directions, with detection and the mainnet-only rule.
    #[test]
    fn nexa_wif_and_address_through_the_public_seam() {
        const WIF: &str = "6Bsmpv2bukMy3hbFUbBUvv54TjG7SVFuyezv62Nu62voVRGWYghC";
        const ADDR: &str = "nexa:nqtsq5g5ka5ta9v3ad0a844zs2yd2n4ckq760lc4eyl9mrq2";
        let w = address_from_secret("nexa", WIF, Network::Mainnet).unwrap();
        assert_eq!(w.address, ADDR);
        assert_eq!(w.secret_std, SecretStd::Wif(WIF.to_string()));
        assert_eq!(detect_family(&w.address), Some(Family::Nexa));
        assert_eq!(check(&w.address, Family::Nexa), Verdict::Ok);
        // The hex of the same key restores the same wallet.
        let again = address_from_secret("nexa", &w.secret_hex, Network::Mainnet).unwrap();
        assert_eq!(again.address, ADDR);
        assert_eq!(
            address_from_secret("nexa", PRIV1, Network::Testnet).err(),
            Some(WalletError::UnsupportedTestnet)
        );
        let g = generate("nexa", Network::Mainnet).unwrap();
        assert_eq!(detect_family(&g.address), Some(Family::Nexa));
    }

    /// Proxima through the public seam: RFC 8032 test 1 as the seed, the 128-hex key-store form of
    /// the same key, and the all-zero and all-0xff seeds (valid, and outside secp256k1's range).
    #[test]
    fn proxima_seed_through_the_public_seam() {
        const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        const PUB: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let w = address_from_secret("prox", SEED, Network::Mainnet).unwrap();
        assert_eq!(w.coin, "prox");
        assert_eq!(w.secret_hex, SEED);
        assert_eq!(detect_family(&w.address), Some(Family::Proxima));
        assert_eq!(check(&w.address, Family::Proxima), Verdict::Ok);
        let ks = address_from_secret("prox", &format!("{SEED}{PUB}"), Network::Mainnet).unwrap();
        assert_eq!(ks.address, w.address);
        assert_eq!(
            address_from_secret("prox", SEED, Network::Testnet)
                .unwrap()
                .address,
            w.address
        );
        for seed in ["0".repeat(64), "f".repeat(64)] {
            let z = address_from_secret("prox", &seed, Network::Mainnet).unwrap();
            assert_eq!(detect_family(&z.address), Some(Family::Proxima));
        }
        assert_eq!(
            address_from_secret("prox", &"0".repeat(63), Network::Mainnet).err(),
            Some(WalletError::BadPrivKeyHex)
        );
        let g = generate("prox", Network::Mainnet).unwrap();
        let again = address_from_secret("prox", &g.secret_hex, Network::Mainnet).unwrap();
        assert_eq!(again.address, g.address);
    }

    /// Snap through the public seam: RFC 8032 test 1 as the seed, in hex and in Snap's base-36 text,
    /// and every generated address detected as Snap.
    #[test]
    fn snap_seed_through_the_public_seam() {
        const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let w = address_from_secret("snap", SEED, Network::Mainnet).unwrap();
        assert_eq!(w.coin, "snap");
        assert_eq!(w.secret_hex, SEED);
        assert_eq!(detect_family(&w.address), Some(Family::Snap));
        let text = families::snap::private_key_text(&hexbytes::hex32(SEED));
        let again = address_from_secret("snap", &text, Network::Mainnet).unwrap();
        assert_eq!(again.address, w.address);
        assert_eq!(
            address_from_secret("snap", "", Network::Mainnet).err(),
            Some(WalletError::BadPrivKeyHex)
        );
        // Detection finds every generated address, short ones aside (about one key in thirty).
        let mut found = 0;
        for i in 1u32..=40 {
            let g = address_from_secret("snap", &format!("{i:064x}"), Network::Mainnet).unwrap();
            if detect_family(&g.address) == Some(Family::Snap) {
                found += 1;
            }
        }
        assert!(
            found >= 36,
            "only {found} of 40 generated addresses were detected"
        );
        let g = generate("snap", Network::Mainnet).unwrap();
        let g2 = address_from_secret("snap", &g.secret_hex, Network::Mainnet).unwrap();
        assert_eq!(g2.address, g.address);
    }

    /// Iron Fish through the public seam: the first fixture of the reference repository's
    /// `json.test.ts`, with detection.
    #[test]
    fn ironfish_spending_key_through_the_public_seam() {
        const SK: &str = "9e02be4c932ebc09c1eba0273a0ea41344615097222a5fb8a8787fba0db1a8fa";
        const ADDR: &str = "471325ab136b883fe3dacff0f288153a9669dd4bae3d73b6578b33722a3bd22c";
        let w = address_from_secret("iron", SK, Network::Mainnet).unwrap();
        assert_eq!(w.coin, "iron");
        assert_eq!(w.address, ADDR);
        assert_eq!(w.secret_hex, SK);
        assert_eq!(detect_family(&w.address), Some(Family::IronFish));
        assert_eq!(check(&w.address, Family::IronFish), Verdict::Ok);
        assert_eq!(
            address_from_secret("iron", &SK[..62], Network::Mainnet).err(),
            Some(WalletError::BadPrivKeyHex)
        );
        let g = generate("iron", Network::Mainnet).unwrap();
        let again = address_from_secret("iron", &g.secret_hex, Network::Mainnet).unwrap();
        assert_eq!(again.address, g.address);
        assert_eq!(g.address.len(), 64);
    }

    /// Core through the public seam: the `go-core` test key, with detection, and a generated key
    /// that round-trips.
    #[test]
    fn core_private_key_through_the_public_seam() {
        const SK: &str = "69bb68c3a00a0cd9cbf2cab316476228c758329bbfe0b1759e8634694a9497af\
                          ea05bcbf24e2aa0627eac4240484bb71de646a9296872a3c0e";
        let w = address_from_secret("xcb", SK, Network::Mainnet).unwrap();
        assert_eq!(w.coin, "xcb");
        assert_eq!(w.address, "cb82a5fd22b9bee8b8ab877c86e0a2c21765e1d5bfc5");
        assert_eq!(w.secret_hex, SK);
        assert_eq!(detect_family(&w.address), Some(Family::Core));
        assert_eq!(check(&w.address, Family::Core), Verdict::Ok);
        assert_eq!(
            address_from_secret("xcb", &SK[..112], Network::Mainnet).err(),
            Some(WalletError::BadPrivKeyHex)
        );
        let g = generate("xcb", Network::Mainnet).unwrap();
        assert_eq!(g.secret_hex.len(), 114);
        let again = address_from_secret("xcb", &g.secret_hex, Network::Mainnet).unwrap();
        assert_eq!(again.address, g.address);
        assert_eq!(detect_family(&g.address), Some(Family::Core));
    }

    /// Midstate through the public seam, at a small tree so it runs in milliseconds: the secret is the
    /// entropy of the BIP39 test phrase `legal winner ... title` (0x7f x 32) at height 2, and the
    /// address is the one the official wallet derives from that phrase. The default height (10) is
    /// pinned by the ignored test in `families/midstate.rs`.
    #[test]
    fn midstate_secret_through_the_public_seam() {
        let entropy = "7f".repeat(32);
        let w = address_from_secret("mds", &format!("{entropy}@2"), Network::Mainnet).unwrap();
        assert_eq!(w.coin, "mds");
        assert_eq!(
            w.address,
            "c9300942abee66f7017f836dc69321681cc58cf1bc46ad28d7876cde2b0f5a5a3119f702"
        );
        assert_eq!(w.secret_hex, entropy);
        assert_eq!(detect_family(&w.address), Some(Family::Midstate));
        assert_eq!(check(&w.address, Family::Midstate), Verdict::Ok);
        match &w.secret_std {
            SecretStd::Mnemonic(p) => {
                assert!(p.starts_with("legal winner thank year") && p.ends_with("worth title"));
            }
            other => panic!("expected a mnemonic, got {other:?}"),
        }
        for bad in [
            &entropy[..62],
            "not-hex",
            &format!("{entropy}@0"),
            &format!("{entropy}@21"),
        ] {
            assert_eq!(
                address_from_secret("mds", bad, Network::Mainnet).err(),
                Some(WalletError::BadPrivKeyHex),
                "{bad}"
            );
        }
        assert!(address_from_mnemonic("mds", "not a phrase").is_err());
    }
}

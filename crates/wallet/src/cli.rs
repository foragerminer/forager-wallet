//! `forager-wallet …` — offline multi-coin payout-address keygen (no pool, no GPU).
//!
//! Pre-clap like the other offline subcommands (`detect`/`bench`): reads only `argv`, never
//! opens a connection.  Backed by the clean-room [`wallet`] crate.
//!
//! * `forager-wallet new --coin <ticker> [--testnet] [--legacy]`
//!   Mint a fresh address + secret key.  `--coin` is required (run `forager-wallet list` for tickers).
//!
//! * `forager-wallet restore <secret-hex-or-wif> --coin <ticker> [--testnet] [--legacy]`
//!   Re-derive the address for a key you already hold.  Accepts the raw 64-char hex **or** the
//!   WIF this tool prints, so the secret it hands out is one it also reads back.  Prints no
//!   secret you did not supply.  `inspect` / `address` are older names for the same thing.
//!
//! * `forager-wallet restore --mnemonic "<12/15/18/21/24 words>" (--coin <ticker> | --all) [--purpose P]`
//!   Re-derive from a BIP39 mnemonic at the standard path (the HD form of the above).  Every
//!   length BIP39 defines is accepted — 12 words is the most common one in circulation.
//!
//! * `forager-wallet list`
//!   Print a table of all coins supported by the wallet crate.
//!
//! * `forager-wallet new --hd (--coin <ticker> | --all) [--purpose <bip44|bip84|bip86>]
//!     [--account N] [--index N] [--passphrase <str>] [--mnemonic "<12/15/18/21/24 words>"]`
//!   HD (BIP39) mode: derive at the standard path `m/<purpose>'/<slip44>'/<account>'/0/<index>`.
//!   Without `--purpose`, each coin uses the purpose whose address type matches what the
//!   single-key path produces for it (BIP84 for SegWit coins, BIP86 for Taproot, BIP44 for P2PKH
//!   and Ethereum-family).  A freshly minted phrase is always **24 words** (256-bit entropy) and
//!   is printed once (stderr, with a security warning); a `--mnemonic` supplied for restore may
//!   be any length BIP39 defines.  Then `symbol  address  secret  path` per coin (stdout).
//!   Additive to — not a replacement for — the single-key `forager-wallet new` above.

use crate::coins::Family;
use crate::{Network, SecretStd};
use zeroize::Zeroizing;

/// A CLI-level failure. Carries the message the binary prints to stderr.
///
/// This crate ships a standalone binary and must not depend on the miner, so the CLI carries its
/// own error type rather than `mcore::MinerError`. See
/// `the repository README`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError(pub String);

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CliError {}

fn err(msg: impl Into<String>) -> CliError {
    CliError(msg.into())
}

/// Parse a valued flag `--flag <value>` from `args`, returning the value if present.
fn parse_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

/// Parse `--coin <ticker>` from `args`. Returns `None` when absent — `--coin` is required
/// (no default coin; `pearl` was the first coin supported but is not privileged).
fn parse_coin(args: &[String]) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == "--coin")
        .map(|w| w[1].clone())
}

/// Find the first positional argument (non-flag, not a flag value) at or after index `start`.
///
/// Skips `--testnet` / `--legacy` (boolean flags) and `--coin <value>` (valued flag) so
/// `inspect` can accept flags in any order relative to the secret-hex positional.
fn positional_after(args: &[String], start: usize) -> Option<&str> {
    let mut i = start;
    while i < args.len() {
        let a = &args[i];
        if a == "--coin" {
            i += 2; // skip flag + its value
        } else if a.starts_with("--") {
            i += 1; // skip boolean flag
        } else {
            return Some(a.as_str());
        }
    }
    None
}

/// Dispatch `forager-wallet <new|restore|list> …`.
///
/// `args` is the full process argv: `args[0]` is the binary name and `args[1]` is the subcommand.
pub fn run(args: &[String]) -> Result<(), CliError> {
    let testnet = args.iter().any(|a| a == "--testnet");
    let legacy = args.iter().any(|a| a == "--legacy");
    let coin = parse_coin(args);
    let net = if testnet {
        Network::Testnet
    } else {
        Network::Mainnet
    };

    match args.get(1).map(String::as_str) {
        Some("new") if args.iter().any(|a| a == "--hd") => cmd_new_hd(args),
        Some("new") => {
            let coin = coin.ok_or_else(|| {
                err("usage: forager-wallet new --coin <ticker> [--testnet] [--legacy]  (run `forager-wallet list` for tickers)")
            })?;
            cmd_new(&coin, net, legacy, testnet)
        }
        None => Err(err(
            "usage: forager-wallet <new|restore|list> …  (run `forager-wallet list` for supported coins)",
        )),
        // `restore` re-derives an address you already hold the secret for. With `--mnemonic` it is
        // the HD path; otherwise it takes a single key. `inspect`/`address` are the older names for
        // the single-key form and keep working.
        // Nockchain derives from a bare BIP39 phrase through its own SLIP-10 variant, and Tari from
        // its 24-word CipherSeed, not from a BIP44 path, so neither goes through the HD table.
        Some("restore")
            if args.iter().any(|a| a == "--mnemonic")
                && coin
                    .as_deref()
                    .and_then(|c| crate::resolve_spec(c).ok())
                    .is_some_and(|s| {
                        matches!(
                            s.family(),
                            Family::Nock | Family::Tari | Family::Zano | Family::Midstate
                        )
                    }) =>
        {
            cmd_restore_phrase(args, coin.as_deref().unwrap_or_default())
        }
        Some("restore") if args.iter().any(|a| a == "--mnemonic") => cmd_new_hd(args),
        Some("restore") | Some("inspect") | Some("address") => {
            const USAGE: &str = "usage: forager-wallet restore <secret-hex-or-wif> --coin <ticker> [--testnet] [--legacy]\n   \
                                 or: forager-wallet restore --mnemonic \"<12/15/18/21/24 words>\" (--coin <ticker> | --all) [--purpose P] [--account N] [--index N]";
            let coin = coin.ok_or_else(|| err(USAGE))?;
            let key = positional_after(args, 2).ok_or_else(|| err(USAGE))?;
            cmd_inspect(&coin, key, net, legacy)
        }
        Some("list") => cmd_list(),
        Some(other) => Err(err(format!(
            "unknown action '{other}' (expected: new | restore <secret-hex-or-wif> | list)"
        ))),
    }
}

fn cmd_new(coin: &str, net: Network, legacy: bool, testnet: bool) -> Result<(), CliError> {
    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::Midstate) {
        eprintln!(
            "Building the Midstate MSS tree (1.2 billion hashes at the default height): this
takes from several seconds to a few minutes."
        );
    }
    // Generate a fresh key from OS entropy (always uses the non-legacy address path).
    let fresh = crate::generate(coin, net).map_err(|e| err(e.to_string()))?;
    // For --legacy, re-derive the P2PKH address form from the same key material.
    // For families that don't have a legacy path (Taproot, Ethereum, CryptoNote), `legacy` is
    // silently ignored by the library's dispatch — the same address is returned either way.
    let w = if legacy {
        crate::address_from_secret_kind(coin, &fresh.secret_hex, net, true)
            .map_err(|e| err(e.to_string()))?
    } else {
        fresh
    };

    // Display name from the coin table; a runtime `family:params` token isn't in the table, so
    // fall back to the token string itself.
    let display_name = crate::supported()
        .iter()
        .find(|s| s.ticker == w.coin)
        .map_or(coin, |s| s.name);
    let net_label = if testnet { "testnet" } else { "mainnet" };

    println!("{display_name} ({net_label}) payout wallet");
    println!("  address : {}", w.address);
    println!();

    match &w.secret_std {
        SecretStd::Wif(wif) => {
            println!("  WIF (import into the coin's wallet) : {wif}");
            println!("  raw secret hex                      : {}", w.secret_hex);
        }
        SecretStd::EthHex(key) => {
            println!("  private key (0x… — import into MetaMask/EVM wallet) : {key}");
            println!(
                "  raw secret hex                                       : {}",
                w.secret_hex
            );
            if testnet {
                println!();
                println!("  note: EVM addresses are network-agnostic — this address is identical");
                println!("        on all EVM chains regardless of testnet/mainnet selection.");
            }
        }
        SecretStd::MoneroMnemonic {
            words,
            view_key_hex,
        } => {
            println!("  25-word mnemonic — THIS IS YOUR WALLET RESTORE KEY, back it up:");
            for (i, word) in words.iter().enumerate() {
                println!("    {:2}. {word}", i + 1);
            }
            println!();
            println!("  view key (watch-only wallet) : {view_key_hex}");
            println!("  raw spend hex                : {}", w.secret_hex);
        }
        SecretStd::RawHex(key) => {
            println!("  raw key : {key}");
        }
        SecretStd::Mnemonic(phrase) => {
            let words: Vec<&str> = phrase.split_whitespace().collect();
            println!(
                "  {}-word BIP39 mnemonic. THIS IS YOUR WALLET RESTORE KEY, back it up:",
                words.len()
            );
            for (i, word) in words.iter().enumerate() {
                println!("    {:2}. {word}", i + 1);
            }
        }
        SecretStd::ZanoSeed(phrase) => {
            println!(
                "  26-word Zano seed phrase (NOT BIP39). THIS IS YOUR WALLET RESTORE KEY, back it up:"
            );
            for (i, word) in phrase.split_whitespace().enumerate() {
                println!("    {:2}. {word}", i + 1);
            }
            println!();
            println!("  seed hex : {}", w.secret_hex);
        }
        SecretStd::TariSeed(phrase) => {
            println!(
                "  24-word Tari seed (NOT BIP39). THIS IS YOUR WALLET RESTORE KEY, back it up:"
            );
            for (i, word) in phrase.split_whitespace().enumerate() {
                println!("    {:2}. {word}", i + 1);
            }
            println!();
            println!("  seed entropy hex : {}", w.secret_hex);
        }
    }

    println!();
    println!("BACK UP YOUR SECRET. It controls this address's funds and is shown");
    println!("only once — Forager does not store it. Mining needs only the address.");
    if crate::is_custom_token(coin) {
        println!();
        println!("!! UNVERIFIED CUSTOM COIN ({coin}). These address parameters were supplied by");
        println!("   you, not gated by a known-answer test. A wrong version byte produces a");
        println!("   valid-LOOKING address that silently misdirects your payout. Before mining to");
        println!("   it, confirm this exact address in the coin's own wallet / block explorer.");
        // A wrong version byte is not the only way a token can be wrong: the family's hash
        // primitives are fixed by the encoder and cannot be stated in the token at all, so for
        // those families the user gets told what was assumed on their behalf.
        if let Some(caveat) = crate::coins::token_caveat(coin) {
            for line in caveat.lines() {
                println!("   {line}");
            }
        }
    }
    if coin == "pearl" && !testnet {
        println!();
        println!("Import into the official Oyster wallet is UNVERIFIED; for a long-term");
        println!("wallet, generate it in Oyster and pass only the address to --wallet.");
    }
    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::Epic) {
        println!();
        println!("NOT restorable from an Epic wallet seed: epic-wallet derives its epicbox key");
        println!("from the wallet seed, this key is random. The address is format-valid and");
        println!("owned by whoever holds the raw key above. Epic payouts are interactive");
        println!("Mimblewimble slates exchanged through epicbox, so receiving needs software");
        println!("that holds this key and speaks epicbox. Confirm with the pool before mining.");
    }
    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::Midstate) {
        println!();
        println!("This is a Midstate MSS address: a REUSABLE hash-based address (tree height 10,");
        println!(
            "1024 one-time signatures, tree 0 of the wallet). The secret is the 24-word BIP39"
        );
        println!("phrase above, as the official wallet reads it.");
        println!(
            "MSS is STATEFUL. Each spend uses one of the 1024 leaves, and a leaf must never sign"
        );
        println!(
            "twice. This tool only makes the address. The official wallet (ciphernom/midstate)"
        );
        println!("must hold the key and track the leaf counter: restore the phrase there with");
        println!("`midstate wallet restore`, on a fully synced node. Before each signature the");
        println!("wallet asks its node for the leaves already used, and it does not sign without");
        println!("one. Keep one live copy: retire the old copy before a restore, and never sign");
        println!("from two copies. The network does not yet reject a reused leaf.");
        println!("Before mining, restore the phrase in the official wallet and confirm that its");
        println!("MSS address (tree 0, height 10) is this one.");
    }
    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::Core) {
        println!();
        println!("The raw key is the 57-byte Ed448 private key of a Core wallet (114 hex");
        println!("characters). Core wallets import the private key in this form. Before mining,");
        println!("import the key and confirm that the wallet shows the same address.");
    }
    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::IronFish) {
        println!();
        println!("The raw key is the 32-byte spending key of an Iron Fish wallet. An Iron Fish");
        println!("address has no checksum, so a mistyped one is still well-formed and its funds");
        println!("are lost. Before mining, import the key into an Iron Fish wallet and confirm");
        println!("that it shows the same address.");
    }
    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::Snap) {
        println!();
        println!("The raw key is the 32-byte Ed25519 seed of a Snap wallet. Snap writes the same");
        println!("key in base 36, which `restore` takes as well:");
        if let Some(seed) = crate::families::snap::parse_secret(&w.secret_hex) {
            println!("  {}", crate::families::snap::private_key_text(&seed));
        }
        println!("A Snap address has no checksum, so a mistyped one is still well-formed and its");
        println!("funds are lost. Before mining, import the key into a Snap wallet and confirm");
        println!("that it shows the same address.");
    }
    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::Proxima) {
        println!();
        println!("The raw key is the 32-byte Ed25519 seed of a Proxima wallet. Proxima's own key");
        println!("store writes the 64-byte form, the seed followed by the public key; `restore`");
        println!("takes either. A Proxima address has no checksum, so a mistyped one is still");
        println!("well-formed and its funds are lost. Before mining, import the key into a");
        println!("Proxima wallet and confirm that it shows the same address.");
    }
    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::Nexa) {
        println!();
        println!("The WIF (starts with 6) imports into a Nexa wallet as a single key. A Nexa");
        println!("wallet seeds from a BIP39 phrase, which this key is not part of. Before mining");
        println!("to the address, import the WIF and confirm the wallet shows the same address.");
    }
    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::Decred) {
        println!();
        println!("The WIF (Pm...) imports into a Decred wallet as a single key, for example with");
        println!(
            "`dcrctl importprivkey`. A Decred wallet seeds from a 33-word list, not BIP39, so this"
        );
        println!("key is not part of any seed. Before mining to the address, import the WIF into");
        println!("a Decred wallet and confirm that it shows the same Ds address.");
    }
    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::Noid) {
        println!();
        println!("The raw key is the Parano1d wallet MASTER secret. The official wallet");
        println!("imports it as-is: \"Restore from existing key\" in the GUI, or pipe it to");
        println!("`parano1d --import-wallet-secret` (which replaces that node's wallet.key).");
        println!("The address above is the wallet's address 0, the one it shows first.");
    }
    if crate::resolve_spec(coin)
        .is_ok_and(|s| matches!(s.params, crate::coins::FamilyParams::Carrot { .. }))
        && !legacy
    {
        println!();
        println!("This is the Salvium Carrot address (SC1), the only form pools pay since the");
        println!("Carrot fork. Restore the 25 words with salvium-wallet-cli");
        println!("--restore-deterministic-wallet and confirm that `wallet_info` shows this");
        println!("address as \"Carrot Address\". The view key above is the legacy one: it");
        println!("watches the SaLv address of the same key (`--legacy`), not this one.");
    }

    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::Neb) {
        println!();
        println!("The raw key is the 32-byte Ed25519 seed of a Neural Engine Byte wallet. The");
        println!("official wallet restores it: `neb-wallet --wallet wallet.txt import <hex>`,");
        println!("then `neb-wallet --wallet wallet.txt address` prints the address above.");
        println!("Before mining, confirm that it matches.");
    }

    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::Nock) {
        println!();
        println!(
            "This is a Nockchain v1 address (the hash of the master public key). The mnemonic"
        );
        println!("imports into the official wallet: `nockchain-wallet import-keys --seedphrase");
        println!("--version 1`. Before mining to the address, import the mnemonic there (or into");
        println!("another Nockchain wallet) and confirm that it shows the same address.");
        println!("A Nockchain address has NO checksum: a mistyped address is still a valid");
        println!("address, and funds sent to it are lost. Never retype it, paste it.");
    }
    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::Quantus) {
        println!();
        println!("The raw key is the 32-byte ML-DSA-87 seed (FIPS 204 xi), not a mnemonic.");
        println!("The address scheme matches a quantus-cli known-answer vector, but importing");
        println!("a raw seed into Quantus's own wallet is UNVERIFIED (its mnemonic import");
        println!("cannot produce this seed). Keep the seed and pass only the address to --wallet.");
    }
    if coin == "pearl" && !testnet {
        println!();
        println!("Import the WIF into Pearl's wallet with a running oyster:");
        println!("  prlctl --wallet importprivkey <WIF> imported true");
        println!("(the label must be `imported`), or oystercli Security > Import private key.");
        println!("Confirm that `getaddressesbyaccount imported` lists the address above.");
    }
    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::Qrl) {
        println!();
        println!("WARNING: XMSS KEYS ARE STATEFUL. Each signature uses up a one-time key index,");
        println!("and an index used twice makes the address unsafe. Import this hexseed into ONE");
        println!("QRL wallet and sign only from it. Never sign from two wallets, or two copies of");
        println!(
            "one wallet, that hold the same seed: neither knows which indexes the other used."
        );
        println!("This tool never signs. The address has 1,024 signatures (height 10, SHAKE128).");
        println!();
        println!("The raw key is the QRL hexseed (descriptor 010500 + 48-byte seed). Open it in");
        println!("the official web wallet (wallet.theqrl.org, \"Open wallet\", hexseed) or with");
        println!("`qrl wallet_recover --seed-type hexseed`, and confirm the same Q address there.");
    }
    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::Tari) {
        println!();
        println!(
            "This is the one-sided Tari address, the form a mining payout needs. The 24 words"
        );
        println!("are a Tari CipherSeed with no passphrase, not a BIP39 phrase: restore them in");
        println!("the official Tari wallet's restore-from-seed-words. A Tari wallet may show the");
        println!("default address, which opens 14 instead of 12 and has the same keys.");
        println!("Before mining, confirm that its one-sided address matches the address above.");
        println!(
            "The entropy hex re-derives the address with `restore`; no Tari wallet imports it."
        );
    }
    if crate::resolve_spec(coin).is_ok_and(|s| matches!(s.params, crate::coins::FamilyParams::Quai))
    {
        println!();
        println!(
            "This is a Quai address in the Cyprus1 zone and the Quai ledger (first byte 0x00,"
        );
        println!("second byte below 0x80), the scope a Cyprus1 pool pays. About one key in 512");
        println!(
            "qualifies, so this key was redrawn until one did. Pelagus imports the 0x-hex key"
        );
        println!(
            "(\"Import private key\"). Before mining, import it there and confirm the address."
        );
        println!("`new --hd --coin quai` instead prints a BIP39 phrase and the path index Quai");
        println!("wallets reach, as `getNextAddress` does.");
    }
    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::Zano) {
        println!();
        println!("The 26 words are a Zano seed phrase with no password. Restore them in the");
        println!("official Zano wallet (simplewallet --restore-wallet, or the GUI's restore from");
        println!("seed phrase) and confirm that it shows the same address before mining to it.");
        println!("The last two words record today's week and a checksum; the wallet scans from");
        println!("that week. The seed hex re-derives the address with `restore`; no Zano wallet");
        println!("imports it, so back up the words.");
    }
    if crate::resolve_spec(coin).map(|s| s.family()) == Ok(Family::Xelis) {
        println!();
        println!("The raw key is the Xelis private key (a little-endian curve25519 scalar), not");
        println!("a 25-word seed. The official wallet restores it with `recover_private_key`,");
        println!("which asks for exactly these 64 hex characters. Before mining to the address,");
        println!("restore the key there and confirm that the wallet shows the same address.");
    }

    Ok(())
}

/// Comma-separated list of HD-capable tickers (for error messages / help).
fn hd_coin_list() -> String {
    crate::hd::supported()
        .iter()
        .map(|c| c.ticker)
        .collect::<Vec<_>>()
        .join(", ")
}

/// `forager-wallet new --hd …` — BIP39/BIP44 HD keygen for the transparent base58 P2PKH coins.
fn cmd_new_hd(args: &[String]) -> Result<(), CliError> {
    // The HD coin table carries mainnet version bytes only; refuse --testnet rather than emit a
    // wrong-network address.
    if args.iter().any(|a| a == "--testnet") {
        return Err(err(
            "`wallet new --hd` is mainnet-only (the HD coin table carries mainnet version bytes)",
        ));
    }

    let usage =
        "usage: forager-wallet new --hd (--coin <ticker> | --all) [--purpose <bip44|bip84|bip86>] \
                 [--account N] [--index N] [--passphrase <str>] [--mnemonic \"<12/15/18/21/24 words>\"]";

    // Which address type to derive. Absent, each coin uses its native purpose — the one whose
    // address type matches what the single-key generator produces for that coin.
    let requested_purpose = match parse_value(args, "--purpose") {
        Some(s) => Some(crate::hd::Purpose::parse(s).ok_or_else(|| {
            err(format!(
                "unknown --purpose '{s}' (expected bip44 | bip84 | bip86, or the aliases \
                 legacy | segwit | taproot)"
            ))
        })?),
        None => None,
    };

    let account: u32 = match parse_value(args, "--account") {
        Some(s) => s
            .parse()
            .map_err(|_| err("--account must be a non-negative integer"))?,
        None => 0,
    };
    let index: u32 = match parse_value(args, "--index") {
        Some(s) => s
            .parse()
            .map_err(|_| err("--index must be a non-negative integer"))?,
        None => 0,
    };
    let passphrase = parse_value(args, "--passphrase").unwrap_or("");

    // Which coins to derive for.
    let coins: Vec<&'static crate::coins::CoinSpec> = if args.iter().any(|a| a == "--all") {
        crate::hd::supported()
    } else {
        let sym = parse_coin(args)
            .ok_or_else(|| err(format!("{usage}\n  HD coins: {}", hd_coin_list())))?;
        let coin = crate::hd::lookup(&sym).ok_or_else(|| {
            if crate::resolve_spec(&sym).map(|s| s.family()) == Ok(Family::Decred) {
                return err(
                    "Decred wallets use a 33-word seed, not a BIP39 mnemonic, so this tool does not produce a Decred HD wallet. Use `new --coin dcr` for a single key (WIF).",
                );
            }
            err(format!(
                "coin '{sym}' does not support HD (BIP44) keygen. HD coins: {}",
                hd_coin_list()
            ))
        })?;
        vec![coin]
    };

    // Mnemonic: restore the supplied one (validated) or mint a fresh 24-word phrase from OS
    // entropy. A supplied phrase may be 12, 15, 18, 21 or 24 words; a minted one is always 24.
    // `Zeroizing` wipes the phrase from memory on drop.
    let supplied = parse_value(args, "--mnemonic");
    let mnemonic: Zeroizing<String> = match supplied {
        Some(phrase) => {
            // `HdError`'s message carries the specific BIP39 failure — which word, at which
            // position, or which illegal word count — so pass it through verbatim rather than
            // substituting a generic "invalid mnemonic" of our own.
            crate::hd::validate_mnemonic(phrase).map_err(|e| err(e.to_string()))?;
            Zeroizing::new(phrase.trim().to_string())
        }
        None => crate::hd::generate_mnemonic().map_err(|e| err(e.to_string()))?,
    };

    // Show the mnemonic exactly once, on stderr, so a redirected stdout (the address/wif table)
    // never captures the secret phrase silently.
    eprintln!();
    if supplied.is_none() {
        eprintln!("=== BIP39 mnemonic (24 words) — WRITE THIS DOWN AND KEEP IT OFFLINE ===");
        eprintln!("{}", mnemonic.as_str());
        eprintln!();
    }
    eprintln!(
        "ANYONE WITH THIS MNEMONIC CONTROLS THE FUNDS. It is shown once and NOT stored by Forager."
    );
    if !passphrase.is_empty() {
        eprintln!(
            "A BIP39 passphrase is set: you need BOTH the mnemonic AND the passphrase to restore."
        );
    }
    eprintln!();

    // Address + secret + path per coin, to stdout.
    println!("{:<6}  {:<64}  {:<52}  path", "symbol", "address", "secret");
    for coin in coins {
        // Default to the purpose whose address type matches this coin's single-key output, so
        // `new --coin X` and `new --hd --coin X` agree. `--purpose` overrides it.
        let purpose = match requested_purpose {
            Some(p) => p,
            None => crate::hd::native_purpose(coin)
                .ok_or_else(|| err(format!("coin '{}' has no HD address form", coin.ticker)))?,
        };
        let acct = crate::hd::derive(mnemonic.as_str(), passphrase, coin, purpose, account, index)
            .map_err(|e| err(e.to_string()))?;
        println!(
            "{:<6}  {:<64}  {:<52}  {}",
            acct.symbol,
            acct.address,
            acct.secret_str(),
            acct.path
        );
    }

    println!();
    println!(
        "Restore the whole set from the mnemonic in any standard wallet, at the printed path."
    );
    println!("Import a single key with the secret shown (WIF, or 0x-hex for Ethereum-family).");
    println!("Mining needs only the address.");
    Ok(())
}

/// `forager-wallet restore --mnemonic "<words>" --coin nock`: re-derive the address of a Nockchain
/// phrase. Prints the address and nothing secret, like the single-key `restore`.
fn cmd_restore_phrase(args: &[String], coin: &str) -> Result<(), CliError> {
    if parse_value(args, "--passphrase").is_some() || args.iter().any(|a| a == "--all") {
        return Err(err(
            "Nockchain, Tari and Zano restore from the bare phrase: their official wallets use \
             no passphrase here, and --all is for HD coins",
        ));
    }
    if args.iter().any(|a| a == "--testnet") {
        return Err(err(
            "restore --mnemonic for Nockchain, Tari and Zano prints the mainnet address only",
        ));
    }
    let phrase = parse_value(args, "--mnemonic").ok_or_else(|| {
        err("usage: forager-wallet restore --mnemonic \"<words>\" --coin <ticker>  (24 words for xtm, 26 for zano)")
    })?;
    let w = crate::address_from_mnemonic(coin, phrase).map_err(|e| err(e.to_string()))?;
    println!("{}", w.address);
    Ok(())
}

fn cmd_inspect(coin: &str, secret_hex: &str, net: Network, legacy: bool) -> Result<(), CliError> {
    let w = crate::address_from_secret_kind(coin, secret_hex, net, legacy)
        .map_err(|e| err(e.to_string()))?;
    println!("{}", w.address);
    // For CryptoNote (XMR), surface the deterministic view key so callers can reconstruct a
    // watch-only wallet without re-running the full mnemonic derivation.
    if let SecretStd::MoneroMnemonic { view_key_hex, .. } = &w.secret_std {
        println!("  view key : {view_key_hex}");
    }
    Ok(())
}

fn cmd_list() -> Result<(), CliError> {
    println!("{:<8}  {:<22}  family", "ticker", "name");
    println!("{}", "-".repeat(50));
    for spec in crate::supported() {
        println!(
            "{:<8}  {:<22}  {}",
            spec.ticker,
            spec.name,
            family_label(spec.family())
        );
    }
    println!();
    println!("Custom coin (UNVERIFIED — no KAT; verify the address before mining to it):");
    // Printed from the parser's own grammar table, so this help cannot drift from what `--coin`
    // actually accepts.
    let width = crate::coins::TOKEN_GRAMMAR
        .iter()
        .map(|g| g.syntax.len())
        .max()
        .unwrap_or(0);
    for g in crate::coins::TOKEN_GRAMMAR {
        // A zero-parameter family's example *is* its syntax, so an `e.g.` column would just repeat it.
        let example = if g.example == g.syntax {
            String::new()
        } else {
            format!("   e.g. {}", g.example)
        };
        let line = format!("  --coin {:<width$}{example}", g.syntax, width = width);
        println!("{}", line.trim_end());
        // Printed under the family it belongs to, so a user reading one grammar line cannot miss
        // the assumption that line makes on their behalf.
        if let Some(caveat) = g.caveat {
            for (i, note) in caveat.lines().enumerate() {
                println!("         {} {note}", if i == 0 { "!!" } else { "  " });
            }
        }
    }
    println!("  (integers: decimal, or 0x-prefixed hex)");
    Ok(())
}

fn family_label(family: Family) -> &'static str {
    match family {
        Family::P2pkh => "P2PKH",
        Family::SegwitV0 => "SegWit v0",
        Family::Taproot => "Taproot",
        Family::Ethereum => "Ethereum",
        Family::CryptoNote => "CryptoNote",
        Family::KaspaAddr => "Kaspa-family",
        Family::Ergo => "Ergo P2PK",
        Family::Alephium => "Alephium P2PKH",
        Family::Xdag => "XDAG (Base58Check, no version)",
        Family::Warthog => "Warthog (hex, single-SHA256 checksum)",
        Family::Epic => "Epic Cash (epicbox, Base58Check)",
        Family::Conflux => "Conflux Core Space (CIP-37)",
        Family::Noid => "Parano1d (bech32m, Poseidon2b)",
        Family::Quantus => "Quantus (SS58 189, Poseidon2 of ML-DSA-87 key)",
        Family::Nock => "Nockchain (base58 v1 payee hash, Tip5; no checksum)",
        Family::Xelis => "Xelis (bech32 xel:, Ristretto255)",
        Family::Neb => "Neural Engine Byte (bech32m neb1, BLAKE3 of Ed25519 key)",
        Family::Tari => "Tari (base58 dual address, CipherSeed)",
        Family::Qrl => "QRL (Q + hex, XMSS hexseed; stateful key)",
        Family::Zano => "Zano (Zx, 26-word seed phrase)",
        Family::Decred => "Decred (Base58Check, BLAKE-256, two-byte version)",
        Family::Nexa => "Nexa (nexa: CashAddr, pay-to-public-key-template)",
        Family::Proxima => "Proxima (a/ + BLAKE2b-256 holder id, Ed25519; no checksum)",
        Family::Snap => "Snap Coin (base-36 Ed25519 public key; no checksum)",
        Family::IronFish => "Iron Fish (64 hex Jubjub point; no checksum)",
        Family::Core => "Core (cb + ICAN checksum + SHA3-256 of an Ed448 key)",
        Family::Midstate => "Midstate (72 hex: BLAKE3 script hash + checksum; MSS, BLAKE3)",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(parts: &[&str]) -> Vec<String> {
        // The binary name is argv[0]; the subcommand is argv[1]. Fixtures list from argv[1].
        std::iter::once("forager-wallet")
            .chain(parts.iter().copied())
            .map(str::to_string)
            .collect()
    }

    // ---- run() dispatch: return-value smoke tests ----

    #[test]
    fn bare_wallet_requires_action() {
        // `forager wallet` with no action → usage error (no default coin/action).
        let args = argv(&[]);
        assert!(run(&args).is_err());
    }

    #[test]
    fn new_without_coin_returns_err() {
        // `--coin` is required; `wallet new` alone must error.
        let args = argv(&["new"]);
        assert!(run(&args).is_err());
    }

    #[test]
    fn new_explicit_pearl() {
        let args = argv(&["new", "--coin", "pearl"]);
        assert!(run(&args).is_ok());
    }

    #[test]
    fn new_btc() {
        let args = argv(&["new", "--coin", "btc"]);
        assert!(run(&args).is_ok());
    }

    #[test]
    fn new_xmr() {
        let args = argv(&["new", "--coin", "xmr"]);
        assert!(run(&args).is_ok());
    }

    #[test]
    fn new_and_restore_noid() {
        assert!(run(&argv(&["new", "--coin", "noid"])).is_ok());
        let master = "d008285e7bbc3fc1374e12978cbb5a434a5e9e8129e26b883761f6ec6f2b385a";
        assert!(run(&argv(&["restore", master, "--coin", "noid"])).is_ok());
        assert!(run(&argv(&["restore", "not-hex", "--coin", "noid"])).is_err());
    }

    #[test]
    fn new_and_restore_neb() {
        assert!(run(&argv(&["new", "--coin", "neb"])).is_ok());
        let seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        assert!(run(&argv(&["restore", seed, "--coin", "neb"])).is_ok());
        assert!(run(&argv(&["restore", "not-hex", "--coin", "neb"])).is_err());
    }

    #[test]
    fn new_and_restore_nock() {
        assert!(run(&argv(&["new", "--coin", "nock"])).is_ok());
        let phrase = "ranch matter impact bright candy cattle quarter boost concert toilet wedding identify belt monitor honey suggest cherry cereal ribbon screen cabbage push urban glove";
        assert!(run(&argv(&["restore", "--mnemonic", phrase, "--coin", "nock"])).is_ok());
        let sk = "15d912dd505f79e3edb96fa0456bd808af56dd15c91f1ce4511fe03783ed89f6";
        assert!(run(&argv(&["restore", sk, "--coin", "nock"])).is_ok());
        assert!(run(&argv(&["restore", "not-hex", "--coin", "nock"])).is_err());
        // The phrase is checked, and the official wallet takes no passphrase.
        assert!(run(&argv(&[
            "restore",
            "--mnemonic",
            "not a phrase",
            "--coin",
            "nock"
        ]))
        .is_err());
        assert!(run(&argv(&[
            "restore",
            "--mnemonic",
            phrase,
            "--coin",
            "nock",
            "--passphrase",
            "x"
        ]))
        .is_err());
        // Nockchain is not an HD coin.
        assert!(run(&argv(&["new", "--hd", "--coin", "nock"])).is_err());
    }

    /// Midstate's default tree is 1.2 billion hashes, so the CLI is exercised at a small height
    /// (the entropy of the BIP39 test phrase `legal winner ... title`). The full path is the ignored
    /// test below.
    #[test]
    fn restore_midstate_at_a_small_height() {
        let entropy = "7f".repeat(32);
        assert!(run(&argv(&[
            "restore",
            &format!("{entropy}@2"),
            "--coin",
            "mds"
        ]))
        .is_ok());
        assert!(run(&argv(&["restore", "not-hex", "--coin", "mds"])).is_err());
        assert!(run(&argv(&["new", "--hd", "--coin", "mds"])).is_err());
    }

    #[test]
    #[ignore = "builds a height-10 MSS tree, 1.2 billion hashes"]
    fn new_midstate_at_the_default_height() {
        assert!(run(&argv(&["new", "--coin", "mds"])).is_ok());
    }

    #[test]
    fn new_and_restore_core() {
        assert!(run(&argv(&["new", "--coin", "xcb"])).is_ok());
        let sk = "69bb68c3a00a0cd9cbf2cab316476228c758329bbfe0b1759e8634694a9497afea05bcbf24e2aa0627eac4240484bb71de646a9296872a3c0e";
        assert!(run(&argv(&["restore", sk, "--coin", "xcb"])).is_ok());
        assert!(run(&argv(&["restore", "not-hex", "--coin", "xcb"])).is_err());
        assert!(run(&argv(&["new", "--hd", "--coin", "xcb"])).is_err());
    }

    #[test]
    fn new_and_restore_ironfish() {
        assert!(run(&argv(&["new", "--coin", "iron"])).is_ok());
        let sk = "9e02be4c932ebc09c1eba0273a0ea41344615097222a5fb8a8787fba0db1a8fa";
        assert!(run(&argv(&["restore", sk, "--coin", "iron"])).is_ok());
        assert!(run(&argv(&["restore", "not-hex", "--coin", "iron"])).is_err());
        assert!(run(&argv(&["new", "--hd", "--coin", "iron"])).is_err());
    }

    #[test]
    fn new_and_restore_snap() {
        assert!(run(&argv(&["new", "--coin", "snap"])).is_ok());
        let seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        assert!(run(&argv(&["restore", seed, "--coin", "snap"])).is_ok());
        assert!(run(&argv(&["restore", "ABC", "--coin", "snap"])).is_err());
        assert!(run(&argv(&["new", "--hd", "--coin", "snap"])).is_err());
    }

    #[test]
    fn new_and_restore_proxima() {
        assert!(run(&argv(&["new", "--coin", "prox"])).is_ok());
        let seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        assert!(run(&argv(&["restore", seed, "--coin", "prox"])).is_ok());
        assert!(run(&argv(&["restore", "not-hex", "--coin", "prox"])).is_err());
        assert!(run(&argv(&["new", "--hd", "--coin", "prox"])).is_err());
    }

    #[test]
    fn new_and_restore_nexa() {
        assert!(run(&argv(&["new", "--coin", "nexa"])).is_ok());
        let wif = "6Bsmpv2bukMy3hbFUbBUvv54TjG7SVFuyezv62Nu62voVRGWYghC";
        assert!(run(&argv(&["restore", wif, "--coin", "nexa"])).is_ok());
        assert!(run(&argv(&["restore", "not-hex", "--coin", "nexa"])).is_err());
        assert!(run(&argv(&["new", "--coin", "nexa", "--testnet"])).is_err());
        assert!(run(&argv(&["new", "--hd", "--coin", "nexa"])).is_err());
    }

    #[test]
    fn new_and_restore_decred() {
        assert!(run(&argv(&["new", "--coin", "dcr"])).is_ok());
        let sk = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d";
        let wif = "PmQdMn8xafwaQouk8ngs1CccRCB1ZmsqQxBaxNR4vhQi5a5QB5716";
        assert!(run(&argv(&["restore", sk, "--coin", "dcr"])).is_ok());
        assert!(run(&argv(&["restore", wif, "--coin", "dcr"])).is_ok());
        assert!(run(&argv(&["restore", "not-hex", "--coin", "dcr"])).is_err());
        // Mainnet only, and a Decred seed is not BIP39, so neither testnet nor HD is available.
        assert!(run(&argv(&["new", "--coin", "dcr", "--testnet"])).is_err());
        assert!(run(&argv(&["new", "--hd", "--coin", "dcr"])).is_err());
    }

    #[test]
    fn new_and_restore_quantus() {
        assert!(run(&argv(&["new", "--coin", "quan"])).is_ok());
        let seed = "d008285e7bbc3fc1374e12978cbb5a434a5e9e8129e26b883761f6ec6f2b385a";
        assert!(run(&argv(&["restore", seed, "--coin", "quan"])).is_ok());
        assert!(run(&argv(&["restore", "not-hex", "--coin", "quan"])).is_err());
    }

    #[test]
    fn new_and_restore_zano() {
        use crate::families::zano::tests::{SEQ_PHRASE, SEQ_SEED};
        let phrase = SEQ_PHRASE.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(run(&argv(&["new", "--coin", "zano"])).is_ok());
        assert!(run(&argv(&["new", "--coin", "zano", "--testnet"])).is_err());
        assert!(run(&argv(&["restore", "--mnemonic", &phrase, "--coin", "zano"])).is_ok());
        assert!(run(&argv(&["restore", SEQ_SEED, "--coin", "zano"])).is_ok());
        let mut bad: Vec<&str> = phrase.split(' ').collect();
        bad.swap(0, 1);
        assert!(run(&argv(&[
            "restore",
            "--mnemonic",
            &bad.join(" "),
            "--coin",
            "zano"
        ]))
        .is_err());
    }

    #[test]
    fn new_and_restore_quai() {
        assert!(run(&argv(&["new", "--coin", "quai"])).is_ok());
        let key = crate::families::quai::tests::VECTOR_KEY;
        assert!(run(&argv(&["restore", key, "--coin", "quai"])).is_ok());
        // Out of Cyprus1: refused, not printed.
        let one = "0000000000000000000000000000000000000000000000000000000000000001";
        assert!(run(&argv(&["restore", one, "--coin", "quai"])).is_err());
        assert!(run(&argv(&["new", "--hd", "--coin", "quai"])).is_ok());
    }

    #[test]
    fn new_and_restore_groestlcoin() {
        assert!(run(&argv(&["new", "--coin", "grs"])).is_ok());
        assert!(run(&argv(&["new", "--coin", "grs", "--legacy"])).is_ok());
        assert!(run(&argv(&["new", "--coin", "grs", "--testnet"])).is_ok());
        let wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sX6ptSt";
        assert!(run(&argv(&["restore", wif, "--coin", "grs", "--legacy"])).is_ok());
        // Bitcoin's WIF for the same key has a SHA256d checksum and is refused.
        let btc_wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
        assert!(run(&argv(&["restore", btc_wif, "--coin", "grs"])).is_err());
        assert!(run(&argv(&["new", "--hd", "--coin", "grs"])).is_ok());
    }

    #[test]
    fn new_and_restore_xelis() {
        assert!(run(&argv(&["new", "--coin", "xel"])).is_ok());
        assert!(run(&argv(&["new", "--coin", "xel", "--testnet"])).is_ok());
        let one = "0100000000000000000000000000000000000000000000000000000000000000";
        assert!(run(&argv(&["restore", one, "--coin", "xel"])).is_ok());
        assert!(run(&argv(&["restore", "not-hex", "--coin", "xel"])).is_err());
        // Zero, and a key above the group order, are refused rather than reduced.
        assert!(run(&argv(&["restore", &"00".repeat(32), "--coin", "xel"])).is_err());
        assert!(run(&argv(&["restore", &"11".repeat(32), "--coin", "xel"])).is_err());
    }

    #[test]
    fn new_and_restore_tari() {
        let words = crate::families::tari::tests::VECTORS[0].words;
        let entropy = crate::families::tari::tests::VECTORS[0].entropy;
        assert!(run(&argv(&["new", "--coin", "xtm"])).is_ok());
        assert!(run(&argv(&["new", "--coin", "xtm", "--testnet"])).is_err());
        assert!(run(&argv(&["restore", "--mnemonic", words, "--coin", "xtm"])).is_ok());
        assert!(run(&argv(&["restore", entropy, "--coin", "xtm"])).is_ok());
        // A 64-hex key is not a Tari secret, and the phrase takes no passphrase or testnet.
        assert!(run(&argv(&["restore", &"11".repeat(32), "--coin", "xtm"])).is_err());
        assert!(run(&argv(&[
            "restore",
            "--mnemonic",
            words,
            "--coin",
            "xtm",
            "--passphrase",
            "x"
        ]))
        .is_err());
        assert!(run(&argv(&[
            "restore",
            "--mnemonic",
            words,
            "--coin",
            "xtm",
            "--testnet"
        ]))
        .is_err());
    }

    #[test]
    fn new_custom_token_does_not_panic() {
        // Regression: a runtime `family:params` token isn't in supported(); cmd_new must not
        // panic looking up its display name, and must succeed end-to-end.
        let args = argv(&["new", "--coin", "cryptonote:net=18"]);
        assert!(run(&args).is_ok());
        let seg = argv(&["new", "--coin", "segwit:hrp=bc,wif=0x80"]);
        assert!(run(&seg).is_ok());
    }

    #[test]
    fn new_bad_token_returns_err() {
        // Malformed token → typed error, not a panic or silent wrong address.
        let args = argv(&["new", "--coin", "segwit:wif=0x80"]);
        assert!(run(&args).is_err());
    }

    #[test]
    fn list_succeeds() {
        let args = argv(&["list"]);
        assert!(run(&args).is_ok());
    }

    #[test]
    fn unknown_coin_returns_err() {
        let args = argv(&["new", "--coin", "not_a_real_coin_xyz"]);
        assert!(run(&args).is_err());
    }

    #[test]
    fn unknown_action_returns_err() {
        let args = argv(&["frobnicate"]);
        assert!(run(&args).is_err());
    }

    // ---- wallet API: SecretStd variant + address non-empty assertions ----

    #[test]
    fn pearl_secret_is_a_wif_non_empty_address() {
        let w = crate::generate("pearl", Network::Mainnet).unwrap();
        assert!(matches!(w.secret_std, SecretStd::Wif(_)));
        assert!(!w.address.is_empty());
    }

    #[test]
    fn xdag_secret_is_raw_hex_non_empty_address() {
        let w = crate::generate("xdag", Network::Mainnet).unwrap();
        assert!(matches!(w.secret_std, SecretStd::RawHex(_)));
        assert!(!w.address.is_empty());
        assert_eq!(w.coin, "xdag");
    }

    #[test]
    fn btc_secret_is_wif_segwit_address() {
        let w = crate::generate("btc", Network::Mainnet).unwrap();
        assert!(matches!(w.secret_std, SecretStd::Wif(_)));
        assert!(!w.address.is_empty());
        // SegWit v0 P2WPKH addresses start with "bc1q"
        assert!(
            w.address.starts_with("bc1"),
            "expected bc1… address, got {}",
            w.address
        );
    }

    #[test]
    fn xmr_secret_is_mnemonic_non_empty_address() {
        let w = crate::generate("xmr", Network::Mainnet).unwrap();
        assert!(matches!(w.secret_std, SecretStd::MoneroMnemonic { .. }));
        assert!(!w.address.is_empty());
        // XMR mainnet standard addresses start with '4'
        assert!(
            w.address.starts_with('4'),
            "expected XMR address starting with '4', got {}",
            w.address
        );
    }

    #[test]
    fn btc_legacy_flag_produces_p2pkh_address() {
        // --legacy re-derives P2PKH (starts with '1') from the same key.
        let args = argv(&["new", "--coin", "btc", "--legacy"]);
        assert!(run(&args).is_ok());

        // Verify via API that the legacy path produces a P2PKH address.
        let w = crate::generate("btc", Network::Mainnet).unwrap();
        let w_legacy =
            crate::address_from_secret_kind("btc", &w.secret_hex, Network::Mainnet, true).unwrap();
        assert!(
            w_legacy.address.starts_with('1'),
            "expected P2PKH address starting with '1', got {}",
            w_legacy.address
        );
    }

    #[test]
    fn positional_after_skips_flags() {
        let args = argv(&["inspect", "--coin", "btc", "deadbeef"]);
        assert_eq!(positional_after(&args, 2), Some("deadbeef"));
    }

    // ---- HD (BIP39/BIP44) subcommand dispatch ----

    #[test]
    fn hd_new_coin_ok() {
        let args = argv(&["new", "--hd", "--coin", "btc"]);
        assert!(run(&args).is_ok());
    }

    #[test]
    fn hd_new_all_ok() {
        let args = argv(&["new", "--hd", "--all"]);
        assert!(run(&args).is_ok());
    }

    #[test]
    fn hd_requires_coin_or_all() {
        let args = argv(&["new", "--hd"]);
        assert!(run(&args).is_err());
    }

    #[test]
    fn hd_rejects_single_key_only_coin() {
        // Monero is a single-key family: CryptoNote has no BIP32 path. (Ethereum IS HD-capable
        // now, at m/44'/60' — see hd::Purpose.)
        let args = argv(&["new", "--hd", "--coin", "xmr"]);
        assert!(run(&args).is_err());
    }

    #[test]
    fn hd_rejects_testnet() {
        let args = argv(&["new", "--hd", "--coin", "btc", "--testnet"]);
        assert!(run(&args).is_err());
    }

    #[test]
    fn hd_restore_matches_library() {
        // The subcommand's --mnemonic path must reproduce the library KAT address.
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let args = argv(&["new", "--hd", "--coin", "btc", "--mnemonic", phrase]);
        assert!(run(&args).is_ok());
        let coin = crate::hd::lookup("btc").unwrap();
        let acct = crate::hd::derive(phrase, "", coin, crate::hd::Purpose::Bip44, 0, 0).unwrap();
        assert_eq!(acct.address, "1KBdbBJRVYffWHWWZ1moECfdVBSEnDpLHi");
    }

    #[test]
    fn hd_rejects_bad_mnemonic() {
        let args = argv(&[
            "new",
            "--hd",
            "--coin",
            "btc",
            "--mnemonic",
            "totally not valid",
        ]);
        assert!(run(&args).is_err());
    }

    /// The 12-word regression, at the CLI boundary: `restore --mnemonic` with the BIP84/BIP86
    /// spec mnemonic must succeed. Before the clean-room BIP39 landed, this exact invocation
    /// failed with "invalid BIP39 mnemonic (check the words, length, and checksum)" — a false
    /// accusation against the single most common phrase length in circulation.
    #[test]
    fn restore_accepts_a_twelve_word_mnemonic() {
        const TWELVE: &str = "abandon abandon abandon abandon abandon abandon \
                              abandon abandon abandon abandon abandon about";
        let args = argv(&["restore", "--mnemonic", TWELVE, "--coin", "btc"]);
        run(&args).expect("a valid 12-word phrase must restore");
    }

    /// A rejected phrase must say what is wrong with *it*, not emit a generic verdict. These are
    /// the two mistakes a user actually makes: a wrong number of words, and one mistyped word.
    #[test]
    fn rejected_mnemonic_message_names_the_specific_problem() {
        // 13 words — not a length BIP39 defines. The message must say so, and quote the count.
        let thirteen = vec!["abandon"; 13].join(" ");
        let args = argv(&["restore", "--mnemonic", &thirteen, "--coin", "btc"]);
        let msg = run(&args).unwrap_err().0;
        assert!(msg.contains("13"), "must report the actual count: {msg}");
        assert!(msg.contains("12"), "must list the legal counts: {msg}");

        // One word out of twelve mistyped. The message must name that word and its position, so
        // the user knows where to look on the card in front of them.
        let typo = "abandon abandon abandon abandon abandon abandom \
                    abandon abandon abandon abandon abandon about";
        let args = argv(&["restore", "--mnemonic", typo, "--coin", "btc"]);
        let msg = run(&args).unwrap_err().0;
        assert!(msg.contains("abandom"), "must name the word: {msg}");
        assert!(msg.contains('6'), "must give the position: {msg}");
    }
}

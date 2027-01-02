//! Passport Prime key derivation, depth-4 watch-only `firoview1...` bundles,
//! and account pairing envelopes (`UR:FIRO-ACCOUNT` & `.firoacct` JSON).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::crypto::bip32::{ChildNumber, DerivationPath, ExtendedPrivKey, ExtendedPubKey};
use crate::crypto::keys::{PublicKey, SecretKey};
use crate::crypto::mnemonic::Mnemonic;
use crate::hashes::Sha256dEngine;
use crate::primitives::{BIP44_COIN_TYPE, Network, TransparentAddress};
use crate::spark::{
    FULL_VIEW_KEY_LEN, FullViewKey, INCOMING_VIEW_KEY_LEN, IncomingViewKey, Params, SparkAddress,
    SparkScalar, SpendKey,
};
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use hmac::{Hmac, KeyInit, Mac};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::airgap::{
    AirgapError, network_from_wire_id, network_to_wire_id, network_wire_name,
    parse_network_wire_name, sanitize_text,
};

/// Permanent 16-byte KeyOS `app-id` (`"Firo Passport\0\0\0"`).
///
/// KeyOS `os/security::GetAppSeed` computes:
/// `app_seed = HMAC-SHA256(key = PASSPORT_APP_ID_BYTES, msg = master_seed_entropy)`.
///
/// **Never rotate this constant after users hold funds.**
pub const PASSPORT_APP_ID_BYTES: [u8; 16] = *b"Firo Passport\0\0\0";

/// Hex spelling of [`PASSPORT_APP_ID_BYTES`] matching `app-config.toml`.
pub const PASSPORT_APP_ID_HEX: &str = "0x4669726f2050617373706f7274000000";

/// BIP-44 purpose index (`44'`).
pub const BIP44_PURPOSE: u32 = 44;
/// BIP-44 coin type for non-mainnet networks (`1'`).
pub const BIP44_TEST_COIN_TYPE: u32 = 1;
/// BIP-44 external receiving chain (`0`).
pub const BIP44_EXTERNAL_CHAIN: u32 = 0;
/// BIP-44 internal change chain (`1`).
pub const BIP44_INTERNAL_CHAIN: u32 = 1;
/// Firo Core BIP-44 chain index reserved for Spark spend-key derivation (`6`).
pub const BIP44_SPARK_INDEX: u32 = 6;
/// Default Firo Core Spark child index (`ncount = 1`).
pub const DEFAULT_SPARK_NCOUNT: u32 = 1;
/// Dedicated Spark change diversifier (`0x270F = 9999`).
pub const SPARK_CHANGE_DIVERSIFIER: u64 = 0x270F;

/// Bech32m HRP for portable watch-only Firo view bundles (`firoview1...`, ADR-0003).
pub const VIEW_BUNDLE_HRP: &str = "firoview";
/// Current `firoview1...` payload format version (`1`).
pub const VIEW_BUNDLE_VERSION: u8 = 1;
/// Current version of `.firoacct` JSON and `UR:FIRO-ACCOUNT` CBOR envelopes (`1`).
pub const ACCOUNT_FORMAT_VERSION: u8 = 1;

/// Returns the BIP-44 coin type for `network` (`136` Mainnet, `1` Testnet/Devnet/Regtest).
#[inline]
#[must_use]
pub const fn bip44_coin_type(network: Network) -> u32 {
    match network {
        Network::Mainnet => BIP44_COIN_TYPE,
        Network::Testnet | Network::Devnet | Network::Regtest => BIP44_TEST_COIN_TYPE,
    }
}

/// Formats `m/44'/<coin>'/<account>'` for display.
#[must_use]
pub fn account_path_string(network: Network, account: u32) -> String {
    format!("m/44'/{}'/{account}'", bip44_coin_type(network))
}

/// Formats `m/44'/<coin>'/<account>'/<branch>/<index>` for display.
#[must_use]
pub fn address_path_string(network: Network, account: u32, branch: u32, index: u32) -> String {
    format!(
        "m/44'/{}'/{account}'/{branch}/{index}",
        bip44_coin_type(network)
    )
}

/// Formats `m/44'/<coin>'/<account>'/6/1 · d=<diversifier>` for Spark address display.
#[must_use]
pub fn spark_address_path_string(network: Network, account: u32, diversifier: u64) -> String {
    format!(
        "m/44'/{}'/{account}'/6/1 · d={diversifier}",
        bip44_coin_type(network)
    )
}

/// Exact replica of KeyOS 1.4.x `os/security::GetAppSeed` derivation for Firo:
/// `HMAC-SHA256(key = PASSPORT_APP_ID_BYTES, msg = master_entropy)`.
///
/// `master_entropy` is the 16-byte (12-word) or 32-byte (24-word) raw BIP-39
/// entropy stored in the Passport Prime secure element.
#[must_use]
pub fn derive_passport_app_seed(master_entropy: &[u8]) -> [u8; 32] {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&PASSPORT_APP_ID_BYTES)
        .expect("16-byte PASSPORT_APP_ID_BYTES is always a valid HMAC key");
    mac.update(master_entropy);
    let mut out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    out.as_mut_slice().zeroize();
    arr
}

/// Recovers the 24-word Firo BIP-39 mnemonic derived on Foundation Passport Prime
/// from the device's 12- or 24-word master backup seed phrase (KeyOS 1.4.x
/// `GetAppSeed` formula).
pub fn derive_passport_recovery_phrase(
    passport_master_phrase: &str,
) -> Result<Zeroizing<String>, AirgapError> {
    let master_mnemonic = Mnemonic::parse(passport_master_phrase).map_err(|_| {
        AirgapError::InvalidRequest("Invalid Passport master BIP-39 phrase".to_string())
    })?;
    let mut entropy = Zeroizing::new(master_mnemonic.to_entropy());
    let mut app_seed = Zeroizing::new(derive_passport_app_seed(&entropy));
    entropy.zeroize();
    let app_mnemonic = Mnemonic::from_entropy(&*app_seed)
        .map_err(|e| AirgapError::Crypto(format!("AppSeed mnemonic failed: {e}")))?;
    app_seed.zeroize();
    Ok(Zeroizing::new(app_mnemonic.phrase()))
}

/// Derives a Firo BIP-32 master [`ExtendedPrivKey`] from the 32-byte KeyOS
/// `AppSeed` treated as 256-bit BIP-39 entropy with an optional BIP-39 passphrase.
pub fn master_xprv_from_app_seed(
    app_seed: &[u8; 32],
    passphrase: &str,
    network: Network,
) -> Result<ExtendedPrivKey, AirgapError> {
    let mnemonic = Mnemonic::from_entropy(app_seed)
        .map_err(|e| AirgapError::Crypto(format!("BIP-39 entropy error: {e}")))?;
    mnemonic
        .to_master_xprv(passphrase, network)
        .map_err(|e| AirgapError::Crypto(format!("BIP-32 master derivation failed: {e}")))
}

/// Formats a 4-byte account fingerprint as 8 lowercase hex characters.
#[must_use]
pub fn format_fingerprint(fp: [u8; 4]) -> String {
    format!("{:02x}{:02x}{:02x}{:02x}", fp[0], fp[1], fp[2], fp[3])
}

/// Parses an 8-character ASCII hex fingerprint back to 4 bytes.
#[must_use]
pub fn parse_fingerprint(s: &str) -> Option<[u8; 4]> {
    let trimmed = s.trim();
    if trimmed.len() != 8 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Spark viewing key capability carried inside a [`FiroAccountView`] or `firoview1...` bundle.
#[derive(Clone, PartialEq, Eq)]
pub enum SparkViewMaterial {
    /// Full viewing key: detects incoming Spark coins, decrypts memos, tracks
    /// linking tags, and prepares companion half of split Spark V2 spends.
    Full(FullViewKey),
    /// Incoming viewing key only: derives Spark addresses and detects incoming coins.
    Incoming(IncomingViewKey),
}

impl SparkViewMaterial {
    /// Returns the [`IncomingViewKey`] view.
    #[must_use]
    pub fn incoming(&self) -> IncomingViewKey {
        match self {
            Self::Full(fvk) => fvk.incoming_view_key(),
            Self::Incoming(ivk) => ivk.clone(),
        }
    }

    /// Returns the [`FullViewKey`] if available.
    #[must_use]
    pub const fn full(&self) -> Option<&FullViewKey> {
        match self {
            Self::Full(fvk) => Some(fvk),
            Self::Incoming(_) => None,
        }
    }

    /// Returns `true` when this bundle carries a [`FullViewKey`].
    #[must_use]
    pub const fn is_full(&self) -> bool {
        matches!(self, Self::Full(_))
    }
}

impl fmt::Debug for SparkViewMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full(_) => f.write_str("SparkViewMaterial::Full([REDACTED])"),
            Self::Incoming(_) => f.write_str("SparkViewMaterial::Incoming([REDACTED])"),
        }
    }
}

/// Watch-only key material for one Firo BIP-44 account.
///
/// Enforces **depth-4 watch-only isolation** (`firo-purse` ADR-0003): only the
/// depth-4 transparent branch `xpub`s (`.../0` and `.../1`) and Spark view key
/// are held or exported — never the depth-3 account `xpub`, keeping Firo Core's
/// non-hardened Spark branch (`.../6/1`) cryptographically isolated.
#[derive(Clone)]
pub struct FiroAccountView {
    /// Target Firo network.
    pub network: Network,
    /// BIP-44 account index (`0` = default, matching Firo Core / Firo Embers).
    pub account: u32,
    /// 4-byte fingerprint of `m/44'/<coin>'/<account>'` (`== external_xpub.parent_fingerprint()`).
    pub account_fp: [u8; 4],
    /// Depth-4 external receiving chain `xpub` (`m/44'/<coin>'/<account>'/0`).
    pub external_xpub: ExtendedPubKey,
    /// Depth-4 internal change chain `xpub` (`m/44'/<coin>'/<account>'/1`).
    pub internal_xpub: ExtendedPubKey,
    /// Spark FullViewKey or IncomingViewKey.
    pub spark_view: SparkViewMaterial,
}

impl fmt::Debug for FiroAccountView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FiroAccountView")
            .field("network", &self.network)
            .field("account", &self.account)
            .field("account_fp", &format_fingerprint(self.account_fp))
            .field("full_view", &self.spark_view.is_full())
            .finish_non_exhaustive()
    }
}

impl FiroAccountView {
    /// Constructs a validated [`FiroAccountView`] from depth-4 branch `xpub`s and Spark view key.
    pub fn new(
        network: Network,
        account: u32,
        external_xpub: ExtendedPubKey,
        internal_xpub: ExtendedPubKey,
        spark_view: SparkViewMaterial,
    ) -> Result<Self, AirgapError> {
        validate_depth4_xpubs(network, &external_xpub, &internal_xpub)?;
        let account_fp = external_xpub.parent_fingerprint();
        Ok(Self {
            network,
            account,
            account_fp,
            external_xpub,
            internal_xpub,
            spark_view,
        })
    }

    /// Derives the transparent [`PublicKey`] and P2PKH [`TransparentAddress`] at `<branch>/<index>`.
    pub fn derive_transparent_pubkey(
        &self,
        branch: u32,
        index: u32,
    ) -> Result<(PublicKey, TransparentAddress), AirgapError> {
        let chain_xpub = match branch {
            BIP44_EXTERNAL_CHAIN => &self.external_xpub,
            BIP44_INTERNAL_CHAIN => &self.internal_xpub,
            _ => {
                return Err(AirgapError::InvalidRequest(format!(
                    "unsupported BIP-44 transparent branch {branch}"
                )));
            }
        };
        let child = chain_xpub
            .derive_child(
                ChildNumber::normal(index)
                    .map_err(|e| AirgapError::InvalidRequest(format!("invalid index: {e}")))?,
            )
            .map_err(|e| AirgapError::Crypto(format!("child pubkey derivation failed: {e}")))?;
        let pk = child.public_key();
        let addr = TransparentAddress::p2pkh(pk.pubkey_hash(), self.network);
        Ok((pk, addr))
    }

    /// Derives a Firo Exchange address (`EXX`/`EXT`/`EXD`/`EXR`) at `<branch>/<index>`.
    pub fn derive_exchange_address(
        &self,
        branch: u32,
        index: u32,
    ) -> Result<TransparentAddress, AirgapError> {
        let (pk, _) = self.derive_transparent_pubkey(branch, index)?;
        Ok(TransparentAddress::exchange(pk.pubkey_hash(), self.network))
    }

    /// Derives a diversified [`SparkAddress`] using lightweight [`Params`].
    #[must_use]
    pub fn derive_spark_address(&self, diversifier: u64, params: &Params) -> SparkAddress {
        let ivk = self.spark_view.incoming();
        SparkAddress::from_incoming_view_key(&ivk, diversifier, params)
    }

    /// Derives and Bech32m-encodes a Spark address (`sm1...`/`st1...`) at `diversifier`.
    #[must_use]
    pub fn derive_spark_address_string(&self, diversifier: u64, params: &Params) -> String {
        self.derive_spark_address(diversifier, params)
            .encode(self.network)
    }

    /// Encodes this view into a checksummed `firoview1...` Bech32m string
    /// (bit-for-bit identical to `firo-purse-keys::ViewBundle::encode_bech32m`).
    pub fn encode_firoview(
        &self,
        birthday_height: u32,
        incoming_only: bool,
    ) -> Result<String, AirgapError> {
        let view_material = if incoming_only {
            SparkViewMaterial::Incoming(self.spark_view.incoming())
        } else {
            self.spark_view.clone()
        };
        encode_firoview_bundle(
            self.network,
            birthday_height,
            &self.external_xpub,
            &self.internal_xpub,
            &view_material,
        )
    }
}

/// Full spending keys for one Firo BIP-44 account (zeroized on drop).
///
/// Keep scoped tightly to a single signing or watch-only view derivation call.
pub struct FiroAccountKeys {
    network: Network,
    account: u32,
    account_xprv: ExtendedPrivKey,
    spark_spend_key: SpendKey,
}

impl fmt::Debug for FiroAccountKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FiroAccountKeys")
            .field("network", &self.network)
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

impl FiroAccountKeys {
    /// Derives account-level transparent and Spark spending keys from a BIP-32
    /// master [`ExtendedPrivKey`] at `m/44'/<coin>'/<account>'` and
    /// `m/44'/<coin>'/<account>'/6/1`.
    ///
    /// For `account == 0`, this matches Firo Core (`CSparkWallet::generateSpendKey`),
    /// `firo-rs::wallet::WalletKeyring`, `firo-purse`, and Firo Embers bit-for-bit.
    pub fn derive(master: &ExtendedPrivKey, account: u32) -> Result<Self, AirgapError> {
        let network = master.network();
        let coin_type = bip44_coin_type(network);
        let path = DerivationPath::from_slice(&[
            ChildNumber::hardened(BIP44_PURPOSE).map_err(|e| AirgapError::Crypto(e.to_string()))?,
            ChildNumber::hardened(coin_type).map_err(|e| AirgapError::Crypto(e.to_string()))?,
            ChildNumber::hardened(account)
                .map_err(|e| AirgapError::InvalidRequest(format!("invalid account index: {e}")))?,
        ]);
        let account_xprv = master
            .derive_path(&path)
            .map_err(|e| AirgapError::Crypto(format!("account xprv derivation failed: {e}")))?;

        let spark_child = account_xprv
            .derive_child(
                ChildNumber::normal(BIP44_SPARK_INDEX)
                    .map_err(|e| AirgapError::Crypto(e.to_string()))?,
            )
            .map_err(|e| AirgapError::Crypto(format!("spark branch derivation failed: {e}")))?
            .derive_child(
                ChildNumber::normal(DEFAULT_SPARK_NCOUNT)
                    .map_err(|e| AirgapError::Crypto(e.to_string()))?,
            )
            .map_err(|e| AirgapError::Crypto(format!("spark child derivation failed: {e}")))?;

        let mut secret_bytes = spark_child.secret_key().to_bytes();
        let ncount_str = format!("{DEFAULT_SPARK_NCOUNT}");
        let mut hasher = Sha256dEngine::new();
        hasher.input(b"r_generation");
        hasher.input(&secret_bytes);
        hasher.input(ncount_str.as_bytes());
        let mut r_hash = *hasher.finalize().as_bytes();
        secret_bytes.zeroize();

        let r = SparkScalar::member_from_seed(&r_hash)
            .map_err(|e| AirgapError::Crypto(format!("spark scalar derivation failed: {e}")))?;
        r_hash.zeroize();

        let spark_spend_key = SpendKey::from_r(r)
            .map_err(|e| AirgapError::Crypto(format!("spark spend key failed: {e}")))?;

        Ok(Self {
            network,
            account,
            account_xprv,
            spark_spend_key,
        })
    }

    /// Target Firo network.
    #[inline]
    #[must_use]
    pub const fn network(&self) -> Network {
        self.network
    }

    /// BIP-44 account index.
    #[inline]
    #[must_use]
    pub const fn account(&self) -> u32 {
        self.account
    }

    /// 4-byte account fingerprint (`HASH160(account_pubkey)[..4]`).
    #[must_use]
    pub fn account_fingerprint(&self) -> [u8; 4] {
        self.account_xprv.fingerprint()
    }

    /// Returns the Spark [`SpendKey`].
    #[inline]
    #[must_use]
    pub const fn spark_spend_key(&self) -> &SpendKey {
        &self.spark_spend_key
    }

    /// Derives the Spark [`FullViewKey`] using `params` (works with [`Params::minimal`]).
    #[must_use]
    pub fn spark_full_view_key(&self, params: &Params) -> FullViewKey {
        FullViewKey::from_spend_key(&self.spark_spend_key, params)
    }

    /// Derives the watch-only [`FiroAccountView`] containing depth-4 branch `xpub`s
    /// and Spark [`FullViewKey`], dropping all private spending keys when `self` drops.
    pub fn to_account_view(&self, params: &Params) -> Result<FiroAccountView, AirgapError> {
        let ext_xpub = self
            .account_xprv
            .derive_child(
                ChildNumber::normal(BIP44_EXTERNAL_CHAIN)
                    .map_err(|e| AirgapError::Crypto(e.to_string()))?,
            )
            .map_err(|e| AirgapError::Crypto(format!("external xpub failed: {e}")))?
            .to_xpub();
        let int_xpub = self
            .account_xprv
            .derive_child(
                ChildNumber::normal(BIP44_INTERNAL_CHAIN)
                    .map_err(|e| AirgapError::Crypto(e.to_string()))?,
            )
            .map_err(|e| AirgapError::Crypto(format!("internal xpub failed: {e}")))?
            .to_xpub();
        let fvk = self.spark_full_view_key(params);
        FiroAccountView::new(
            self.network,
            self.account,
            ext_xpub,
            int_xpub,
            SparkViewMaterial::Full(fvk),
        )
    }

    /// Derives the depth-4 transparent chain [`ExtendedPrivKey`] (`m/44'/<coin>'/<account>'/<branch>`).
    pub(crate) fn derive_transparent_branch_xprv(
        &self,
        branch: u32,
    ) -> Result<ExtendedPrivKey, AirgapError> {
        if branch != BIP44_EXTERNAL_CHAIN && branch != BIP44_INTERNAL_CHAIN {
            return Err(AirgapError::InvalidRequest(format!(
                "unsupported transparent branch {branch}"
            )));
        }
        self.account_xprv
            .derive_child(
                ChildNumber::normal(branch)
                    .map_err(|e| AirgapError::InvalidRequest(e.to_string()))?,
            )
            .map_err(|e| AirgapError::Crypto(format!("branch derivation failed: {e}")))
    }

    /// Derives the transparent [`SecretKey`], [`PublicKey`], and P2PKH address at `<branch>/<index>`.
    pub fn derive_transparent_key(
        &self,
        branch: u32,
        index: u32,
    ) -> Result<(SecretKey, PublicKey, TransparentAddress), AirgapError> {
        let child = self
            .derive_transparent_branch_xprv(branch)?
            .derive_child(
                ChildNumber::normal(index)
                    .map_err(|e| AirgapError::InvalidRequest(e.to_string()))?,
            )
            .map_err(|e| AirgapError::Crypto(format!("child key derivation failed: {e}")))?;
        let sk = child.secret_key().clone();
        let pk = sk.public_key();
        let addr = TransparentAddress::p2pkh(pk.pubkey_hash(), self.network);
        Ok((sk, pk, addr))
    }
}

fn validate_depth4_xpubs(
    network: Network,
    external_xpub: &ExtendedPubKey,
    internal_xpub: &ExtendedPubKey,
) -> Result<(), AirgapError> {
    if external_xpub.network() != network || internal_xpub.network() != network {
        return Err(AirgapError::NetworkMismatch {
            expected: crate::airgap::network_display_name(network),
            got: crate::airgap::network_display_name(external_xpub.network()),
        });
    }
    if external_xpub.depth() != 4 || internal_xpub.depth() != 4 {
        return Err(AirgapError::InvalidRequest(
            "watch-only bundle requires depth-4 external/internal xpubs (never depth-3 account xpub)"
                .to_string(),
        ));
    }
    if external_xpub.child_number() != BIP44_EXTERNAL_CHAIN
        || internal_xpub.child_number() != BIP44_INTERNAL_CHAIN
    {
        return Err(AirgapError::InvalidRequest(
            "watch-only bundle requires external chain 0 and internal chain 1 xpubs".to_string(),
        ));
    }
    if external_xpub.parent_fingerprint() != internal_xpub.parent_fingerprint() {
        return Err(AirgapError::InvalidRequest(
            "external and internal xpubs must share the same account parent fingerprint"
                .to_string(),
        ));
    }
    Ok(())
}

/// Encodes depth-4 watch-only keys into the canonical `firoview1...` Bech32m format
/// shared with `firo-purse` and Firo Embers (ADR-0003).
pub fn encode_firoview_bundle(
    network: Network,
    birthday_height: u32,
    external_xpub: &ExtendedPubKey,
    internal_xpub: &ExtendedPubKey,
    spark_view: &SparkViewMaterial,
) -> Result<String, AirgapError> {
    validate_depth4_xpubs(network, external_xpub, internal_xpub)?;
    let ext_raw = Zeroizing::new(external_xpub.to_bytes());
    let int_raw = Zeroizing::new(internal_xpub.to_bytes());

    let mut payload = Zeroizing::new(Vec::with_capacity(2 + 4 + 78 + 78 + 1 + FULL_VIEW_KEY_LEN));
    payload.push(VIEW_BUNDLE_VERSION);
    payload.push(network_to_wire_id(network));
    payload.extend_from_slice(&birthday_height.to_le_bytes());
    payload.extend_from_slice(ext_raw.as_slice());
    payload.extend_from_slice(int_raw.as_slice());
    match spark_view {
        SparkViewMaterial::Full(fvk) => {
            payload.push(1);
            let fvk_bytes = Zeroizing::new(fvk.to_bytes());
            payload.extend_from_slice(fvk_bytes.as_slice());
        }
        SparkViewMaterial::Incoming(ivk) => {
            payload.push(0);
            let ivk_bytes = Zeroizing::new(ivk.to_bytes());
            payload.extend_from_slice(ivk_bytes.as_slice());
        }
    }
    let hrp = Hrp::parse(VIEW_BUNDLE_HRP)
        .map_err(|_| AirgapError::Encode("invalid firoview HRP".to_string()))?;
    bech32::encode::<Bech32m>(hrp, &payload)
        .map_err(|e| AirgapError::Encode(format!("Bech32m encode failed: {e}")))
}

/// Validates canonical zero-padding on 5-bit Bech32m field elements before 8-bit conversion.
fn validate_bech32m_padding(checked: &CheckedHrpstring<'_>) -> Result<(), AirgapError> {
    let mut count = 0usize;
    let mut last_fe: u8 = 0;
    for fe in checked.fe32_iter() {
        last_fe = fe.to_u8();
        count += 1;
    }
    if count == 0 {
        return Ok(());
    }
    let pad_bits = (count * 5) % 8;
    if pad_bits > 4 {
        return Err(AirgapError::Decode(
            "invalid Bech32m firoview1 padding length".to_string(),
        ));
    }
    if pad_bits > 0 && (last_fe & ((1u8 << pad_bits) - 1)) != 0 {
        return Err(AirgapError::Decode(
            "non-zero Bech32m firoview1 padding bits".to_string(),
        ));
    }
    Ok(())
}

/// Decoded `firoview1...` watch-only bundle.
#[derive(Clone, Debug)]
pub struct DecodedFiroView {
    /// Target Firo network.
    pub network: Network,
    /// Optional wallet birthday block height (`0` if unspecified).
    pub birthday_height: u32,
    /// Validated watch-only account view (`account` defaults to `0`).
    pub view: FiroAccountView,
}

/// Decodes and validates a `firoview1...` Bech32m watch-only bundle against `params`
/// (works with [`Params::minimal`]).
pub fn decode_firoview_bundle(s: &str, params: &Params) -> Result<DecodedFiroView, AirgapError> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err(AirgapError::Decode(
            "invalid firoview1 bundle length".to_string(),
        ));
    }
    let checked = CheckedHrpstring::new::<Bech32m>(trimmed)
        .map_err(|_| AirgapError::Decode("invalid Bech32m firoview1 checksum".to_string()))?;
    if !checked.hrp().as_str().eq_ignore_ascii_case(VIEW_BUNDLE_HRP) {
        return Err(AirgapError::Decode(
            "unexpected HRP (expected firoview1...)".to_string(),
        ));
    }
    validate_bech32m_padding(&checked)?;
    let payload = Zeroizing::new(checked.byte_iter().collect::<Vec<u8>>());
    if payload.len() < 163 {
        return Err(AirgapError::Decode(
            "truncated firoview1 bundle".to_string(),
        ));
    }
    if payload[0] != VIEW_BUNDLE_VERSION {
        return Err(AirgapError::UnsupportedVersion(payload[0]));
    }
    let network = network_from_wire_id(payload[1])
        .ok_or_else(|| AirgapError::Decode(format!("unknown network byte {}", payload[1])))?;
    let birthday_height = u32::from_le_bytes(
        payload[2..6]
            .try_into()
            .map_err(|_| AirgapError::Decode("bad birthday bytes".to_string()))?,
    );
    let ext_arr: &[u8; 78] = payload[6..84]
        .try_into()
        .map_err(|_| AirgapError::Decode("bad external xpub bytes".to_string()))?;
    let int_arr: &[u8; 78] = payload[84..162]
        .try_into()
        .map_err(|_| AirgapError::Decode("bad internal xpub bytes".to_string()))?;
    let external_xpub = ExtendedPubKey::from_bytes_for_network(ext_arr, network)
        .map_err(|e| AirgapError::Decode(format!("bad external xpub: {e}")))?;
    let internal_xpub = ExtendedPubKey::from_bytes_for_network(int_arr, network)
        .map_err(|e| AirgapError::Decode(format!("bad internal xpub: {e}")))?;
    let rest = &payload[163..];
    let spark_view = match payload[162] {
        1 => {
            let arr: &[u8; FULL_VIEW_KEY_LEN] = rest.try_into().map_err(|_| {
                AirgapError::Decode("invalid Spark FullViewKey byte length".to_string())
            })?;
            let fvk = FullViewKey::from_bytes(arr, params)
                .map_err(|e| AirgapError::Decode(format!("invalid Spark FullViewKey: {e}")))?;
            SparkViewMaterial::Full(fvk)
        }
        0 => {
            let arr: &[u8; INCOMING_VIEW_KEY_LEN] = rest.try_into().map_err(|_| {
                AirgapError::Decode("invalid Spark IncomingViewKey byte length".to_string())
            })?;
            let ivk = IncomingViewKey::from_bytes(arr)
                .map_err(|e| AirgapError::Decode(format!("invalid Spark IncomingViewKey: {e}")))?;
            SparkViewMaterial::Incoming(ivk)
        }
        other => {
            return Err(AirgapError::Decode(format!(
                "unknown Spark view kind {other}"
            )));
        }
    };
    let view = FiroAccountView::new(network, 0, external_xpub, internal_xpub, spark_view)?;
    Ok(DecodedFiroView {
        network,
        birthday_height,
        view,
    })
}

// ---------------------------------------------------------------------------
// Pairing export envelopes (`.firoacct` JSON & `UR:FIRO-ACCOUNT` CBOR v1)
// ---------------------------------------------------------------------------

/// One exported watch-only account item inside a `.firoacct` JSON file.
///
/// Redacts `firoview` in [`fmt::Debug`] so viewing keys do not leak into debug logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountExportItem {
    /// BIP-44 account index.
    pub index: u32,
    /// Human-readable account label.
    pub name: String,
    /// Account derivation path (`m/44'/136'/0'`).
    pub path: String,
    /// Depth-4 `firoview1...` Bech32m bundle (transparent external/internal xpubs + Spark view key).
    pub firoview: String,
    /// `true` when `firoview` carries a Spark `FullViewKey`; `false` when incoming-only.
    pub full_view: bool,
    /// 8-character lowercase hex account fingerprint.
    pub fingerprint: String,
    /// Default Spark receiving address (`sm1...` / `st1...`, diversifier 0) for quick verification.
    #[serde(default)]
    pub spark_address: String,
}

impl fmt::Debug for AccountExportItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountExportItem")
            .field("index", &self.index)
            .field("name", &self.name)
            .field("path", &self.path)
            .field("firoview", &"[REDACTED]")
            .field("full_view", &self.full_view)
            .field("fingerprint", &self.fingerprint)
            .field("spark_address", &self.spark_address)
            .finish()
    }
}

/// JSON file written to Airlock/USB (`passport-firo-<net>.firoacct`) and imported
/// by Firo Embers / `firo-purse`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountExportPackage {
    /// Format identifier (`"firo-passport-account"`).
    pub format: String,
    /// Schema version (`1`).
    pub version: u8,
    /// Hardware device name (`"Passport Prime"`).
    pub device: String,
    /// Permanent KeyOS `app-id` hex (`0x4669726f2050617373706f7274000000`).
    pub app_id: String,
    /// Wire network name (`"mainnet"`, `"testnet"`, `"regtest"`).
    pub network: String,
    /// Whether this export came from a passphrase-protected hidden wallet.
    pub passphrase_active: bool,
    /// Exported account list.
    pub accounts: Vec<AccountExportItem>,
}

impl AccountExportPackage {
    /// Canonical `.firoacct` format tag.
    pub const FORMAT_TAG: &'static str = "firo-passport-account";

    /// Creates a new `.firoacct` export package.
    #[must_use]
    pub fn new(
        network: Network,
        passphrase_active: bool,
        accounts: Vec<AccountExportItem>,
    ) -> Self {
        Self {
            format: Self::FORMAT_TAG.to_string(),
            version: ACCOUNT_FORMAT_VERSION,
            device: "Passport Prime".to_string(),
            app_id: PASSPORT_APP_ID_HEX.to_string(),
            network: network_wire_name(network).to_string(),
            passphrase_active,
            accounts,
        }
    }

    /// Serializes this package as pretty-printed JSON.
    #[cfg(feature = "ur")]
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Compact CBOR v1 payload wrapped in `UR:FIRO-ACCOUNT/...` for QR pairing.
///
/// Redacts `firoview` in [`fmt::Debug`] so viewing keys do not leak into debug logs.
#[derive(Clone, PartialEq, Eq, Encode, Decode)]
pub struct AccountQrPayload {
    /// Payload schema version (`1`).
    #[n(0)]
    pub version: u8,
    /// Wire network name (`"mainnet"`, `"testnet"`, `"regtest"`).
    #[n(1)]
    pub network: String,
    /// BIP-44 account index.
    #[n(2)]
    pub account: u32,
    /// Sanitized account label.
    #[n(3)]
    pub name: String,
    /// Depth-4 `firoview1...` watch-only bundle.
    #[n(4)]
    pub firoview: String,
    /// 4-byte account fingerprint (`== external_xpub.parent_fingerprint()`).
    #[cbor(n(5), with = "minicbor::bytes")]
    pub fingerprint: [u8; 4],
    /// Whether this export came from a passphrase-protected hidden wallet.
    #[n(6)]
    pub passphrase_active: bool,
    /// Hardware device name (`"Passport Prime"`).
    #[n(7)]
    pub device: String,
    /// `true` when `firoview` carries a Spark `FullViewKey`; `false` for `IncomingViewKey`.
    #[n(8)]
    pub full_view: bool,
}

impl fmt::Debug for AccountQrPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountQrPayload")
            .field("version", &self.version)
            .field("network", &self.network)
            .field("account", &self.account)
            .field("name", &self.name)
            .field("firoview", &"[REDACTED]")
            .field("fingerprint", &format_fingerprint(self.fingerprint))
            .field("passphrase_active", &self.passphrase_active)
            .field("device", &self.device)
            .field("full_view", &self.full_view)
            .finish()
    }
}

impl AccountQrPayload {
    /// Builds a QR pairing payload from a [`FiroAccountView`].
    pub fn from_view(
        view: &FiroAccountView,
        name: &str,
        passphrase_active: bool,
        incoming_only: bool,
    ) -> Result<Self, AirgapError> {
        let firoview = view.encode_firoview(0, incoming_only)?;
        Ok(Self {
            version: ACCOUNT_FORMAT_VERSION,
            network: network_wire_name(view.network).to_string(),
            account: view.account,
            name: sanitize_text(name, 32),
            firoview,
            fingerprint: view.account_fp,
            passphrase_active,
            device: "Passport Prime".to_string(),
            full_view: !incoming_only && view.spark_view.is_full(),
        })
    }

    /// Encodes to CBOR bytes.
    pub fn encode_cbor(&self) -> Result<Vec<u8>, AirgapError> {
        let mut buf = Vec::new();
        minicbor::encode(self, &mut buf)
            .map_err(|e| AirgapError::Encode(format!("account CBOR: {e}")))?;
        Ok(buf)
    }

    /// Decodes from CBOR bytes, rejecting oversized payloads, trailing bytes, and unknown versions.
    pub fn decode_cbor(bytes: &[u8]) -> Result<Self, AirgapError> {
        if bytes.len() > 2048 {
            return Err(AirgapError::InvalidRequest(
                "account QR payload too large".to_string(),
            ));
        }
        let mut d = minicbor::Decoder::new(bytes);
        let payload: Self = d
            .decode()
            .map_err(|e| AirgapError::Decode(format!("bad account CBOR: {e}")))?;
        if d.position() != bytes.len() {
            return Err(AirgapError::Decode(
                "trailing bytes after account payload".to_string(),
            ));
        }
        if payload.version != ACCOUNT_FORMAT_VERSION {
            return Err(AirgapError::UnsupportedVersion(payload.version));
        }
        if parse_network_wire_name(&payload.network).is_none() {
            return Err(AirgapError::InvalidRequest(
                "unsupported network in account QR payload".to_string(),
            ));
        }
        if payload.account >= 0x8000_0000 {
            return Err(AirgapError::InvalidRequest(
                "hardened account index in account QR payload".to_string(),
            ));
        }
        let fv = payload.firoview.trim();
        if fv.is_empty() || fv.len() > 1024 {
            return Err(AirgapError::InvalidRequest(
                "invalid firoview1 length in account QR payload".to_string(),
            ));
        }
        if payload.name.len() > 128 || payload.device.len() > 128 {
            return Err(AirgapError::InvalidRequest(
                "oversized metadata field in account QR payload".to_string(),
            ));
        }
        Ok(payload)
    }

    /// Encodes as an uppercase single-part `UR:FIRO-ACCOUNT/...` string.
    #[cfg(feature = "ur")]
    pub fn to_ur_string(&self) -> Result<String, AirgapError> {
        let cbor = self.encode_cbor()?;
        Ok(crate::airgap::ur::encode_single_ur(
            crate::airgap::UR_TYPE_ACCOUNT,
            &cbor,
        ))
    }
}

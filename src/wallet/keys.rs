//! Unified Firo HD key hierarchy matching Firo Core's BIP44 and Spark key derivation.
//!
//! Derivation paths (matching `src/wallet/wallet.cpp` and `src/spark/sparkwallet.cpp`):
//! - Transparent external addresses: `m/44'/<coin_type>'/0'/0/<index>`
//! - Transparent internal (change) addresses: `m/44'/<coin_type>'/0'/1/<index>`
//! - Spark master key seed: `m/44'/<coin_type>'/0'/6/<ncount>` (default `ncount = 1`),
//!   mapped through `SHA256d("r_generation" || secret_32 || ncount_ascii)` ->
//!   `SparkScalar::member_from_seed` -> `SpendKey::from_r`
//!
//! Where `<coin_type>` is `136` on Mainnet and `1` on Testnet/Devnet/Regtest.

use alloc::string::{String, ToString};

use std::sync::Arc;

use crate::crypto::bip32::{ChildNumber, DerivationPath, ExtendedPrivKey, ExtendedPubKey};
use crate::crypto::keys::{PublicKey, SecretKey};
use crate::crypto::mnemonic::Mnemonic;
use crate::hashes::Sha256dEngine;
use crate::primitives::{BIP44_COIN_TYPE, Network, TransparentAddress};
use crate::spark::{
    FullViewKey, IncomingViewKey, Params, PreparedParams, SparkAddress, SparkScalar, SpendKey,
};
use zeroize::Zeroize;

use crate::wallet::error::WalletError;

/// BIP44 purpose index (`44'`).
pub const BIP44_PURPOSE: u32 = 44;

/// BIP44 coin type for non-mainnet networks (Testnet, Devnet, Regtest).
pub const BIP44_TEST_COIN_TYPE: u32 = 1;

/// BIP44 external (receiving) chain index (`0`).
pub const BIP44_EXTERNAL_CHAIN: u32 = 0;

/// BIP44 internal (change) chain index (`1`).
pub const BIP44_INTERNAL_CHAIN: u32 = 1;

/// Firo Core BIP44 chain index reserved for Spark spend-key derivation (`BIP44_SPARK_INDEX = 6`).
pub const BIP44_SPARK_INDEX: u32 = 6;

/// Default Spark derivation child index (`DEFAULT_SPARK_NCOUNT = 1`).
pub const DEFAULT_SPARK_NCOUNT: u32 = 1;

/// Dedicated Spark diversifier index used for change outputs (`SPARK_CHANGE_D = 0x270F = 9999`).
pub const SPARK_CHANGE_DIVERSIFIER: u64 = 0x270F;

/// Returns the BIP44 coin type for `network` (`136` on Mainnet, `1` on test networks),
/// matching `CWallet::GetKeyFromKeypath` in `firoorg/firo`.
#[inline]
pub const fn bip44_coin_type(network: Network) -> u32 {
    match network {
        Network::Mainnet => BIP44_COIN_TYPE,
        Network::Testnet | Network::Devnet | Network::Regtest => BIP44_TEST_COIN_TYPE,
    }
}

/// Shared handle to Spark [`PreparedParams`], avoiding cloning 2,131 generators and
/// transcripts when creating, cloning, or exporting view keyrings.
#[derive(Debug, Clone)]
enum SparkParamsRef {
    /// Process-wide lazily initialized default mainnet/testnet parameters.
    Default,
    /// Caller-supplied custom parameters (e.g., [`Params::test_params`]).
    Custom(Arc<PreparedParams>),
}

impl SparkParamsRef {
    #[inline]
    fn prepared(&self) -> &PreparedParams {
        match self {
            Self::Default => PreparedParams::default_cached(),
            Self::Custom(p) => p.as_ref(),
        }
    }

    #[inline]
    fn params(&self) -> &Params {
        self.prepared().params()
    }
}

/// Shared handle to Spark [`Params`] for watch-only [`ViewKeyring`]s.
#[derive(Debug, Clone)]
enum ViewSparkParamsRef {
    Default,
    Prepared(Arc<PreparedParams>),
    Custom(Arc<Params>),
}

impl ViewSparkParamsRef {
    #[inline]
    fn params(&self) -> &Params {
        match self {
            Self::Default => PreparedParams::default_cached().params(),
            Self::Prepared(p) => p.params(),
            Self::Custom(p) => p.as_ref(),
        }
    }
}

/// Unified transparent + Spark HD keyring derived from a single BIP39 mnemonic or master seed.
#[derive(Debug, Clone)]
pub struct WalletKeyring {
    network: Network,
    account_xprv: ExtendedPrivKey,
    spark_spend_key: SpendKey,
    spark_fvk: FullViewKey,
    spark_ivk: IncomingViewKey,
    spark_prepared: SparkParamsRef,
}

impl WalletKeyring {
    /// Derives a complete Firo keyring from a BIP39 [`Mnemonic`] and optional passphrase,
    /// using [`Params::default_params`] and [`DEFAULT_SPARK_NCOUNT`].
    pub fn from_mnemonic(
        mnemonic: &Mnemonic,
        passphrase: &str,
        network: Network,
    ) -> Result<Self, WalletError> {
        let mut seed = mnemonic.to_seed(passphrase);
        let res = Self::from_seed_inner(
            &seed,
            network,
            SparkParamsRef::Default,
            DEFAULT_SPARK_NCOUNT,
        );
        seed.zeroize();
        res
    }

    /// Derives a complete Firo keyring from a raw BIP32 master seed using default Spark parameters.
    pub fn from_seed(seed: &[u8], network: Network) -> Result<Self, WalletError> {
        Self::from_seed_inner(seed, network, SparkParamsRef::Default, DEFAULT_SPARK_NCOUNT)
    }

    /// Derives a keyring from `seed` with custom Spark [`Params`] (e.g. [`Params::test_params`]
    /// for fast tests) and a custom Spark `ncount` index.
    pub fn from_seed_with_params(
        seed: &[u8],
        network: Network,
        spark_params: Params,
        spark_ncount: u32,
    ) -> Result<Self, WalletError> {
        let spark_prepared = SparkParamsRef::Custom(Arc::new(PreparedParams::new(spark_params)?));
        Self::from_seed_inner(seed, network, spark_prepared, spark_ncount)
    }

    fn from_seed_inner(
        seed: &[u8],
        network: Network,
        spark_prepared: SparkParamsRef,
        spark_ncount: u32,
    ) -> Result<Self, WalletError> {
        let master = ExtendedPrivKey::from_seed(seed, network)?;
        let coin_type = bip44_coin_type(network);
        let account_path = DerivationPath::from_slice(&[
            ChildNumber::hardened(BIP44_PURPOSE)?,
            ChildNumber::hardened(coin_type)?,
            ChildNumber::hardened(0)?,
        ]);
        let account_xprv = master.derive_path(&account_path)?;

        // Exact Firo Core Spark spend-key derivation (`CSparkWallet::generateSpendKey`):
        // key = m/44'/<coin_type>'/0'/6/<ncount>
        // hash = SHA256d("r_generation" || key_secret_32 || ncount.to_string())
        // r = SparkScalar::member_from_seed(hash)
        let spark_chain = account_xprv
            .derive_child(ChildNumber::normal(BIP44_SPARK_INDEX)?)?
            .derive_child(ChildNumber::normal(spark_ncount)?)?;
        let mut secret_bytes = spark_chain.secret_key().to_bytes();
        let ncount_str = spark_ncount.to_string();

        let mut hasher = Sha256dEngine::new();
        hasher.input(b"r_generation");
        hasher.input(&secret_bytes);
        hasher.input(ncount_str.as_bytes());
        let mut r_hash = *hasher.finalize().as_bytes();
        secret_bytes.zeroize();

        let r = SparkScalar::member_from_seed(&r_hash)?;
        r_hash.zeroize();

        let spark_spend_key = SpendKey::from_r(r)?;
        let spark_fvk = FullViewKey::from_spend_key(&spark_spend_key, spark_prepared.params());
        let spark_ivk = IncomingViewKey::from_full_view_key(&spark_fvk);

        Ok(Self {
            network,
            account_xprv,
            spark_spend_key,
            spark_fvk,
            spark_ivk,
            spark_prepared,
        })
    }

    /// Returns the Firo network this keyring targets.
    #[inline]
    pub const fn network(&self) -> Network {
        self.network
    }

    /// Returns the BIP44 account-level extended public key (`m/44'/<coin_type>'/0'`).
    ///
    /// # Security
    ///
    /// Because Firo Core derives Spark spend keys on the non-hardened sibling branch
    /// `m/44'/<coin_type>'/0'/6/<ncount>`, exposing this depth-3 `account_xpub` together with
    /// any non-hardened child private key allows BIP32 parent private key recovery (compromising
    /// Spark spend keys). For watch-only wallets, prefer [`Self::external_xpub`] /
    /// [`Self::internal_xpub`] or [`Self::to_view_keyring`].
    pub fn account_xpub(&self) -> ExtendedPubKey {
        self.account_xprv.to_xpub()
    }

    /// Returns the depth-4 BIP44 external receiving chain extended public key
    /// (`m/44'/<coin_type>'/0'/0`).
    pub fn external_xpub(&self) -> Result<ExtendedPubKey, WalletError> {
        Ok(self
            .account_xprv
            .derive_child(ChildNumber::normal(BIP44_EXTERNAL_CHAIN)?)?
            .to_xpub())
    }

    /// Returns the depth-4 BIP44 internal change chain extended public key
    /// (`m/44'/<coin_type>'/0'/1`).
    pub fn internal_xpub(&self) -> Result<ExtendedPubKey, WalletError> {
        Ok(self
            .account_xprv
            .derive_child(ChildNumber::normal(BIP44_INTERNAL_CHAIN)?)?
            .to_xpub())
    }

    /// Returns the Spark parameter set bound to this keyring.
    #[inline]
    pub fn spark_params(&self) -> &Params {
        self.spark_prepared.params()
    }

    /// Returns the precomputed [`PreparedParams`] bound to this keyring.
    #[inline]
    pub fn spark_prepared_params(&self) -> &PreparedParams {
        self.spark_prepared.prepared()
    }

    /// Derives the depth-4 BIP44 transparent branch extended private key
    /// (`m/44'/<coin_type>'/0'/<change>`) for memoized multi-input signing.
    pub(crate) fn derive_transparent_branch_xprv(
        &self,
        change: bool,
    ) -> Result<ExtendedPrivKey, WalletError> {
        let chain = if change {
            BIP44_INTERNAL_CHAIN
        } else {
            BIP44_EXTERNAL_CHAIN
        };
        Ok(self
            .account_xprv
            .derive_child(ChildNumber::normal(chain)?)?)
    }

    /// Derives the transparent keypair and P2PKH address at `m/44'/<coin_type>'/0'/<change>/<index>`.
    pub fn derive_transparent_key(
        &self,
        change: bool,
        index: u32,
    ) -> Result<(SecretKey, PublicKey, TransparentAddress), WalletError> {
        let child = self
            .derive_transparent_branch_xprv(change)?
            .derive_child(ChildNumber::normal(index)?)?;
        let sk = child.secret_key().clone();
        let pk = sk.public_key();
        let addr = TransparentAddress::p2pkh(pk.pubkey_hash(), self.network);
        Ok((sk, pk, addr))
    }

    /// Derives a Firo Exchange address (`EXX`/`EXT`/`EXD`/`EXR`) at the given BIP44 index.
    pub fn derive_exchange_address(
        &self,
        change: bool,
        index: u32,
    ) -> Result<TransparentAddress, WalletError> {
        let (_, pk, _) = self.derive_transparent_key(change, index)?;
        Ok(TransparentAddress::exchange(pk.pubkey_hash(), self.network))
    }

    /// Returns the wallet's Spark [`SpendKey`].
    #[inline]
    pub fn spark_spend_key(&self) -> &SpendKey {
        &self.spark_spend_key
    }

    /// Returns the wallet's Spark [`FullViewKey`].
    #[inline]
    pub fn spark_full_view_key(&self) -> &FullViewKey {
        &self.spark_fvk
    }

    /// Returns the wallet's Spark [`IncomingViewKey`].
    #[inline]
    pub fn spark_incoming_view_key(&self) -> &IncomingViewKey {
        &self.spark_ivk
    }

    /// Derives the Spark address for diversifier index `d`.
    pub fn spark_address(&self, diversifier: u64) -> Result<SparkAddress, WalletError> {
        Ok(SparkAddress::from_incoming_view_key(
            &self.spark_ivk,
            diversifier,
            self.spark_prepared.params(),
        ))
    }

    /// Returns the default Spark receiving address (diversifier `0`).
    pub fn spark_default_address(&self) -> Result<SparkAddress, WalletError> {
        self.spark_address(0)
    }

    /// Returns the dedicated Spark change address (diversifier [`SPARK_CHANGE_DIVERSIFIER`]).
    pub fn spark_change_address(&self) -> Result<SparkAddress, WalletError> {
        self.spark_address(SPARK_CHANGE_DIVERSIFIER)
    }

    /// Encodes a [`SparkAddress`] into its Bech32m string for this keyring's network.
    pub fn encode_spark_address(&self, address: &SparkAddress) -> Result<String, WalletError> {
        Ok(address.encode(self.network))
    }

    fn view_spark_params(&self) -> ViewSparkParamsRef {
        match &self.spark_prepared {
            SparkParamsRef::Default => ViewSparkParamsRef::Default,
            SparkParamsRef::Custom(p) => ViewSparkParamsRef::Prepared(Arc::clone(p)),
        }
    }

    /// Exports a full-view watch-only [`ViewKeyring`] containing the depth-4 transparent
    /// external/internal `xpub`s (`.../0` and `.../1`) and Spark [`FullViewKey`].
    ///
    /// Exporting depth-4 chain `xpub`s instead of the depth-3 account `xpub` isolates the
    /// transparent branches from Firo Core's non-hardened Spark branch (`.../6/<ncount>`).
    pub fn to_view_keyring(&self) -> ViewKeyring {
        ViewKeyring {
            network: self.network,
            external_xpub: self
                .external_xpub()
                .expect("valid BIP44 external chain xpub"),
            internal_xpub: self
                .internal_xpub()
                .expect("valid BIP44 internal chain xpub"),
            spark_fvk: Some(self.spark_fvk.clone()),
            spark_ivk: self.spark_ivk.clone(),
            spark_params: self.view_spark_params(),
        }
    }

    /// Exports an incoming-only watch-only [`ViewKeyring`] containing only the depth-4
    /// transparent external/internal `xpub`s (`.../0` and `.../1`) and Spark [`IncomingViewKey`].
    pub fn to_incoming_view_keyring(&self) -> ViewKeyring {
        ViewKeyring {
            network: self.network,
            external_xpub: self
                .external_xpub()
                .expect("valid BIP44 external chain xpub"),
            internal_xpub: self
                .internal_xpub()
                .expect("valid BIP44 internal chain xpub"),
            spark_fvk: None,
            spark_ivk: self.spark_ivk.clone(),
            spark_params: self.view_spark_params(),
        }
    }
}

/// Watch-only keyring holding depth-4 BIP44 external (`.../0`) and internal (`.../1`)
/// [`ExtendedPubKey`]s and Spark view key(s) (`FullViewKey` or incoming-only `IncomingViewKey`),
/// with no private spending keys and without exposing the depth-3 account `xpub`.
#[derive(Debug, Clone)]
pub struct ViewKeyring {
    network: Network,
    external_xpub: ExtendedPubKey,
    internal_xpub: ExtendedPubKey,
    spark_fvk: Option<FullViewKey>,
    spark_ivk: IncomingViewKey,
    spark_params: ViewSparkParamsRef,
}

impl ViewKeyring {
    /// Creates a full-view watch-only keyring using [`Params::default_params`].
    ///
    /// Returns [`WalletError::NetworkMismatch`] if either chain `xpub` belongs to a different
    /// network.
    pub fn from_full_view_key(
        network: Network,
        external_xpub: ExtendedPubKey,
        internal_xpub: ExtendedPubKey,
        spark_fvk: FullViewKey,
    ) -> Result<Self, WalletError> {
        Self::validate_chain_xpubs(network, &external_xpub, &internal_xpub)?;
        let spark_ivk = IncomingViewKey::from_full_view_key(&spark_fvk);
        Ok(Self {
            network,
            external_xpub,
            internal_xpub,
            spark_fvk: Some(spark_fvk),
            spark_ivk,
            spark_params: ViewSparkParamsRef::Default,
        })
    }

    fn validate_chain_xpubs(
        network: Network,
        external_xpub: &ExtendedPubKey,
        internal_xpub: &ExtendedPubKey,
    ) -> Result<(), WalletError> {
        if external_xpub.network() != network {
            return Err(WalletError::NetworkMismatch {
                expected: network,
                got: external_xpub.network(),
            });
        }
        if internal_xpub.network() != network {
            return Err(WalletError::NetworkMismatch {
                expected: network,
                got: internal_xpub.network(),
            });
        }
        if external_xpub.depth() != 4 || internal_xpub.depth() != 4 {
            return Err(WalletError::Crypto(
                crate::crypto::CryptoError::InvalidBip32(
                    "ViewKeyring requires depth-4 BIP44 chain xpubs (m/44'/coin'/0'/0 and /1)",
                ),
            ));
        }
        if external_xpub.child_number() != BIP44_EXTERNAL_CHAIN
            || internal_xpub.child_number() != BIP44_INTERNAL_CHAIN
        {
            return Err(WalletError::Crypto(
                crate::crypto::CryptoError::InvalidBip32(
                    "ViewKeyring requires external child 0 and internal child 1 chain xpubs",
                ),
            ));
        }
        if external_xpub.parent_fingerprint() != internal_xpub.parent_fingerprint() {
            return Err(WalletError::Crypto(
                crate::crypto::CryptoError::InvalidBip32(
                    "ViewKeyring external and internal xpubs must share the same account parent",
                ),
            ));
        }
        Ok(())
    }

    /// Creates a full-view watch-only keyring with explicit Spark [`Params`].
    pub fn from_full_view_key_with_params(
        network: Network,
        external_xpub: ExtendedPubKey,
        internal_xpub: ExtendedPubKey,
        spark_fvk: FullViewKey,
        spark_params: Params,
    ) -> Result<Self, WalletError> {
        Self::validate_chain_xpubs(network, &external_xpub, &internal_xpub)?;
        let spark_ivk = IncomingViewKey::from_full_view_key(&spark_fvk);
        Ok(Self {
            network,
            external_xpub,
            internal_xpub,
            spark_fvk: Some(spark_fvk),
            spark_ivk,
            spark_params: ViewSparkParamsRef::Custom(Arc::new(spark_params)),
        })
    }

    /// Creates an incoming-only watch-only keyring using [`Params::default_params`].
    ///
    /// Incoming-only keyrings can derive addresses and identify incoming Spark coins, but cannot
    /// recover linking tags or detect when Spark coins are spent.
    pub fn from_incoming_view_key(
        network: Network,
        external_xpub: ExtendedPubKey,
        internal_xpub: ExtendedPubKey,
        spark_ivk: IncomingViewKey,
    ) -> Result<Self, WalletError> {
        Self::validate_chain_xpubs(network, &external_xpub, &internal_xpub)?;
        Ok(Self {
            network,
            external_xpub,
            internal_xpub,
            spark_fvk: None,
            spark_ivk,
            spark_params: ViewSparkParamsRef::Default,
        })
    }

    /// Creates an incoming-only watch-only keyring with explicit Spark [`Params`].
    pub fn from_incoming_view_key_with_params(
        network: Network,
        external_xpub: ExtendedPubKey,
        internal_xpub: ExtendedPubKey,
        spark_ivk: IncomingViewKey,
        spark_params: Params,
    ) -> Result<Self, WalletError> {
        Self::validate_chain_xpubs(network, &external_xpub, &internal_xpub)?;
        Ok(Self {
            network,
            external_xpub,
            internal_xpub,
            spark_fvk: None,
            spark_ivk,
            spark_params: ViewSparkParamsRef::Custom(Arc::new(spark_params)),
        })
    }

    /// Returns the Firo network this view keyring targets.
    #[inline]
    pub const fn network(&self) -> Network {
        self.network
    }

    /// Returns the depth-4 BIP44 external receiving chain extended public key (`.../0`).
    #[inline]
    pub fn external_xpub(&self) -> &ExtendedPubKey {
        &self.external_xpub
    }

    /// Returns the depth-4 BIP44 internal change chain extended public key (`.../1`).
    #[inline]
    pub fn internal_xpub(&self) -> &ExtendedPubKey {
        &self.internal_xpub
    }

    /// Returns the Spark parameter set bound to this view keyring.
    #[inline]
    pub fn spark_params(&self) -> &Params {
        self.spark_params.params()
    }

    /// Returns the Spark [`FullViewKey`] if this is a full-view keyring, or `None` if incoming-only.
    #[inline]
    pub fn spark_full_view_key(&self) -> Option<&FullViewKey> {
        self.spark_fvk.as_ref()
    }

    /// Returns the Spark [`IncomingViewKey`].
    #[inline]
    pub fn spark_incoming_view_key(&self) -> &IncomingViewKey {
        &self.spark_ivk
    }

    /// Returns `true` if this view keyring holds a [`FullViewKey`] and can detect Spark spends.
    #[inline]
    pub const fn can_detect_spark_spends(&self) -> bool {
        self.spark_fvk.is_some()
    }

    /// Derives the transparent public key and P2PKH address at `<chain_xpub>/<index>`.
    pub fn derive_transparent_pubkey(
        &self,
        change: bool,
        index: u32,
    ) -> Result<(PublicKey, TransparentAddress), WalletError> {
        let chain_xpub = if change {
            &self.internal_xpub
        } else {
            &self.external_xpub
        };
        let child = chain_xpub.derive_child(ChildNumber::normal(index)?)?;
        let pk = child.public_key();
        let addr = TransparentAddress::p2pkh(pk.pubkey_hash(), self.network);
        Ok((pk, addr))
    }

    /// Derives a Firo Exchange address (`EXX`/`EXT`/`EXD`/`EXR`) at the given BIP44 index.
    pub fn derive_exchange_address(
        &self,
        change: bool,
        index: u32,
    ) -> Result<TransparentAddress, WalletError> {
        let (pk, _) = self.derive_transparent_pubkey(change, index)?;
        Ok(TransparentAddress::exchange(pk.pubkey_hash(), self.network))
    }

    /// Derives the Spark address for diversifier index `d`.
    pub fn spark_address(&self, diversifier: u64) -> Result<SparkAddress, WalletError> {
        Ok(SparkAddress::from_incoming_view_key(
            &self.spark_ivk,
            diversifier,
            self.spark_params.params(),
        ))
    }

    /// Returns the default Spark receiving address (diversifier `0`).
    pub fn spark_default_address(&self) -> Result<SparkAddress, WalletError> {
        self.spark_address(0)
    }

    /// Returns the dedicated Spark change address (diversifier [`SPARK_CHANGE_DIVERSIFIER`]).
    pub fn spark_change_address(&self) -> Result<SparkAddress, WalletError> {
        self.spark_address(SPARK_CHANGE_DIVERSIFIER)
    }

    /// Encodes a [`SparkAddress`] into its Bech32m string for this keyring's network.
    pub fn encode_spark_address(&self, address: &SparkAddress) -> Result<String, WalletError> {
        Ok(address.encode(self.network))
    }
}

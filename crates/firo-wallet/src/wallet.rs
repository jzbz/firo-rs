//! High-level unified [`Wallet`] facade combining [`WalletKeyring`], [`WalletStore`],
//! transaction builders, and blockchain scanner.

use firo_crypto::mnemonic::Mnemonic;
use firo_primitives::{Amount, Block, FeeRate, Network, Transaction, TransparentAddress};
use firo_spark::{MintTransaction, SparkAddress, SpendTransaction, SpendTransactionVersion};
use getrandom::SysRng;
use rand_core::{CryptoRng, UnwrapErr};

use crate::builder::{
    SparkRecipient, TransparentRecipient, build_spark_mint_tx_with_change,
    build_spark_spend_tx_with_rng, build_transparent_tx_with_change,
};
use crate::error::WalletError;
use crate::keys::{ViewKeyring, WalletKeyring};
use crate::scanner::{
    ScanReport, scan_block, scan_block_view, scan_transaction, scan_transaction_view,
};
use crate::store::{
    CoverSetSnapshot, MemoryStore, ReorgReport, SparkCoinRecord, TrackedAddress, TransparentUtxo,
    WalletStore,
};

/// Unified Firo transparent + Spark HD wallet parameterized over a pluggable [`WalletStore`].
#[derive(Debug)]
pub struct Wallet<S: WalletStore = MemoryStore> {
    keyring: WalletKeyring,
    store: S,
}

impl Wallet<MemoryStore> {
    /// Creates an in-memory wallet from a BIP39 [`Mnemonic`], optional passphrase, and [`Network`].
    pub fn from_mnemonic_in_memory(
        mnemonic: &Mnemonic,
        passphrase: &str,
        network: Network,
    ) -> Result<Self, WalletError> {
        let keyring = WalletKeyring::from_mnemonic(mnemonic, passphrase, network)?;
        Ok(Self::new(keyring, MemoryStore::new()))
    }
}

impl<S: WalletStore> Wallet<S> {
    /// Constructs a wallet from a [`WalletKeyring`] and storage backend `store`.
    pub fn new(keyring: WalletKeyring, store: S) -> Self {
        Self { keyring, store }
    }

    /// Returns the Firo [`Network`] of this wallet.
    #[inline]
    pub const fn network(&self) -> Network {
        self.keyring.network()
    }

    /// Returns a reference to the wallet's [`WalletKeyring`].
    #[inline]
    pub fn keyring(&self) -> &WalletKeyring {
        &self.keyring
    }

    /// Returns a reference to the underlying [`WalletStore`].
    #[inline]
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Returns a mutable reference to the underlying [`WalletStore`].
    #[inline]
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Derives, registers, and returns the next external transparent P2PKH receiving address.
    pub fn new_transparent_address(&mut self) -> Result<TransparentAddress, WalletError> {
        let keyring = &self.keyring;
        self.store.batch(|store| {
            let idx = store.next_transparent_index(false)?;
            let (_, _, addr) = keyring.derive_transparent_key(false, idx)?;
            store.register_address(TrackedAddress::new(&addr, false, idx))?;
            Ok(addr)
        })
    }

    /// Derives, registers, and returns the next internal transparent P2PKH change address.
    pub fn new_change_address(&mut self) -> Result<TransparentAddress, WalletError> {
        let keyring = &self.keyring;
        self.store.batch(|store| {
            let idx = store.next_transparent_index(true)?;
            let (_, _, addr) = keyring.derive_transparent_key(true, idx)?;
            store.register_address(TrackedAddress::new(&addr, true, idx))?;
            Ok(addr)
        })
    }

    /// Derives, registers, and returns a new Firo Exchange address (`EXX`/`EXT`/`EXD`/`EXR`).
    pub fn new_exchange_address(&mut self) -> Result<TransparentAddress, WalletError> {
        let keyring = &self.keyring;
        self.store.batch(|store| {
            let idx = store.next_transparent_index(false)?;
            let addr = keyring.derive_exchange_address(false, idx)?;
            store.register_address(TrackedAddress::new(&addr, false, idx))?;
            Ok(addr)
        })
    }

    /// Returns the wallet's default Spark receiving address (diversifier `0`).
    pub fn spark_default_address(&self) -> Result<SparkAddress, WalletError> {
        self.keyring.spark_default_address()
    }

    /// Returns the wallet's dedicated Spark change address (diversifier `0x270F`).
    pub fn spark_change_address(&self) -> Result<SparkAddress, WalletError> {
        self.keyring.spark_change_address()
    }

    /// Allocates a fresh Spark diversifier index and returns the derived [`SparkAddress`].
    pub fn new_spark_address(&mut self) -> Result<SparkAddress, WalletError> {
        let d = self.store.next_spark_diversifier()?;
        self.keyring.spark_address(d)
    }

    /// Returns total spendable (mature) unspent transparent balance.
    pub fn transparent_balance(&self) -> Amount {
        let synced = self.store.synced_height();
        let sat: u64 = self
            .store
            .unspent_utxos()
            .iter()
            .filter(|u| u.is_mature(synced))
            .map(|u| u.value.to_sat())
            .fold(0u64, u64::saturating_add);
        Amount::from_sat(sat)
    }

    /// Returns total immature unspent coinbase transparent balance.
    pub fn immature_transparent_balance(&self) -> Amount {
        let synced = self.store.synced_height();
        let sat: u64 = self
            .store
            .unspent_utxos()
            .iter()
            .filter(|u| !u.is_mature(synced))
            .map(|u| u.value.to_sat())
            .fold(0u64, u64::saturating_add);
        Amount::from_sat(sat)
    }

    /// Returns total unspent Spark balance.
    pub fn spark_balance(&self) -> Amount {
        let sat: u64 = self
            .store
            .unspent_spark_coins()
            .iter()
            .map(|c| c.value)
            .fold(0u64, u64::saturating_add);
        Amount::from_sat(sat)
    }

    /// Returns combined transparent + Spark spendable balance.
    pub fn total_balance(&self) -> Amount {
        Amount::from_sat(
            self.transparent_balance()
                .to_sat()
                .saturating_add(self.spark_balance().to_sat()),
        )
    }

    /// Lists all unspent transparent UTXOs.
    pub fn unspent_utxos(&self) -> Vec<TransparentUtxo> {
        self.store.unspent_utxos()
    }

    /// Lists all unspent Spark coins.
    pub fn unspent_spark_coins(&self) -> Vec<SparkCoinRecord> {
        self.store.unspent_spark_coins()
    }

    /// Stores a Spark anonymity cover-set snapshot for future spend proof generation.
    pub fn put_cover_set(&mut self, snapshot: CoverSetSnapshot) -> Result<(), WalletError> {
        self.store.put_cover_set(snapshot)
    }

    /// Scans a single transaction and updates the wallet store.
    pub fn scan_transaction(
        &mut self,
        tx: &Transaction,
        height: Option<u32>,
        cover_set_id: u64,
    ) -> Result<ScanReport, WalletError> {
        scan_transaction(
            tx,
            height,
            cover_set_id,
            self.keyring.spark_params(),
            self.keyring.spark_full_view_key(),
            self.keyring.spark_incoming_view_key(),
            &mut self.store,
        )
    }

    /// Scans an entire block at `height` and updates the wallet store.
    pub fn scan_block(
        &mut self,
        block: &Block,
        height: u32,
        cover_set_id: u64,
    ) -> Result<ScanReport, WalletError> {
        scan_block(
            block,
            height,
            cover_set_id,
            self.keyring.spark_params(),
            self.keyring.spark_full_view_key(),
            self.keyring.spark_incoming_view_key(),
            &mut self.store,
        )
    }

    /// Rewinds wallet state back to `height` after a chain reorganization, removing confirmed
    /// outputs above `height`, restoring inputs spent above `height`, and rewinding `synced_height`.
    pub fn revert_to_height(&mut self, height: u32) -> Result<ReorgReport, WalletError> {
        self.store.revert_to_height(height)
    }

    /// Removes all unconfirmed (mempool) outputs and restores any inputs spent only in mempool.
    pub fn clear_unconfirmed(&mut self) -> Result<ReorgReport, WalletError> {
        self.store.clear_unconfirmed()
    }

    /// Builds and signs a transparent P2PKH transaction using the wallet's mature unspent UTXOs.
    pub fn create_transparent_tx(
        &mut self,
        recipients: &[TransparentRecipient],
        fee_rate: FeeRate,
    ) -> Result<Transaction, WalletError> {
        let synced = self.store.synced_height();
        let utxos: Vec<TransparentUtxo> = self
            .store
            .unspent_utxos()
            .into_iter()
            .filter(|u| u.is_mature(synced))
            .collect();
        let keyring = &self.keyring;
        self.store.batch(|store| {
            build_transparent_tx_with_change(keyring, &utxos, recipients, fee_rate, || {
                let idx = store.next_transparent_index(true)?;
                let (_, _, addr) = keyring.derive_transparent_key(true, idx)?;
                store.register_address(TrackedAddress::new(&addr, true, idx))?;
                Ok(addr)
            })
        })
    }

    /// Builds and signs a Spark Mint transaction (`OP_SPARKMINT`) using the OS CSPRNG.
    pub fn create_spark_mint_tx(
        &mut self,
        recipients: &[SparkRecipient],
        fee_rate: FeeRate,
    ) -> Result<(Transaction, MintTransaction), WalletError> {
        let mut rng = UnwrapErr(SysRng);
        self.create_spark_mint_tx_with_rng(recipients, fee_rate, &mut rng)
    }

    /// Builds and signs a Spark Mint transaction (`OP_SPARKMINT`) using a caller-supplied RNG.
    pub fn create_spark_mint_tx_with_rng(
        &mut self,
        recipients: &[SparkRecipient],
        fee_rate: FeeRate,
        rng: &mut impl CryptoRng,
    ) -> Result<(Transaction, MintTransaction), WalletError> {
        let synced = self.store.synced_height();
        let utxos: Vec<TransparentUtxo> = self
            .store
            .unspent_utxos()
            .into_iter()
            .filter(|u| u.is_mature(synced))
            .collect();
        let keyring = &self.keyring;
        self.store.batch(|store| {
            build_spark_mint_tx_with_change(
                keyring,
                keyring.spark_params(),
                &utxos,
                recipients,
                fee_rate,
                rng,
                || {
                    let idx = store.next_transparent_index(true)?;
                    let (_, _, addr) = keyring.derive_transparent_key(true, idx)?;
                    store.register_address(TrackedAddress::new(&addr, true, idx))?;
                    Ok(addr)
                },
            )
        })
    }

    /// Builds and proves a Spark Spend transaction (`V1` or `V2`) using the OS CSPRNG.
    pub fn create_spark_spend_tx(
        &self,
        transparent_outputs: &[TransparentRecipient],
        private_outputs: &[SparkRecipient],
        fee: Amount,
        version: SpendTransactionVersion,
    ) -> Result<(Transaction, SpendTransaction), WalletError> {
        let mut rng = UnwrapErr(SysRng);
        self.create_spark_spend_tx_with_rng(
            transparent_outputs,
            private_outputs,
            fee,
            version,
            &mut rng,
        )
    }

    /// Exports a full-view watch-only [`ViewKeyring`] (depth-4 chain `xpub`s + Spark `FullViewKey`).
    pub fn export_view_keyring(&self) -> ViewKeyring {
        self.keyring.to_view_keyring()
    }

    /// Exports an incoming-only watch-only [`ViewKeyring`] (depth-4 chain `xpub`s + Spark `IncomingViewKey`).
    pub fn export_incoming_view_keyring(&self) -> ViewKeyring {
        self.keyring.to_incoming_view_keyring()
    }

    /// Builds and proves a Spark Spend transaction (`V1` or `V2`) using a caller-supplied RNG.
    pub fn create_spark_spend_tx_with_rng(
        &self,
        transparent_outputs: &[TransparentRecipient],
        private_outputs: &[SparkRecipient],
        fee: Amount,
        version: SpendTransactionVersion,
        rng: &mut impl CryptoRng,
    ) -> Result<(Transaction, SpendTransaction), WalletError> {
        let coins = self.store.unspent_spark_coins();
        let store = &self.store;
        build_spark_spend_tx_with_rng(
            &self.keyring,
            self.keyring.spark_params(),
            &coins,
            &|id| store.get_cover_set(id),
            transparent_outputs,
            private_outputs,
            fee,
            version,
            rng,
        )
    }
}

/// Watch-only Firo transparent + Spark wallet backed by a [`ViewKeyring`] and [`WalletStore`].
///
/// Derives receive/change/Exchange/Spark addresses, scans blocks and transactions, decrypts
/// Spark memos, tracks balances (including outgoing Spark spends when initialized with a
/// [`firo_spark::FullViewKey`]), and handles chain-reorg rollbacks — without ever holding a
/// private `SpendKey` or `ExtendedPrivKey`.
#[derive(Debug)]
pub struct ViewWallet<S: WalletStore = MemoryStore> {
    keyring: ViewKeyring,
    store: S,
}

impl ViewWallet<MemoryStore> {
    /// Creates an in-memory watch-only wallet from a [`ViewKeyring`].
    pub fn in_memory(keyring: ViewKeyring) -> Self {
        Self::new(keyring, MemoryStore::new())
    }
}

impl<S: WalletStore> ViewWallet<S> {
    /// Constructs a watch-only wallet from a [`ViewKeyring`] and storage backend `store`.
    pub fn new(keyring: ViewKeyring, store: S) -> Self {
        Self { keyring, store }
    }

    /// Returns the Firo [`Network`] of this watch-only wallet.
    #[inline]
    pub const fn network(&self) -> Network {
        self.keyring.network()
    }

    /// Returns a reference to the wallet's [`ViewKeyring`].
    #[inline]
    pub fn keyring(&self) -> &ViewKeyring {
        &self.keyring
    }

    /// Returns a reference to the underlying [`WalletStore`].
    #[inline]
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Returns a mutable reference to the underlying [`WalletStore`].
    #[inline]
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Derives, registers, and returns the next external transparent P2PKH receiving address.
    pub fn new_transparent_address(&mut self) -> Result<TransparentAddress, WalletError> {
        let keyring = &self.keyring;
        self.store.batch(|store| {
            let idx = store.next_transparent_index(false)?;
            let (_, addr) = keyring.derive_transparent_pubkey(false, idx)?;
            store.register_address(TrackedAddress::new(&addr, false, idx))?;
            Ok(addr)
        })
    }

    /// Derives, registers, and returns the next internal transparent P2PKH change address.
    pub fn new_change_address(&mut self) -> Result<TransparentAddress, WalletError> {
        let keyring = &self.keyring;
        self.store.batch(|store| {
            let idx = store.next_transparent_index(true)?;
            let (_, addr) = keyring.derive_transparent_pubkey(true, idx)?;
            store.register_address(TrackedAddress::new(&addr, true, idx))?;
            Ok(addr)
        })
    }

    /// Derives, registers, and returns a new Firo Exchange address (`EXX`/`EXT`/`EXD`/`EXR`).
    pub fn new_exchange_address(&mut self) -> Result<TransparentAddress, WalletError> {
        let keyring = &self.keyring;
        self.store.batch(|store| {
            let idx = store.next_transparent_index(false)?;
            let addr = keyring.derive_exchange_address(false, idx)?;
            store.register_address(TrackedAddress::new(&addr, false, idx))?;
            Ok(addr)
        })
    }

    /// Returns the wallet's default Spark receiving address (diversifier `0`).
    pub fn spark_default_address(&self) -> Result<SparkAddress, WalletError> {
        self.keyring.spark_default_address()
    }

    /// Returns the wallet's dedicated Spark change address (diversifier `0x270F`).
    pub fn spark_change_address(&self) -> Result<SparkAddress, WalletError> {
        self.keyring.spark_change_address()
    }

    /// Allocates a fresh Spark diversifier index and returns the derived [`SparkAddress`].
    pub fn new_spark_address(&mut self) -> Result<SparkAddress, WalletError> {
        let d = self.store.next_spark_diversifier()?;
        self.keyring.spark_address(d)
    }

    /// Returns total spendable (mature) unspent transparent balance.
    pub fn transparent_balance(&self) -> Amount {
        let synced = self.store.synced_height();
        let sat: u64 = self
            .store
            .unspent_utxos()
            .iter()
            .filter(|u| u.is_mature(synced))
            .map(|u| u.value.to_sat())
            .fold(0u64, u64::saturating_add);
        Amount::from_sat(sat)
    }

    /// Returns total immature unspent coinbase transparent balance.
    pub fn immature_transparent_balance(&self) -> Amount {
        let synced = self.store.synced_height();
        let sat: u64 = self
            .store
            .unspent_utxos()
            .iter()
            .filter(|u| !u.is_mature(synced))
            .map(|u| u.value.to_sat())
            .fold(0u64, u64::saturating_add);
        Amount::from_sat(sat)
    }

    /// Returns total unspent Spark balance (incoming-only wallets do not link Spark spends).
    pub fn spark_balance(&self) -> Amount {
        let sat: u64 = self
            .store
            .unspent_spark_coins()
            .iter()
            .map(|c| c.value)
            .fold(0u64, u64::saturating_add);
        Amount::from_sat(sat)
    }

    /// Returns combined transparent + Spark balance.
    pub fn total_balance(&self) -> Amount {
        Amount::from_sat(
            self.transparent_balance()
                .to_sat()
                .saturating_add(self.spark_balance().to_sat()),
        )
    }

    /// Lists all unspent transparent UTXOs.
    pub fn unspent_utxos(&self) -> Vec<TransparentUtxo> {
        self.store.unspent_utxos()
    }

    /// Lists all unspent Spark coins.
    pub fn unspent_spark_coins(&self) -> Vec<SparkCoinRecord> {
        self.store.unspent_spark_coins()
    }

    /// Scans a single transaction and updates the wallet store.
    pub fn scan_transaction(
        &mut self,
        tx: &Transaction,
        height: Option<u32>,
        cover_set_id: u64,
    ) -> Result<ScanReport, WalletError> {
        scan_transaction_view(
            tx,
            height,
            cover_set_id,
            self.keyring.spark_params(),
            self.keyring.spark_full_view_key(),
            self.keyring.spark_incoming_view_key(),
            &mut self.store,
        )
    }

    /// Scans an entire block at `height` and updates the wallet store.
    pub fn scan_block(
        &mut self,
        block: &Block,
        height: u32,
        cover_set_id: u64,
    ) -> Result<ScanReport, WalletError> {
        scan_block_view(
            block,
            height,
            cover_set_id,
            self.keyring.spark_params(),
            self.keyring.spark_full_view_key(),
            self.keyring.spark_incoming_view_key(),
            &mut self.store,
        )
    }

    /// Rewinds watch-only wallet state back to `height` after a chain reorganization.
    pub fn revert_to_height(&mut self, height: u32) -> Result<ReorgReport, WalletError> {
        self.store.revert_to_height(height)
    }

    /// Removes all unconfirmed (mempool) outputs and restores any inputs spent only in mempool.
    pub fn clear_unconfirmed(&mut self) -> Result<ReorgReport, WalletError> {
        self.store.clear_unconfirmed()
    }
}

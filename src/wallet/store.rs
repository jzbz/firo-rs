//! Pluggable wallet state storage (`WalletStore`), in-memory store, and JSON file store.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use crate::hashes::{BlockHash, PubkeyHash, Txid, Uint256};
use crate::primitives::encoding::serialize;
use crate::primitives::{Amount, OutPoint, ScriptBuf, TransparentAddress, TransparentAddressKind};
use crate::spark::{Coin, SparkPoint, SparkScalar};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use getrandom::SysRng;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use rand_core::{Rng, UnwrapErr};
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::wallet::error::WalletError;

/// Number of confirmations required before a coinbase output becomes spendable
/// (`COINBASE_MATURITY = 100` in Firo Core `src/consensus/consensus.h`).
pub const COINBASE_MATURITY: u32 = 100;

/// Maximum wallet file size read from disk by [`JsonFileStore`] and
/// [`EncryptedFileStore`] (256 MiB).
pub const MAX_WALLET_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// A transparent address tracked by the wallet along with its BIP44 derivation indices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedAddress {
    /// Base58Check-encoded transparent address string.
    pub address: String,
    /// 20-byte `Hash160(pubkey)`.
    pub pubkey_hash: PubkeyHash,
    /// `false` for external receiving chain (`0`), `true` for internal change chain (`1`).
    pub change: bool,
    /// BIP44 address index.
    pub index: u32,
}

impl TrackedAddress {
    /// Creates a tracked address entry from a [`TransparentAddress`] and derivation coordinates.
    pub fn new(addr: &TransparentAddress, change: bool, index: u32) -> Self {
        let pubkey_hash = match addr.kind() {
            TransparentAddressKind::P2pkh(h) | TransparentAddressKind::Exchange(h) => h,
            TransparentAddressKind::P2sh(h) => PubkeyHash::from_bytes(*h.as_bytes()),
        };
        Self {
            address: addr.to_string(),
            pubkey_hash,
            change,
            index,
        }
    }
}

/// A transparent UTXO tracked by the wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparentUtxo {
    /// Transaction outpoint (`txid:vout`).
    pub outpoint: OutPoint,
    /// Output value.
    pub value: Amount,
    /// Locking script (`scriptPubKey` raw bytes).
    pub script_pubkey_bytes: Vec<u8>,
    /// Block height where this UTXO was confirmed (`None` if unconfirmed/mempool).
    pub height: Option<u32>,
    /// Whether this UTXO has been consumed by a known spending transaction.
    pub spent: bool,
    /// Block height where this UTXO was spent (`None` if unspent or spent in mempool).
    #[serde(default)]
    pub spent_height: Option<u32>,
    /// Whether this UTXO originated from a coinbase transaction (subject to [`COINBASE_MATURITY`]).
    #[serde(default)]
    pub is_coinbase: bool,
    /// BIP44 `(change, index)` derivation path if owned by this wallet's HD tree.
    pub derivation: Option<(bool, u32)>,
}

impl TransparentUtxo {
    /// Returns the parsed [`ScriptBuf`] for this UTXO.
    pub fn script_pubkey(&self) -> ScriptBuf {
        ScriptBuf::from_bytes(self.script_pubkey_bytes.clone())
    }

    /// Returns `true` if this UTXO is spendable at `synced_height`.
    ///
    /// Non-coinbase UTXOs are always mature; coinbase UTXOs require at least
    /// [`COINBASE_MATURITY`] (`100`) confirmations (`synced_height >= height + 99`,
    /// matching Firo Core's `nSpendHeight - nHeight >= COINBASE_MATURITY`).
    #[inline]
    pub const fn is_mature(&self, synced_height: u32) -> bool {
        if !self.is_coinbase {
            return true;
        }
        match self.height {
            Some(h) => synced_height >= h && synced_height - h >= COINBASE_MATURITY - 1,
            None => false,
        }
    }
}

/// A recovered Spark coin owned by the wallet.
///
/// Redacts `k_bytes` and `serial_bytes` in [`fmt::Debug`] and zeroizes both on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparkCoinRecord {
    /// Serialized Spark [`Coin`] wire bytes.
    pub coin_bytes: Vec<u8>,
    /// Unique coin hash (`SHA256d(coin_bytes)`).
    pub coin_hash: Uint256,
    /// Transaction ID that created this coin.
    pub txid: Txid,
    /// Output index (`vout`) within `txid`.
    pub vout: u32,
    /// Anonymity cover-set group ID containing this coin.
    pub cover_set_id: u64,
    /// Confirmation block height (`None` if unconfirmed).
    pub height: Option<u32>,
    /// Diversifier index `i` identifying the receiving Spark address.
    pub diversifier: u64,
    /// Recovered coin value in satoshis.
    pub value: u64,
    /// Recovered blinding scalar `k` (32 bytes big-endian).
    pub k_bytes: [u8; 32],
    /// Decrypted UTF-8 memo string.
    pub memo: String,
    /// Recovered serial scalar `s` (32 bytes big-endian).
    pub serial_bytes: [u8; 32],
    /// Recovered 34-byte linking tag `T` (used to detect spends on-chain).
    pub tag_bytes: Vec<u8>,
    /// Whether this coin's linking tag has been seen in a Spark spend transaction.
    pub spent: bool,
    /// Block height where this coin was spent (`None` if unspent or spent in mempool).
    #[serde(default)]
    pub spent_height: Option<u32>,
}

impl Drop for SparkCoinRecord {
    fn drop(&mut self) {
        self.k_bytes.zeroize();
        self.serial_bytes.zeroize();
        self.memo.zeroize();
    }
}

impl fmt::Debug for SparkCoinRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SparkCoinRecord")
            .field("coin_hash", &self.coin_hash)
            .field("txid", &self.txid)
            .field("vout", &self.vout)
            .field("cover_set_id", &self.cover_set_id)
            .field("height", &self.height)
            .field("diversifier", &self.diversifier)
            .field("value", &self.value)
            .field("k_bytes", &"[REDACTED]")
            .field("serial_bytes", &"[REDACTED]")
            .field("spent", &self.spent)
            .field("spent_height", &self.spent_height)
            .finish_non_exhaustive()
    }
}

impl SparkCoinRecord {
    /// Deserializes the stored Spark [`Coin`] using `memo_bytes`, rejecting trailing bytes.
    pub fn decode_coin(&self, memo_bytes: usize) -> Result<Coin, WalletError> {
        let mut slice = self.coin_bytes.as_slice();
        let coin = Coin::decode_with_memo_bytes(&mut slice, memo_bytes)?;
        if !slice.is_empty() {
            return Err(WalletError::Encode(
                crate::primitives::EncodeError::TrailingBytes(slice.len()),
            ));
        }
        Ok(coin)
    }

    /// Reconstructs the coin's blinding scalar `k`.
    pub fn k_scalar(&self) -> Result<SparkScalar, WalletError> {
        Ok(SparkScalar::from_bytes(&self.k_bytes)?)
    }

    /// Reconstructs the coin's serial scalar `s`.
    pub fn serial_scalar(&self) -> Result<SparkScalar, WalletError> {
        Ok(SparkScalar::from_bytes(&self.serial_bytes)?)
    }

    /// Reconstructs the coin's linking tag point `T`.
    pub fn tag_point(&self) -> Result<SparkPoint, WalletError> {
        if self.tag_bytes.len() != crate::spark::GROUP_ELEMENT_LEN {
            return Err(WalletError::Storage(
                "invalid stored Spark tag length".to_string(),
            ));
        }
        let mut arr = [0u8; crate::spark::GROUP_ELEMENT_LEN];
        arr.copy_from_slice(&self.tag_bytes);
        Ok(SparkPoint::from_bytes(&arr)?)
    }
}

/// Compact base64 serialization for [`CoverSetSnapshot::coin_bytes`] with backwards-compatible
/// deserialization of legacy JSON integer arrays.
mod cover_set_coins_serde {
    use alloc::string::String;
    use alloc::vec::Vec;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::ser::SerializeSeq;
    use serde::{Deserialize, Deserializer, Serializer};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum CoinBytesRepr {
        Base64(String),
        LegacyBytes(Vec<u8>),
    }

    pub fn serialize<S>(coins: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(coins.len()))?;
        for raw in coins {
            seq.serialize_element(&STANDARD.encode(raw))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let items = Vec::<CoinBytesRepr>::deserialize(deserializer)?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            match item {
                CoinBytesRepr::Base64(s) => {
                    let bytes = STANDARD.decode(&s).map_err(serde::de::Error::custom)?;
                    out.push(bytes);
                }
                CoinBytesRepr::LegacyBytes(bytes) => out.push(bytes),
            }
        }
        Ok(out)
    }
}

/// Snapshot of a Spark anonymity cover set needed to prove membership during a Spark spend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverSetSnapshot {
    /// Cover-set group identifier.
    pub cover_set_id: u64,
    /// Block hash anchoring this cover set snapshot.
    pub block_hash: BlockHash,
    /// Canonical 32-byte cover-set state hash (`setHash`).
    pub set_hash: [u8; 32],
    /// Ordered serialized [`Coin`] payloads belonging to this cover set.
    #[serde(with = "cover_set_coins_serde")]
    pub coin_bytes: Vec<Vec<u8>>,
}

impl CoverSetSnapshot {
    /// Constructs a cover-set snapshot from decoded [`Coin`] values.
    pub fn from_coins(
        cover_set_id: u64,
        block_hash: BlockHash,
        set_hash: [u8; 32],
        coins: &[Coin],
    ) -> Self {
        Self {
            cover_set_id,
            block_hash,
            set_hash,
            coin_bytes: coins.iter().map(serialize).collect(),
        }
    }

    /// Decodes all coins in this cover-set snapshot, rejecting trailing bytes.
    pub fn decode_coins(&self, memo_bytes: usize) -> Result<Vec<Coin>, WalletError> {
        let mut out = Vec::with_capacity(self.coin_bytes.len());
        for raw in &self.coin_bytes {
            let mut slice = raw.as_slice();
            let coin = Coin::decode_with_memo_bytes(&mut slice, memo_bytes)?;
            if !slice.is_empty() {
                return Err(WalletError::Encode(
                    crate::primitives::EncodeError::TrailingBytes(slice.len()),
                ));
            }
            out.push(coin);
        }
        Ok(out)
    }
}

/// Serializable wallet state snapshot used by [`MemoryStore`] and [`JsonFileStore`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WalletSnapshot {
    /// Last scanned block height.
    pub synced_height: u32,
    /// Next unused external transparent address index.
    pub next_external_index: u32,
    /// Next unused internal change transparent address index.
    pub next_internal_index: u32,
    /// Next unused Spark diversifier index (starts at `1`; `0` is default address).
    pub next_spark_diversifier: u64,
    /// Tracked transparent addresses keyed by `Hash160` hex.
    pub addresses: BTreeMap<String, TrackedAddress>,
    /// Transparent UTXOs keyed by `"<txid>:<vout>"`.
    pub utxos: BTreeMap<String, TransparentUtxo>,
    /// Recovered Spark coins keyed by `coin_hash` hex.
    pub spark_coins: BTreeMap<String, SparkCoinRecord>,
    /// Known Spark cover-set snapshots keyed by `cover_set_id`.
    pub cover_sets: BTreeMap<u64, CoverSetSnapshot>,
}

impl WalletSnapshot {
    /// Validates internal key/field consistency, BIP32 non-hardened index bounds, and
    /// monetary bounds of a deserialized snapshot.
    pub fn validate(&self) -> Result<(), WalletError> {
        let hardened = crate::crypto::bip32::HARDENED_BIT;
        if self.next_external_index > hardened || self.next_internal_index > hardened {
            return Err(WalletError::Storage(
                "wallet snapshot next transparent index exceeds BIP32 non-hardened bound"
                    .to_string(),
            ));
        }
        for (key, addr) in &self.addresses {
            if *key != addr.pubkey_hash.to_string() {
                return Err(WalletError::Storage(
                    "wallet snapshot address key does not match pubkey_hash".to_string(),
                ));
            }
            if addr.index >= hardened {
                return Err(WalletError::Storage(
                    "wallet snapshot tracked address has hardened BIP44 index".to_string(),
                ));
            }
        }
        for (key, utxo) in &self.utxos {
            if *key != outpoint_key(&utxo.outpoint) {
                return Err(WalletError::Storage(
                    "wallet snapshot UTXO key does not match outpoint".to_string(),
                ));
            }
            if !utxo.value.in_money_range() {
                return Err(WalletError::Storage(
                    "wallet snapshot UTXO value exceeds MAX_MONEY".to_string(),
                ));
            }
            if let Some((_, idx)) = utxo.derivation
                && idx >= hardened
            {
                return Err(WalletError::Storage(
                    "wallet snapshot UTXO derivation has hardened BIP44 index".to_string(),
                ));
            }
            if !utxo.spent && utxo.spent_height.is_some() {
                return Err(WalletError::Storage(
                    "wallet snapshot unspent UTXO has spent_height".to_string(),
                ));
            }
            if let (Some(h), Some(sh)) = (utxo.height, utxo.spent_height)
                && sh < h
            {
                return Err(WalletError::Storage(
                    "wallet snapshot UTXO spent_height precedes confirmation height".to_string(),
                ));
            }
        }
        for (key, coin) in &self.spark_coins {
            if *key != coin.coin_hash.to_string() {
                return Err(WalletError::Storage(
                    "wallet snapshot Spark coin key does not match coin_hash".to_string(),
                ));
            }
            if !Amount::from_sat(coin.value).in_money_range() {
                return Err(WalletError::Storage(
                    "wallet snapshot Spark coin value exceeds MAX_MONEY".to_string(),
                ));
            }
            if !coin.tag_bytes.is_empty() && coin.tag_bytes.len() != crate::spark::GROUP_ELEMENT_LEN
            {
                return Err(WalletError::Storage(
                    "wallet snapshot Spark coin has invalid tag_bytes length".to_string(),
                ));
            }
            if !coin.spent && coin.spent_height.is_some() {
                return Err(WalletError::Storage(
                    "wallet snapshot unspent Spark coin has spent_height".to_string(),
                ));
            }
            if let (Some(h), Some(sh)) = (coin.height, coin.spent_height)
                && sh < h
            {
                return Err(WalletError::Storage(
                    "wallet snapshot Spark coin spent_height precedes confirmation height"
                        .to_string(),
                ));
            }
        }
        for (&id, snapshot) in &self.cover_sets {
            if id != snapshot.cover_set_id {
                return Err(WalletError::Storage(
                    "wallet snapshot cover_set key does not match cover_set_id".to_string(),
                ));
            }
        }
        Ok(())
    }
}

fn outpoint_key(op: &OutPoint) -> String {
    format!("{}:{}", op.txid, op.vout)
}

/// Fixed-capacity stack buffer for formatting map lookup keys without heap allocation.
struct StackKey<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackKey<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).expect("StackKey only receives UTF-8")
    }
}

impl<const N: usize> fmt::Write for StackKey<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > N {
            return Err(fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

fn pkh_stack_key(pkh: &PubkeyHash) -> StackKey<40> {
    use fmt::Write as _;
    let mut key = StackKey::new();
    let _ = write!(&mut key, "{pkh}");
    key
}

fn uint256_stack_key(hash: &Uint256) -> StackKey<64> {
    use fmt::Write as _;
    let mut key = StackKey::new();
    let _ = write!(&mut key, "{hash}");
    key
}

fn outpoint_stack_key(op: &OutPoint) -> StackKey<80> {
    use fmt::Write as _;
    let mut key = StackKey::new();
    let _ = write!(&mut key, "{}:{}", op.txid, op.vout);
    key
}

const fn earliest_confirmed_height(existing: Option<u32>, incoming: Option<u32>) -> Option<u32> {
    match (existing, incoming) {
        (Some(old), Some(new)) => {
            if old < new {
                Some(old)
            } else {
                Some(new)
            }
        }
        (Some(old), None) => Some(old),
        (None, new) => new,
    }
}

/// Summary of wallet state changes produced by [`WalletStore::revert_to_height`]
/// and [`WalletStore::clear_unconfirmed`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReorgReport {
    /// Transparent UTXOs created above the target height (or unconfirmed in mempool)
    /// that were removed.
    pub transparent_removed: usize,
    /// Transparent UTXOs spent above the target height (or in mempool) that were
    /// restored to unspent.
    pub transparent_restored: usize,
    /// Spark coins created above the target height (or unconfirmed in mempool)
    /// that were removed.
    pub spark_removed: usize,
    /// Spark coins spent above the target height (or in mempool) that were
    /// restored to unspent.
    pub spark_restored: usize,
}

impl ReorgReport {
    /// Returns `true` if no UTXOs or Spark coins were removed or restored.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.transparent_removed == 0
            && self.transparent_restored == 0
            && self.spark_removed == 0
            && self.spark_restored == 0
    }
}

/// Pluggable storage backend for [`crate::wallet::Wallet`].
pub trait WalletStore {
    /// Returns the highest scanned block height.
    fn synced_height(&self) -> u32;
    /// Updates the highest scanned block height.
    fn set_synced_height(&mut self, height: u32) -> Result<(), WalletError>;

    /// Allocates and returns the next transparent address index for external (`false`) or
    /// internal (`true`) derivation.
    fn next_transparent_index(&mut self, change: bool) -> Result<u32, WalletError>;
    /// Allocates and returns the next Spark diversifier index (skipping `0` and `0x270F`).
    fn next_spark_diversifier(&mut self) -> Result<u64, WalletError>;

    /// Registers a derived transparent address for UTXO scanning.
    fn register_address(&mut self, addr: TrackedAddress) -> Result<(), WalletError>;
    /// Looks up a tracked transparent address by its 20-byte `PubkeyHash`.
    fn find_address_by_pkh(&self, pkh: &PubkeyHash) -> Option<TrackedAddress>;
    /// Lists all tracked transparent addresses.
    fn all_addresses(&self) -> Vec<TrackedAddress>;

    /// Inserts or updates a transparent UTXO.
    fn upsert_utxo(&mut self, utxo: TransparentUtxo) -> Result<(), WalletError>;
    /// Marks a transparent UTXO as spent at `spent_height` if tracked by the wallet; returns
    /// `true` if found.
    fn mark_utxo_spent(
        &mut self,
        outpoint: &OutPoint,
        spent_height: Option<u32>,
    ) -> Result<bool, WalletError>;
    /// Returns all currently unspent transparent UTXOs.
    fn unspent_utxos(&self) -> Vec<TransparentUtxo>;
    /// Returns total spendable (mature at `synced_height`) unspent transparent balance.
    fn transparent_balance(&self, synced_height: u32) -> Amount {
        let sat: u64 = self
            .unspent_utxos()
            .iter()
            .filter(|u| u.is_mature(synced_height))
            .map(|u| u.value.to_sat())
            .fold(0u64, u64::saturating_add);
        Amount::from_sat(sat)
    }
    /// Returns total immature unspent coinbase transparent balance at `synced_height`.
    fn immature_transparent_balance(&self, synced_height: u32) -> Amount {
        let sat: u64 = self
            .unspent_utxos()
            .iter()
            .filter(|u| !u.is_mature(synced_height))
            .map(|u| u.value.to_sat())
            .fold(0u64, u64::saturating_add);
        Amount::from_sat(sat)
    }
    /// Returns all transparent UTXOs (spent and unspent).
    fn all_utxos(&self) -> Vec<TransparentUtxo>;
    /// Looks up a single tracked transparent UTXO by outpoint.
    fn get_utxo(&self, outpoint: &OutPoint) -> Option<TransparentUtxo> {
        self.all_utxos()
            .into_iter()
            .find(|u| u.outpoint == *outpoint)
    }

    /// Inserts or updates a recovered Spark coin.
    fn upsert_spark_coin(&mut self, coin: SparkCoinRecord) -> Result<(), WalletError>;
    /// Marks any tracked Spark coin matching the 34-byte linking tag `tag_bytes` as spent at
    /// `spent_height`; returns `true` if a tracked coin was marked spent.
    fn mark_spark_tag_spent(
        &mut self,
        tag_bytes: &[u8],
        spent_height: Option<u32>,
    ) -> Result<bool, WalletError>;
    /// Returns all currently unspent Spark coins.
    fn unspent_spark_coins(&self) -> Vec<SparkCoinRecord>;
    /// Returns total unspent Spark balance.
    fn spark_balance(&self) -> Amount {
        let sat: u64 = self
            .unspent_spark_coins()
            .iter()
            .map(|c| c.value)
            .fold(0u64, u64::saturating_add);
        Amount::from_sat(sat)
    }
    /// Returns all tracked Spark coins (spent and unspent).
    fn all_spark_coins(&self) -> Vec<SparkCoinRecord>;
    /// Returns `true` if a Spark coin with `coin_hash` is already tracked by the store.
    fn has_spark_coin(&self, coin_hash: &Uint256) -> bool {
        self.all_spark_coins()
            .iter()
            .any(|c| c.coin_hash == *coin_hash)
    }
    /// Returns the number of currently unspent Spark coins matching `tag_bytes`.
    fn unspent_spark_tag_count(&self, tag_bytes: &[u8]) -> usize {
        if tag_bytes.is_empty() {
            return 0;
        }
        self.unspent_spark_coins()
            .iter()
            .filter(|c| c.tag_bytes == tag_bytes)
            .count()
    }

    /// Rewinds wallet state back to `height` on a chain reorganization:
    /// removes confirmed outputs created above `height` and unconfirmed outputs,
    /// restores inputs spent above `height` or in mempool back to unspent, and
    /// rewinds `synced_height` to `min(synced_height, height)`.
    fn revert_to_height(&mut self, height: u32) -> Result<ReorgReport, WalletError>;

    /// Removes all unconfirmed (`height: None`) outputs and restores all unconfirmed
    /// (`spent_height: None`) spends back to unspent.
    fn clear_unconfirmed(&mut self) -> Result<ReorgReport, WalletError>;

    /// Stores or replaces a cover-set snapshot for `snapshot.cover_set_id`.
    fn put_cover_set(&mut self, snapshot: CoverSetSnapshot) -> Result<(), WalletError>;
    /// Retrieves a stored cover-set snapshot by group ID.
    fn get_cover_set(&self, cover_set_id: u64) -> Option<CoverSetSnapshot>;

    /// Begins a batched write transaction on file-backed stores so multiple mutations
    /// flush once atomically at [`Self::commit_batch`].
    fn begin_batch(&mut self) {}
    /// Commits the outermost batch, flushing pending changes atomically to disk.
    fn commit_batch(&mut self) -> Result<(), WalletError> {
        Ok(())
    }
    /// Aborts the current batch, rolling back uncommitted mutations on file-backed stores.
    fn abort_batch(&mut self) {}

    /// Executes `f` inside a store batch, flushing once on success or rolling back on error.
    fn batch<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, WalletError>,
    ) -> Result<T, WalletError>
    where
        Self: Sized,
    {
        self.begin_batch();
        match f(self) {
            Ok(val) => {
                self.commit_batch()?;
                Ok(val)
            }
            Err(err) => {
                self.abort_batch();
                Err(err)
            }
        }
    }
}

#[derive(Clone)]
enum UndoEntry {
    SyncedHeight(u32),
    NextExternalIndex(u32),
    NextInternalIndex(u32),
    NextSparkDiversifier(u64),
    Address {
        key: String,
        prev: Option<TrackedAddress>,
    },
    Utxo {
        key: String,
        prev: Option<TransparentUtxo>,
    },
    SparkCoin {
        key: String,
        prev: Option<SparkCoinRecord>,
    },
    CoverSet {
        id: u64,
        prev: Option<CoverSetSnapshot>,
    },
}

/// In-memory [`WalletStore`] backed by [`WalletSnapshot`].
#[derive(Clone, Default)]
pub struct MemoryStore {
    snapshot: WalletSnapshot,
    /// Secondary index from non-empty Spark linking tag bytes to `spark_coins` map keys.
    tag_index: HashMap<Vec<u8>, Vec<String>>,
    /// Undo log entries recorded while at least one batch scope is active.
    undo_log: Vec<UndoEntry>,
    /// Start indices into `undo_log` for active nested `begin_batch` scopes.
    batch_marks: Vec<usize>,
}

impl fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryStore")
            .field("synced_height", &self.snapshot.synced_height)
            .field("addresses", &self.snapshot.addresses.len())
            .field("utxos", &self.snapshot.utxos.len())
            .field("spark_coins", &self.snapshot.spark_coins.len())
            .field("cover_sets", &self.snapshot.cover_sets.len())
            .field("tag_index", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl MemoryStore {
    /// Creates an empty in-memory wallet store.
    pub fn new() -> Self {
        Self {
            snapshot: WalletSnapshot {
                next_spark_diversifier: 1,
                ..WalletSnapshot::default()
            },
            tag_index: HashMap::new(),
            undo_log: Vec::new(),
            batch_marks: Vec::new(),
        }
    }

    /// Creates a store initialized from an existing [`WalletSnapshot`].
    pub fn from_snapshot(snapshot: WalletSnapshot) -> Self {
        let mut tag_index: HashMap<Vec<u8>, Vec<String>> = HashMap::new();
        for (key, coin) in &snapshot.spark_coins {
            if !coin.tag_bytes.is_empty() {
                tag_index
                    .entry(coin.tag_bytes.clone())
                    .or_default()
                    .push(key.clone());
            }
        }
        Self {
            snapshot,
            tag_index,
            undo_log: Vec::new(),
            batch_marks: Vec::new(),
        }
    }

    #[inline]
    fn in_batch(&self) -> bool {
        !self.batch_marks.is_empty()
    }

    /// Returns a reference to the underlying [`WalletSnapshot`].
    #[inline]
    pub fn snapshot(&self) -> &WalletSnapshot {
        &self.snapshot
    }

    fn rebuild_tag_index(&mut self) {
        self.tag_index.clear();
        for (key, coin) in &self.snapshot.spark_coins {
            if !coin.tag_bytes.is_empty() {
                self.tag_index
                    .entry(coin.tag_bytes.clone())
                    .or_default()
                    .push(key.clone());
            }
        }
    }

    /// Marks `outpoint` spent and returns `(found, mutated)` so file-backed stores skip
    /// redundant flushes and undo entries when a rescan replays an already-recorded spend.
    fn mark_utxo_spent_tracked(
        &mut self,
        outpoint: &OutPoint,
        spent_height: Option<u32>,
    ) -> (bool, bool) {
        let key = outpoint_stack_key(outpoint);
        let in_batch = self.in_batch();
        if let Some(u) = self.snapshot.utxos.get_mut(key.as_str()) {
            let new_spent_height = earliest_confirmed_height(u.spent_height, spent_height);
            if u.spent && u.spent_height == new_spent_height {
                return (true, false);
            }
            if in_batch {
                self.undo_log.push(UndoEntry::Utxo {
                    key: key.as_str().to_owned(),
                    prev: Some(u.clone()),
                });
            }
            u.spent = true;
            u.spent_height = new_spent_height;
            return (true, true);
        }
        (false, false)
    }

    /// Marks tracked Spark coins for `tag_bytes` spent and returns `(found, mutated)`.
    fn mark_spark_tag_spent_tracked(
        &mut self,
        tag_bytes: &[u8],
        spent_height: Option<u32>,
    ) -> (bool, bool) {
        if tag_bytes.is_empty() {
            return (false, false);
        }
        let Some(keys) = self.tag_index.get(tag_bytes) else {
            return (false, false);
        };
        let in_batch = self.in_batch();
        let mut found = false;
        let mut mutated = false;
        for key in keys {
            if let Some(coin) = self.snapshot.spark_coins.get_mut(key) {
                found = true;
                let new_spent_height = earliest_confirmed_height(coin.spent_height, spent_height);
                if coin.spent && coin.spent_height == new_spent_height {
                    continue;
                }
                if in_batch {
                    self.undo_log.push(UndoEntry::SparkCoin {
                        key: key.clone(),
                        prev: Some(coin.clone()),
                    });
                }
                coin.spent = true;
                coin.spent_height = new_spent_height;
                mutated = true;
            }
        }
        (found, mutated)
    }
}

impl WalletStore for MemoryStore {
    fn synced_height(&self) -> u32 {
        self.snapshot.synced_height
    }

    fn set_synced_height(&mut self, height: u32) -> Result<(), WalletError> {
        if self.in_batch() && self.snapshot.synced_height != height {
            self.undo_log
                .push(UndoEntry::SyncedHeight(self.snapshot.synced_height));
        }
        self.snapshot.synced_height = height;
        Ok(())
    }

    fn next_transparent_index(&mut self, change: bool) -> Result<u32, WalletError> {
        let idx = if change {
            self.snapshot.next_internal_index
        } else {
            self.snapshot.next_external_index
        };
        if idx >= crate::crypto::bip32::HARDENED_BIT {
            return Err(WalletError::Storage(
                "transparent BIP44 index reached hardened boundary".to_string(),
            ));
        }
        let next = idx + 1;
        if self.in_batch() {
            self.undo_log.push(if change {
                UndoEntry::NextInternalIndex(idx)
            } else {
                UndoEntry::NextExternalIndex(idx)
            });
        }
        if change {
            self.snapshot.next_internal_index = next;
        } else {
            self.snapshot.next_external_index = next;
        }
        Ok(idx)
    }

    fn next_spark_diversifier(&mut self) -> Result<u64, WalletError> {
        let prev = self.snapshot.next_spark_diversifier;
        let mut d = if prev == 0 { 1 } else { prev };
        if d == crate::wallet::keys::SPARK_CHANGE_DIVERSIFIER {
            d += 1;
        }
        let next = d
            .checked_add(1)
            .ok_or_else(|| WalletError::Storage("Spark diversifier overflow".to_string()))?;
        if self.in_batch() {
            self.undo_log.push(UndoEntry::NextSparkDiversifier(prev));
        }
        self.snapshot.next_spark_diversifier = next;
        Ok(d)
    }

    fn register_address(&mut self, addr: TrackedAddress) -> Result<(), WalletError> {
        let key = addr.pubkey_hash.to_string();
        let prev = if self.in_batch() {
            let p = self.snapshot.addresses.insert(key.clone(), addr);
            self.undo_log.push(UndoEntry::Address { key, prev: p });
            return Ok(());
        } else {
            self.snapshot.addresses.insert(key, addr)
        };
        let _ = prev;
        Ok(())
    }

    fn find_address_by_pkh(&self, pkh: &PubkeyHash) -> Option<TrackedAddress> {
        let key = pkh_stack_key(pkh);
        self.snapshot.addresses.get(key.as_str()).cloned()
    }

    fn all_addresses(&self) -> Vec<TrackedAddress> {
        self.snapshot.addresses.values().cloned().collect()
    }

    fn upsert_utxo(&mut self, utxo: TransparentUtxo) -> Result<(), WalletError> {
        let key = outpoint_key(&utxo.outpoint);
        // Preserve confirmed height and earliest spent metadata across rescans.
        let mut record = utxo;
        if let Some(existing) = self.snapshot.utxos.get(&key) {
            record.height = earliest_confirmed_height(existing.height, record.height);
            record.is_coinbase |= existing.is_coinbase;
            if existing.spent {
                record.spent = true;
                record.spent_height =
                    earliest_confirmed_height(existing.spent_height, record.spent_height);
            }
        }
        if self.in_batch() {
            let prev = self.snapshot.utxos.insert(key.clone(), record);
            self.undo_log.push(UndoEntry::Utxo { key, prev });
        } else {
            self.snapshot.utxos.insert(key, record);
        }
        Ok(())
    }

    fn mark_utxo_spent(
        &mut self,
        outpoint: &OutPoint,
        spent_height: Option<u32>,
    ) -> Result<bool, WalletError> {
        let (found, _) = self.mark_utxo_spent_tracked(outpoint, spent_height);
        Ok(found)
    }

    fn unspent_utxos(&self) -> Vec<TransparentUtxo> {
        self.snapshot
            .utxos
            .values()
            .filter(|u| !u.spent)
            .cloned()
            .collect()
    }

    fn transparent_balance(&self, synced_height: u32) -> Amount {
        let sat: u64 = self
            .snapshot
            .utxos
            .values()
            .filter(|u| !u.spent && u.is_mature(synced_height))
            .map(|u| u.value.to_sat())
            .fold(0u64, u64::saturating_add);
        Amount::from_sat(sat)
    }

    fn immature_transparent_balance(&self, synced_height: u32) -> Amount {
        let sat: u64 = self
            .snapshot
            .utxos
            .values()
            .filter(|u| !u.spent && !u.is_mature(synced_height))
            .map(|u| u.value.to_sat())
            .fold(0u64, u64::saturating_add);
        Amount::from_sat(sat)
    }

    fn all_utxos(&self) -> Vec<TransparentUtxo> {
        self.snapshot.utxos.values().cloned().collect()
    }

    fn get_utxo(&self, outpoint: &OutPoint) -> Option<TransparentUtxo> {
        let key = outpoint_stack_key(outpoint);
        self.snapshot.utxos.get(key.as_str()).cloned()
    }

    fn upsert_spark_coin(&mut self, coin: SparkCoinRecord) -> Result<(), WalletError> {
        let key = coin.coin_hash.to_string();
        let mut record = coin;
        let mut prev_tag: Option<Vec<u8>> = None;
        if let Some(existing) = self.snapshot.spark_coins.get(&key) {
            if !existing.tag_bytes.is_empty() {
                prev_tag = Some(existing.tag_bytes.clone());
            }
            record.height = earliest_confirmed_height(existing.height, record.height);
            if record.serial_bytes == [0u8; 32] && existing.serial_bytes != [0u8; 32] {
                record.serial_bytes = existing.serial_bytes;
            }
            if record.tag_bytes.is_empty() && !existing.tag_bytes.is_empty() {
                record.tag_bytes.clone_from(&existing.tag_bytes);
            }
            if existing.spent {
                record.spent = true;
                record.spent_height =
                    earliest_confirmed_height(existing.spent_height, record.spent_height);
            }
        }
        if prev_tag.as_deref() != Some(record.tag_bytes.as_slice()) {
            if let Some(old_tag) = prev_tag
                && let Some(keys) = self.tag_index.get_mut(&old_tag)
            {
                keys.retain(|k| k != &key);
                if keys.is_empty() {
                    self.tag_index.remove(&old_tag);
                }
            }
            if !record.tag_bytes.is_empty() {
                let entry = self.tag_index.entry(record.tag_bytes.clone()).or_default();
                if !entry.contains(&key) {
                    entry.push(key.clone());
                }
            }
        }
        if self.in_batch() {
            let prev = self.snapshot.spark_coins.insert(key.clone(), record);
            self.undo_log.push(UndoEntry::SparkCoin { key, prev });
        } else {
            self.snapshot.spark_coins.insert(key, record);
        }
        Ok(())
    }

    fn mark_spark_tag_spent(
        &mut self,
        tag_bytes: &[u8],
        spent_height: Option<u32>,
    ) -> Result<bool, WalletError> {
        let (found, _) = self.mark_spark_tag_spent_tracked(tag_bytes, spent_height);
        Ok(found)
    }

    fn unspent_spark_coins(&self) -> Vec<SparkCoinRecord> {
        self.snapshot
            .spark_coins
            .values()
            .filter(|c| !c.spent)
            .cloned()
            .collect()
    }

    fn spark_balance(&self) -> Amount {
        let sat: u64 = self
            .snapshot
            .spark_coins
            .values()
            .filter(|c| !c.spent)
            .map(|c| c.value)
            .fold(0u64, u64::saturating_add);
        Amount::from_sat(sat)
    }

    fn all_spark_coins(&self) -> Vec<SparkCoinRecord> {
        self.snapshot.spark_coins.values().cloned().collect()
    }

    fn has_spark_coin(&self, coin_hash: &Uint256) -> bool {
        let key = uint256_stack_key(coin_hash);
        self.snapshot.spark_coins.contains_key(key.as_str())
    }

    fn unspent_spark_tag_count(&self, tag_bytes: &[u8]) -> usize {
        if tag_bytes.is_empty() {
            return 0;
        }
        let Some(keys) = self.tag_index.get(tag_bytes) else {
            return 0;
        };
        keys.iter()
            .filter(|k| self.snapshot.spark_coins.get(*k).is_some_and(|c| !c.spent))
            .count()
    }

    fn revert_to_height(&mut self, height: u32) -> Result<ReorgReport, WalletError> {
        let mut report = ReorgReport::default();
        let in_batch = self.in_batch();

        let utxo_remove_keys: Vec<String> = self
            .snapshot
            .utxos
            .iter()
            .filter(|(_, u)| u.height.is_none_or(|h| h > height))
            .map(|(k, _)| k.clone())
            .collect();
        report.transparent_removed = utxo_remove_keys.len();
        for key in utxo_remove_keys {
            if let Some(prev) = self.snapshot.utxos.remove(&key)
                && in_batch
            {
                self.undo_log.push(UndoEntry::Utxo {
                    key,
                    prev: Some(prev),
                });
            }
        }

        for (key, u) in &mut self.snapshot.utxos {
            if u.spent && u.spent_height.is_none_or(|h| h > height) {
                if in_batch {
                    self.undo_log.push(UndoEntry::Utxo {
                        key: key.clone(),
                        prev: Some(u.clone()),
                    });
                }
                u.spent = false;
                u.spent_height = None;
                report.transparent_restored += 1;
            }
        }

        let spark_remove_keys: Vec<String> = self
            .snapshot
            .spark_coins
            .iter()
            .filter(|(_, c)| c.height.is_none_or(|h| h > height))
            .map(|(k, _)| k.clone())
            .collect();
        report.spark_removed = spark_remove_keys.len();
        for key in spark_remove_keys {
            if let Some(prev) = self.snapshot.spark_coins.remove(&key)
                && in_batch
            {
                self.undo_log.push(UndoEntry::SparkCoin {
                    key,
                    prev: Some(prev),
                });
            }
        }
        if report.spark_removed > 0 {
            self.rebuild_tag_index();
        }

        for (key, c) in &mut self.snapshot.spark_coins {
            if c.spent && c.spent_height.is_none_or(|h| h > height) {
                if in_batch {
                    self.undo_log.push(UndoEntry::SparkCoin {
                        key: key.clone(),
                        prev: Some(c.clone()),
                    });
                }
                c.spent = false;
                c.spent_height = None;
                report.spark_restored += 1;
            }
        }

        if self.snapshot.synced_height > height {
            if in_batch {
                self.undo_log
                    .push(UndoEntry::SyncedHeight(self.snapshot.synced_height));
            }
            self.snapshot.synced_height = height;
        }

        // Cached cover sets do not record a block height; invalidate them on reorg so
        // callers refresh against the active chain tip before building new Spark spends.
        if in_batch {
            for (id, prev) in std::mem::take(&mut self.snapshot.cover_sets) {
                self.undo_log.push(UndoEntry::CoverSet {
                    id,
                    prev: Some(prev),
                });
            }
        } else {
            self.snapshot.cover_sets.clear();
        }

        Ok(report)
    }

    fn clear_unconfirmed(&mut self) -> Result<ReorgReport, WalletError> {
        let mut report = ReorgReport::default();
        let in_batch = self.in_batch();

        let utxo_remove_keys: Vec<String> = self
            .snapshot
            .utxos
            .iter()
            .filter(|(_, u)| u.height.is_none())
            .map(|(k, _)| k.clone())
            .collect();
        report.transparent_removed = utxo_remove_keys.len();
        for key in utxo_remove_keys {
            if let Some(prev) = self.snapshot.utxos.remove(&key)
                && in_batch
            {
                self.undo_log.push(UndoEntry::Utxo {
                    key,
                    prev: Some(prev),
                });
            }
        }

        for (key, u) in &mut self.snapshot.utxos {
            if u.spent && u.spent_height.is_none() {
                if in_batch {
                    self.undo_log.push(UndoEntry::Utxo {
                        key: key.clone(),
                        prev: Some(u.clone()),
                    });
                }
                u.spent = false;
                report.transparent_restored += 1;
            }
        }

        let spark_remove_keys: Vec<String> = self
            .snapshot
            .spark_coins
            .iter()
            .filter(|(_, c)| c.height.is_none())
            .map(|(k, _)| k.clone())
            .collect();
        report.spark_removed = spark_remove_keys.len();
        for key in spark_remove_keys {
            if let Some(prev) = self.snapshot.spark_coins.remove(&key)
                && in_batch
            {
                self.undo_log.push(UndoEntry::SparkCoin {
                    key,
                    prev: Some(prev),
                });
            }
        }
        if report.spark_removed > 0 {
            self.rebuild_tag_index();
        }

        for (key, c) in &mut self.snapshot.spark_coins {
            if c.spent && c.spent_height.is_none() {
                if in_batch {
                    self.undo_log.push(UndoEntry::SparkCoin {
                        key: key.clone(),
                        prev: Some(c.clone()),
                    });
                }
                c.spent = false;
                report.spark_restored += 1;
            }
        }

        Ok(report)
    }

    fn put_cover_set(&mut self, snapshot: CoverSetSnapshot) -> Result<(), WalletError> {
        let id = snapshot.cover_set_id;
        let prev = self.snapshot.cover_sets.insert(id, snapshot);
        if self.in_batch() {
            self.undo_log.push(UndoEntry::CoverSet { id, prev });
        }
        Ok(())
    }

    fn get_cover_set(&self, cover_set_id: u64) -> Option<CoverSetSnapshot> {
        self.snapshot.cover_sets.get(&cover_set_id).cloned()
    }

    fn begin_batch(&mut self) {
        self.batch_marks.push(self.undo_log.len());
    }

    fn commit_batch(&mut self) -> Result<(), WalletError> {
        let _ = self.batch_marks.pop();
        if self.batch_marks.is_empty() {
            self.undo_log.clear();
        }
        Ok(())
    }

    fn abort_batch(&mut self) {
        let Some(mark) = self.batch_marks.pop() else {
            return;
        };
        let mut spark_touched = false;
        while self.undo_log.len() > mark {
            match self.undo_log.pop().expect("undo_log len > mark") {
                UndoEntry::SyncedHeight(h) => self.snapshot.synced_height = h,
                UndoEntry::NextExternalIndex(i) => self.snapshot.next_external_index = i,
                UndoEntry::NextInternalIndex(i) => self.snapshot.next_internal_index = i,
                UndoEntry::NextSparkDiversifier(d) => self.snapshot.next_spark_diversifier = d,
                UndoEntry::Address { key, prev } => {
                    if let Some(addr) = prev {
                        self.snapshot.addresses.insert(key, addr);
                    } else {
                        self.snapshot.addresses.remove(&key);
                    }
                }
                UndoEntry::Utxo { key, prev } => {
                    if let Some(utxo) = prev {
                        self.snapshot.utxos.insert(key, utxo);
                    } else {
                        self.snapshot.utxos.remove(&key);
                    }
                }
                UndoEntry::SparkCoin { key, prev } => {
                    spark_touched = true;
                    if let Some(coin) = prev {
                        self.snapshot.spark_coins.insert(key, coin);
                    } else {
                        self.snapshot.spark_coins.remove(&key);
                    }
                }
                UndoEntry::CoverSet { id, prev } => {
                    if let Some(cs) = prev {
                        self.snapshot.cover_sets.insert(id, cs);
                    } else {
                        self.snapshot.cover_sets.remove(&id);
                    }
                }
            }
        }
        if spark_touched {
            self.rebuild_tag_index();
        }
    }
}

/// Reads at most [`MAX_WALLET_FILE_BYTES`] from a regular file at `path`, returning `Ok(None)`
/// only when `path` does not exist (`ErrorKind::NotFound`). Checks `metadata(path)` before
/// `File::open(path)` so FIFOs/device nodes are rejected without blocking inside `open(2)`.
fn read_bounded_file_if_exists(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, WalletError> {
    let pre_meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(WalletError::Storage(format!(
                "failed to stat {}: {e}",
                path.display()
            )));
        }
    };
    if !pre_meta.is_file() {
        return Err(WalletError::Storage(format!(
            "wallet path {} is not a regular file",
            path.display()
        )));
    }
    if pre_meta.len() > MAX_WALLET_FILE_BYTES {
        return Err(WalletError::Storage(format!(
            "wallet file {} exceeds maximum size ({MAX_WALLET_FILE_BYTES} bytes)",
            path.display()
        )));
    }
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(WalletError::Storage(format!(
                "failed to open {}: {e}",
                path.display()
            )));
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| WalletError::Storage(format!("failed to stat {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(WalletError::Storage(format!(
            "wallet path {} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_WALLET_FILE_BYTES {
        return Err(WalletError::Storage(format!(
            "wallet file {} exceeds maximum size ({MAX_WALLET_FILE_BYTES} bytes)",
            path.display()
        )));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity((meta.len() as usize).min(1024 * 1024)));
    file.take(MAX_WALLET_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| WalletError::Storage(format!("failed to read {}: {e}", path.display())))?;
    if bytes.len() as u64 > MAX_WALLET_FILE_BYTES {
        return Err(WalletError::Storage(format!(
            "wallet file {} exceeds maximum size ({MAX_WALLET_FILE_BYTES} bytes)",
            path.display()
        )));
    }
    Ok(Some(bytes))
}

/// Atomically writes `bytes` to `path` using a random-suffixed sibling temp file created
/// with `create_new(true)` (never following symlinks), owner-only `0o600` permissions on Unix
/// (creating missing parent directories with `0o700`), and `sync_all()` before rename.
fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), WalletError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(parent).map_err(|e| {
                WalletError::Storage(format!("failed to create dir {}: {e}", parent.display()))
            })?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                WalletError::Storage(format!("failed to create dir {}: {e}", parent.display()))
            })?;
        }
    }

    let mut rand_bytes = [0u8; 16];
    UnwrapErr(SysRng).fill_bytes(&mut rand_bytes);
    let mut suffix = String::with_capacity(32);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    rand_bytes.zeroize();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("wallet");
    let tmp_path = path.with_file_name(format!(".{file_name}.{suffix}.tmp"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path).map_err(|e| {
        WalletError::Storage(format!("failed to create {}: {e}", tmp_path.display()))
    })?;

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(WalletError::Storage(format!(
            "failed to write {}: {e}",
            tmp_path.display()
        )));
    }
    drop(file);

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(WalletError::Storage(format!(
            "failed to replace {} with {}: {e}",
            path.display(),
            tmp_path.display()
        )));
    }
    #[cfg(unix)]
    {
        let dir_path = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dir = File::open(dir_path).map_err(|e| {
            WalletError::Storage(format!(
                "failed to open parent dir {} for fsync: {e}",
                dir_path.display()
            ))
        })?;
        if let Err(e) = dir.sync_all()
            && !matches!(
                e.kind(),
                std::io::ErrorKind::InvalidInput | std::io::ErrorKind::Unsupported
            )
        {
            return Err(WalletError::Storage(format!(
                "failed to fsync parent dir {}: {e}",
                dir_path.display()
            )));
        }
    }
    Ok(())
}

macro_rules! impl_batched_file_store {
    ($ty:ident) => {
        impl $ty {
            fn mutate_and_flush<T>(
                &mut self,
                f: impl FnOnce(&mut MemoryStore) -> Result<T, WalletError>,
            ) -> Result<T, WalletError> {
                if let Some(dirty) = self.batch_dirty_stack.last_mut() {
                    let res = f(&mut self.inner)?;
                    *dirty = true;
                    return Ok(res);
                }
                self.inner.begin_batch();
                let res = match f(&mut self.inner) {
                    Ok(v) => v,
                    Err(e) => {
                        self.inner.abort_batch();
                        return Err(e);
                    }
                };
                if let Err(e) = self.flush() {
                    self.inner.abort_batch();
                    return Err(e);
                }
                self.inner.commit_batch()?;
                Ok(res)
            }

            fn mutate_and_flush_if_changed<T>(
                &mut self,
                f: impl FnOnce(&mut MemoryStore) -> Result<(T, bool), WalletError>,
            ) -> Result<T, WalletError> {
                if let Some(dirty) = self.batch_dirty_stack.last_mut() {
                    let (val, changed) = f(&mut self.inner)?;
                    if changed {
                        *dirty = true;
                    }
                    return Ok(val);
                }
                self.inner.begin_batch();
                let (val, changed) = match f(&mut self.inner) {
                    Ok(v) => v,
                    Err(e) => {
                        self.inner.abort_batch();
                        return Err(e);
                    }
                };
                if changed && let Err(e) = self.flush() {
                    self.inner.abort_batch();
                    return Err(e);
                }
                self.inner.commit_batch()?;
                Ok(val)
            }
        }

        impl WalletStore for $ty {
            fn synced_height(&self) -> u32 {
                self.inner.synced_height()
            }

            fn set_synced_height(&mut self, height: u32) -> Result<(), WalletError> {
                self.mutate_and_flush(|inner| inner.set_synced_height(height))
            }

            fn next_transparent_index(&mut self, change: bool) -> Result<u32, WalletError> {
                self.mutate_and_flush(|inner| inner.next_transparent_index(change))
            }

            fn next_spark_diversifier(&mut self) -> Result<u64, WalletError> {
                self.mutate_and_flush(WalletStore::next_spark_diversifier)
            }

            fn register_address(&mut self, addr: TrackedAddress) -> Result<(), WalletError> {
                self.mutate_and_flush(|inner| inner.register_address(addr))
            }

            fn find_address_by_pkh(&self, pkh: &PubkeyHash) -> Option<TrackedAddress> {
                self.inner.find_address_by_pkh(pkh)
            }

            fn all_addresses(&self) -> Vec<TrackedAddress> {
                self.inner.all_addresses()
            }

            fn upsert_utxo(&mut self, utxo: TransparentUtxo) -> Result<(), WalletError> {
                self.mutate_and_flush(|inner| inner.upsert_utxo(utxo))
            }

            fn mark_utxo_spent(
                &mut self,
                outpoint: &OutPoint,
                spent_height: Option<u32>,
            ) -> Result<bool, WalletError> {
                self.mutate_and_flush_if_changed(|inner| {
                    Ok(inner.mark_utxo_spent_tracked(outpoint, spent_height))
                })
            }

            fn unspent_utxos(&self) -> Vec<TransparentUtxo> {
                self.inner.unspent_utxos()
            }

            fn transparent_balance(&self, synced_height: u32) -> Amount {
                self.inner.transparent_balance(synced_height)
            }

            fn immature_transparent_balance(&self, synced_height: u32) -> Amount {
                self.inner.immature_transparent_balance(synced_height)
            }

            fn all_utxos(&self) -> Vec<TransparentUtxo> {
                self.inner.all_utxos()
            }

            fn get_utxo(&self, outpoint: &OutPoint) -> Option<TransparentUtxo> {
                self.inner.get_utxo(outpoint)
            }

            fn upsert_spark_coin(&mut self, coin: SparkCoinRecord) -> Result<(), WalletError> {
                self.mutate_and_flush(|inner| inner.upsert_spark_coin(coin))
            }

            fn mark_spark_tag_spent(
                &mut self,
                tag_bytes: &[u8],
                spent_height: Option<u32>,
            ) -> Result<bool, WalletError> {
                self.mutate_and_flush_if_changed(|inner| {
                    Ok(inner.mark_spark_tag_spent_tracked(tag_bytes, spent_height))
                })
            }

            fn unspent_spark_coins(&self) -> Vec<SparkCoinRecord> {
                self.inner.unspent_spark_coins()
            }

            fn spark_balance(&self) -> Amount {
                self.inner.spark_balance()
            }

            fn all_spark_coins(&self) -> Vec<SparkCoinRecord> {
                self.inner.all_spark_coins()
            }

            fn has_spark_coin(&self, coin_hash: &Uint256) -> bool {
                self.inner.has_spark_coin(coin_hash)
            }

            fn unspent_spark_tag_count(&self, tag_bytes: &[u8]) -> usize {
                self.inner.unspent_spark_tag_count(tag_bytes)
            }

            fn revert_to_height(&mut self, height: u32) -> Result<ReorgReport, WalletError> {
                self.mutate_and_flush(|inner| inner.revert_to_height(height))
            }

            fn clear_unconfirmed(&mut self) -> Result<ReorgReport, WalletError> {
                self.mutate_and_flush(WalletStore::clear_unconfirmed)
            }

            fn put_cover_set(&mut self, snapshot: CoverSetSnapshot) -> Result<(), WalletError> {
                self.mutate_and_flush(|inner| inner.put_cover_set(snapshot))
            }

            fn get_cover_set(&self, cover_set_id: u64) -> Option<CoverSetSnapshot> {
                self.inner.get_cover_set(cover_set_id)
            }

            fn begin_batch(&mut self) {
                self.inner.begin_batch();
                self.batch_dirty_stack.push(false);
            }

            fn commit_batch(&mut self) -> Result<(), WalletError> {
                let Some(dirty) = self.batch_dirty_stack.pop() else {
                    return Ok(());
                };
                if let Some(parent_dirty) = self.batch_dirty_stack.last_mut() {
                    *parent_dirty |= dirty;
                    self.inner.commit_batch()
                } else {
                    if dirty && let Err(e) = self.flush() {
                        self.inner.abort_batch();
                        return Err(e);
                    }
                    self.inner.commit_batch()
                }
            }

            fn abort_batch(&mut self) {
                if self.batch_dirty_stack.pop().is_some() {
                    self.inner.abort_batch();
                }
            }
        }
    };
}

/// JSON-file-backed [`WalletStore`] with atomic write-and-rename persistence.
#[derive(Debug)]
pub struct JsonFileStore {
    path: PathBuf,
    inner: MemoryStore,
    batch_dirty_stack: Vec<bool>,
}

impl JsonFileStore {
    /// Opens an existing JSON wallet store at `path`, or initializes a new empty store if the
    /// file does not yet exist.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, WalletError> {
        let path = path.into();
        let inner = if let Some(bytes) = read_bounded_file_if_exists(&path)? {
            let snapshot: WalletSnapshot = serde_json::from_slice(&bytes)
                .map_err(|e| WalletError::Storage(format!("invalid wallet JSON: {e}")))?;
            snapshot.validate()?;
            MemoryStore::from_snapshot(snapshot)
        } else {
            MemoryStore::new()
        };
        Ok(Self {
            path,
            inner,
            batch_dirty_stack: Vec::new(),
        })
    }

    /// Returns the filesystem path of this store.
    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Flushes the current wallet snapshot atomically to disk with private (`0o600`) permissions.
    pub fn flush(&self) -> Result<(), WalletError> {
        let json = Zeroizing::new(
            serde_json::to_vec_pretty(self.inner.snapshot()).map_err(|e| {
                WalletError::Storage(format!("failed to serialize wallet JSON: {e}"))
            })?,
        );
        atomic_write_private(&self.path, &json)
    }
}

impl_batched_file_store!(JsonFileStore);

/// Magic header for [`EncryptedFileStore`] files (`"FIROWAL1"`).
const ENCRYPTED_STORE_MAGIC: &[u8; 8] = b"FIROWAL1";
const ENCRYPTED_STORE_HEADER_LEN: usize = 8 + 4 + 16 + 12;

/// Default PBKDF2-HMAC-SHA512 iteration count for [`EncryptedFileStore`].
pub const DEFAULT_KDF_ITERATIONS: u32 = 210_000;

/// Maximum permitted PBKDF2-HMAC-SHA512 iteration count for [`EncryptedFileStore`]
/// (bounds CPU work on unauthenticated file headers before AEAD verification).
pub const MAX_KDF_ITERATIONS: u32 = 10_000_000;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct DerivedStoreKey([u8; 32]);

/// PBKDF2-HMAC-SHA512 key derivation (RFC 2898) producing a 32-byte AEAD key.
fn pbkdf2_hmac_sha512_32(passphrase: &[u8], salt: &[u8], iterations: u32) -> DerivedStoreKey {
    type HmacSha512 = Hmac<Sha512>;

    let base_mac = <HmacSha512 as HmacKeyInit>::new_from_slice(passphrase)
        .expect("HMAC accepts any key length");
    let mut mac = base_mac.clone();
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u: [u8; 64] = mac.finalize().into_bytes().into();
    let mut t = u;

    for _ in 1..iterations {
        let mut mac = base_mac.clone();
        mac.update(&u);
        u = mac.finalize().into_bytes().into();
        for (tb, ub) in t.iter_mut().zip(u.iter()) {
            *tb ^= *ub;
        }
    }
    drop(base_mac);

    let mut key = [0u8; 32];
    key.copy_from_slice(&t[..32]);
    u.zeroize();
    t.zeroize();
    DerivedStoreKey(key)
}

/// Encrypted-at-rest [`WalletStore`] backed by PBKDF2-HMAC-SHA512 + ChaCha20-Poly1305 AEAD
/// with atomic temp-file-and-rename persistence.
///
/// File format:
/// `b"FIROWAL1" (8B) || kdf_iterations (u32 LE) || salt (16B) || nonce (12B) || ciphertext+tag`.
/// The 40-byte header is bound as AEAD associated data so tampering with KDF parameters,
/// salt, nonce, or ciphertext fails authentication.
pub struct EncryptedFileStore {
    path: PathBuf,
    kdf_iterations: u32,
    salt: [u8; 16],
    key: DerivedStoreKey,
    inner: MemoryStore,
    batch_dirty_stack: Vec<bool>,
}

impl fmt::Debug for EncryptedFileStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedFileStore")
            .field("path", &self.path)
            .field("kdf_iterations", &self.kdf_iterations)
            .finish_non_exhaustive()
    }
}

impl EncryptedFileStore {
    /// Opens an existing encrypted wallet store at `path` using `passphrase`, or creates a new
    /// encrypted store with [`DEFAULT_KDF_ITERATIONS`] if `path` does not yet exist.
    pub fn open(path: impl Into<PathBuf>, passphrase: &[u8]) -> Result<Self, WalletError> {
        Self::open_with_iterations(path, passphrase, DEFAULT_KDF_ITERATIONS)
    }

    /// Opens or creates an encrypted wallet store with an explicit PBKDF2 iteration count
    /// (must be at least `1`). When opening an existing file, the iteration count stored in
    /// the authenticated file header is used.
    pub fn open_with_iterations(
        path: impl Into<PathBuf>,
        passphrase: &[u8],
        iterations: u32,
    ) -> Result<Self, WalletError> {
        if iterations == 0 || iterations > MAX_KDF_ITERATIONS {
            return Err(WalletError::Storage(format!(
                "KDF iterations must be in 1..={MAX_KDF_ITERATIONS}"
            )));
        }
        let path = path.into();
        if let Some(blob) = read_bounded_file_if_exists(&path)? {
            if blob.len() < ENCRYPTED_STORE_HEADER_LEN + 16 {
                return Err(WalletError::Storage(
                    "encrypted wallet file is truncated".to_string(),
                ));
            }
            if &blob[0..8] != ENCRYPTED_STORE_MAGIC {
                return Err(WalletError::Storage(
                    "invalid encrypted wallet file magic".to_string(),
                ));
            }
            let kdf_iterations = u32::from_le_bytes(blob[8..12].try_into().unwrap());
            if kdf_iterations == 0 || kdf_iterations > MAX_KDF_ITERATIONS {
                return Err(WalletError::Storage(format!(
                    "invalid KDF iteration count in wallet header (must be 1..={MAX_KDF_ITERATIONS})"
                )));
            }
            let mut salt = [0u8; 16];
            salt.copy_from_slice(&blob[12..28]);
            let nonce = Nonce::from(<[u8; 12]>::try_from(&blob[28..40]).unwrap());
            let header = &blob[0..ENCRYPTED_STORE_HEADER_LEN];
            let ciphertext = &blob[ENCRYPTED_STORE_HEADER_LEN..];

            let key = pbkdf2_hmac_sha512_32(passphrase, &salt, kdf_iterations);
            let cipher = ChaCha20Poly1305::new(&Key::from(key.0));
            let plaintext = Zeroizing::new(
                cipher
                    .decrypt(
                        &nonce,
                        Payload {
                            msg: ciphertext,
                            aad: header,
                        },
                    )
                    .map_err(|_| {
                        WalletError::Storage(
                            "failed to decrypt wallet store (wrong passphrase or corrupted file)"
                                .to_string(),
                        )
                    })?,
            );

            let snapshot = serde_json::from_slice::<WalletSnapshot>(&plaintext)
                .map_err(|e| WalletError::Storage(format!("invalid decrypted wallet JSON: {e}")))?;
            drop(plaintext);
            snapshot.validate()?;

            Ok(Self {
                path,
                kdf_iterations,
                salt,
                key,
                inner: MemoryStore::from_snapshot(snapshot),
                batch_dirty_stack: Vec::new(),
            })
        } else {
            let mut salt = [0u8; 16];
            UnwrapErr(SysRng).fill_bytes(&mut salt);
            let key = pbkdf2_hmac_sha512_32(passphrase, &salt, iterations);
            Ok(Self {
                path,
                kdf_iterations: iterations,
                salt,
                key,
                inner: MemoryStore::new(),
                batch_dirty_stack: Vec::new(),
            })
        }
    }

    /// Returns the filesystem path of this encrypted store.
    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Encrypts the current wallet snapshot with a fresh random 96-bit nonce and writes it
    /// atomically to disk with private (`0o600`) permissions.
    pub fn flush(&self) -> Result<(), WalletError> {
        let plaintext =
            Zeroizing::new(serde_json::to_vec(self.inner.snapshot()).map_err(|e| {
                WalletError::Storage(format!("failed to serialize wallet JSON: {e}"))
            })?);

        let mut nonce_bytes = [0u8; 12];
        UnwrapErr(SysRng).fill_bytes(&mut nonce_bytes);

        let mut header = [0u8; ENCRYPTED_STORE_HEADER_LEN];
        header[0..8].copy_from_slice(ENCRYPTED_STORE_MAGIC);
        header[8..12].copy_from_slice(&self.kdf_iterations.to_le_bytes());
        header[12..28].copy_from_slice(&self.salt);
        header[28..40].copy_from_slice(&nonce_bytes);

        let cipher = ChaCha20Poly1305::new(&Key::from(self.key.0));
        let nonce = Nonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &plaintext,
                    aad: &header,
                },
            )
            .map_err(|_| WalletError::Storage("failed to encrypt wallet store".to_string()))?;
        drop(plaintext);

        let mut out = Vec::with_capacity(ENCRYPTED_STORE_HEADER_LEN + ciphertext.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ciphertext);

        atomic_write_private(&self.path, &out)
    }
}

impl_batched_file_store!(EncryptedFileStore);

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample_utxo(height: Option<u32>) -> TransparentUtxo {
        TransparentUtxo {
            outpoint: OutPoint::new(Txid::from_bytes([0x11; 32]), 0),
            value: Amount::from_sat(50_000),
            script_pubkey_bytes: vec![0x76, 0xa9],
            height,
            spent: false,
            spent_height: None,
            is_coinbase: false,
            derivation: Some((false, 0)),
        }
    }

    fn sample_spark_coin(height: Option<u32>) -> SparkCoinRecord {
        SparkCoinRecord {
            coin_bytes: vec![0x01, 0x02],
            coin_hash: Uint256::from_bytes([0x22; 32]),
            txid: Txid::from_bytes([0x33; 32]),
            vout: 0,
            cover_set_id: 1,
            height,
            diversifier: 1,
            value: 100_000,
            k_bytes: [0x44; 32],
            memo: String::new(),
            serial_bytes: [0x55; 32],
            tag_bytes: vec![0x02; 34],
            spent: false,
            spent_height: None,
        }
    }

    #[test]
    fn rescan_preserves_confirmed_heights_and_reorg_invalidates_cover_sets() {
        let mut store = MemoryStore::new();

        // Confirm UTXO at height 100, then rescan from mempool (height: None).
        let utxo = sample_utxo(Some(100));
        let op = utxo.outpoint;
        store.upsert_utxo(utxo).unwrap();
        store.upsert_utxo(sample_utxo(None)).unwrap();
        assert_eq!(store.all_utxos()[0].height, Some(100));

        // Spend at height 100, then see conflicting/replayed spend at height 102.
        assert!(store.mark_utxo_spent(&op, Some(100)).unwrap());
        assert!(store.mark_utxo_spent(&op, Some(102)).unwrap());
        assert_eq!(store.all_utxos()[0].spent_height, Some(100));

        // Spark coin: confirm at height 100, rescan from incoming-only/mempool view.
        let coin = sample_spark_coin(Some(100));
        let tag = coin.tag_bytes.clone();
        store.upsert_spark_coin(coin).unwrap();
        let mut partial = sample_spark_coin(None);
        partial.serial_bytes = [0u8; 32];
        partial.tag_bytes = Vec::new();
        store.upsert_spark_coin(partial).unwrap();
        let stored_coin = &store.all_spark_coins()[0];
        assert_eq!(stored_coin.height, Some(100));
        assert_eq!(stored_coin.serial_bytes, [0x55; 32]);
        assert_eq!(stored_coin.tag_bytes, tag);

        // Spend Spark coin at 100, replay at 102.
        assert!(store.mark_spark_tag_spent(&tag, Some(100)).unwrap());
        assert!(store.mark_spark_tag_spent(&tag, Some(102)).unwrap());
        assert_eq!(store.all_spark_coins()[0].spent_height, Some(100));

        // Cache a cover set snapshot.
        store
            .put_cover_set(CoverSetSnapshot {
                cover_set_id: 1,
                block_hash: BlockHash::from_bytes([0xaa; 32]),
                set_hash: [0xbb; 32],
                coin_bytes: vec![],
            })
            .unwrap();
        assert!(store.get_cover_set(1).is_some());

        // Revert to 101: neither height-100 spend should be falsely un-spent,
        // and stale cover sets must be cleared.
        let report = store.revert_to_height(101).unwrap();
        assert_eq!(report.transparent_restored, 0);
        assert_eq!(report.spark_restored, 0);
        assert!(store.all_utxos()[0].spent);
        assert!(store.all_spark_coins()[0].spent);
        assert!(store.get_cover_set(1).is_none());

        // Revert to 99: height-100 outputs should be removed (not stuck as None).
        let report_99 = store.revert_to_height(99).unwrap();
        assert_eq!(report_99.transparent_removed, 1);
        assert_eq!(report_99.spark_removed, 1);
    }

    #[test]
    fn diversifier_overflow_is_checked_and_empty_tag_does_not_spend_incoming_coins() {
        let mut store = MemoryStore::from_snapshot(WalletSnapshot {
            next_spark_diversifier: u64::MAX,
            ..WalletSnapshot::default()
        });
        assert!(store.next_spark_diversifier().is_err());

        // Incoming-only watch wallet stores coins with empty tag_bytes.
        let mut incoming_coin = sample_spark_coin(Some(10));
        incoming_coin.tag_bytes = Vec::new();
        store.upsert_spark_coin(incoming_coin).unwrap();

        assert!(!store.mark_spark_tag_spent(&[], Some(11)).unwrap());
        assert!(!store.all_spark_coins()[0].spent);
    }

    #[test]
    fn spark_tag_index_tracks_snapshot_upsert_and_reorg_removal() {
        let coin = sample_spark_coin(Some(20));
        let tag = coin.tag_bytes.clone();
        let mut store = MemoryStore::new();
        store.upsert_spark_coin(coin).unwrap();

        // Reloading from snapshot populates the secondary index.
        let mut reloaded = MemoryStore::from_snapshot(store.snapshot().clone());
        assert!(reloaded.mark_spark_tag_spent(&tag, Some(25)).unwrap());
        assert!(reloaded.all_spark_coins()[0].spent);

        // Removing the coin via reorg clears the index entry too.
        let rep = reloaded.revert_to_height(19).unwrap();
        assert_eq!(rep.spark_removed, 1);
        assert!(!reloaded.mark_spark_tag_spent(&tag, Some(30)).unwrap());
    }

    #[test]
    fn encrypted_file_store_header_bound_as_aad_with_same_key() {
        let dir = std::env::temp_dir().join(format!(
            "firo-rs-wallet-aad-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("wallet.enc");
        let passphrase = b"aad-isolation-passphrase";

        let mut store = EncryptedFileStore::open_with_iterations(&path, passphrase, 4).unwrap();
        store.set_synced_height(42).unwrap();

        let blob = std::fs::read(&path).unwrap();
        let header = &blob[0..ENCRYPTED_STORE_HEADER_LEN];
        let kdf_iterations = u32::from_le_bytes(header[8..12].try_into().unwrap());
        let salt = &header[12..28];
        let nonce = Nonce::from(<[u8; 12]>::try_from(&header[28..40]).unwrap());
        let ciphertext = &blob[ENCRYPTED_STORE_HEADER_LEN..];

        // Derive the exact same key from the untampered header and verify decryption succeeds.
        let key = pbkdf2_hmac_sha512_32(passphrase, salt, kdf_iterations);
        let cipher = ChaCha20Poly1305::new(&Key::from(key.0));
        assert!(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ciphertext,
                        aad: header,
                    },
                )
                .is_ok()
        );

        // Mutating any header byte in AAD alone (with the exact same key, nonce, and ciphertext)
        // must fail ChaCha20-Poly1305 authentication.
        for &offset in &[0usize, 8, 12, 28] {
            let mut bad_aad = header.to_vec();
            bad_aad[offset] ^= 0x01;
            assert!(
                cipher
                    .decrypt(
                        &nonce,
                        Payload {
                            msg: ciphertext,
                            aad: &bad_aad,
                        },
                    )
                    .is_err(),
                "mutating AAD byte {offset} should fail AEAD authentication"
            );
        }

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn memory_store_batch_rollback_nested_clear_unconfirmed_and_redacted_debug() {
        let mut store = MemoryStore::new();
        store.set_synced_height(10).unwrap();
        let coin = sample_spark_coin(Some(10));
        let tag = coin.tag_bytes.clone();
        store.upsert_spark_coin(coin).unwrap();

        // Debug redacts tag_index bytes.
        let dbg = format!("{store:?}");
        assert!(dbg.contains("[REDACTED]"));

        // Failed MemoryStore batch rolls back mutations and tag_index cleanly.
        let res: Result<(), WalletError> = store.batch(|s| {
            s.set_synced_height(99)?;
            s.mark_spark_tag_spent(&tag, Some(99))?;
            Err(WalletError::Storage("boom".to_string()))
        });
        assert!(res.is_err());
        assert_eq!(store.synced_height(), 10);
        assert!(!store.all_spark_coins()[0].spent);

        // Nested batch abort rolls back only inner scope while preserving outer scope.
        store
            .batch(|s| {
                s.set_synced_height(20)?;
                let inner: Result<(), WalletError> = s.batch(|s2| {
                    s2.set_synced_height(30)?;
                    Err(WalletError::Storage("inner boom".to_string()))
                });
                assert!(inner.is_err());
                assert_eq!(s.synced_height(), 20);
                Ok(())
            })
            .unwrap();
        assert_eq!(store.synced_height(), 20);

        // Unconfirmed UTXO & mempool spend are cleared by clear_unconfirmed() and revert_to_height().
        let mut unconf = sample_utxo(None);
        unconf.outpoint = OutPoint::new(Txid::from_bytes([0xaa; 32]), 0);
        store.upsert_utxo(unconf).unwrap();
        assert!(store.mark_spark_tag_spent(&tag, None).unwrap());
        let cleared = store.clear_unconfirmed().unwrap();
        assert_eq!(cleared.transparent_removed, 1);
        assert_eq!(cleared.spark_restored, 1);
        assert!(!store.all_spark_coins()[0].spent);

        // Batch rollback restores cover_sets, UTXOs, Spark coins, tag_index, and balances
        // after revert_to_height and clear_unconfirmed.
        let cs = CoverSetSnapshot {
            cover_set_id: 7,
            set_hash: [0x33; 32],
            block_hash: BlockHash::from_bytes([0x44; 32]),
            coin_bytes: vec![vec![1, 2, 3, 4]],
        };
        store.put_cover_set(cs.clone()).unwrap();
        let confirmed_utxo = sample_utxo(Some(15));
        store.upsert_utxo(confirmed_utxo).unwrap();
        let before_json = serde_json::to_value(store.snapshot()).unwrap();
        let before_tbal = store.transparent_balance(120);
        let before_sbal = store.spark_balance();
        assert_eq!(before_tbal, Amount::from_sat(50_000));
        assert_eq!(before_sbal, Amount::from_sat(100_000));

        let reorg_abort: Result<(), WalletError> = store.batch(|s| {
            let _ = s.revert_to_height(5)?;
            assert!(s.get_cover_set(7).is_none());
            assert_eq!(s.transparent_balance(120), Amount::ZERO);
            assert_eq!(s.spark_balance(), Amount::ZERO);
            Err(WalletError::Storage("rollback reorg".to_string()))
        });
        assert!(reorg_abort.is_err());
        assert_eq!(serde_json::to_value(store.snapshot()).unwrap(), before_json);
        assert_eq!(store.get_cover_set(7), Some(cs));
        assert_eq!(store.unspent_spark_tag_count(&tag), 1);
        assert_eq!(store.transparent_balance(120), before_tbal);
        assert_eq!(store.spark_balance(), before_sbal);
    }
}

//! Strongly-typed JSON-RPC request and response models for `firod`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::hashes::BlockHash;
use serde::{Deserialize, Serialize};

/// Response from `getblockchaininfo`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockchainInfo {
    /// Network name (`"main"`, `"test"`, `"dev"`, `"regtest"`).
    pub chain: String,
    /// Validated block count.
    pub blocks: u64,
    /// Validated header count.
    pub headers: u64,
    /// Hash of the current chain tip.
    pub bestblockhash: BlockHash,
    /// Current mining difficulty.
    pub difficulty: f64,
    /// Median time past of the tip block.
    #[serde(default)]
    pub mediantime: u64,
    /// Estimated sync progress in `[0.0, 1.0]`.
    #[serde(default)]
    pub verificationprogress: f64,
    /// Whether `firod` is currently in Initial Block Download.
    #[serde(default)]
    pub initialblockdownload: bool,
    /// Total cumulative work (hex string).
    #[serde(default)]
    pub chainwork: String,
    /// On-disk size of block and undo files in bytes.
    #[serde(default)]
    pub size_on_disk: u64,
    /// Whether block pruning is enabled.
    #[serde(default)]
    pub pruned: bool,
}

/// Verbose response from `getblockheader <hash> true`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockHeaderInfo {
    /// Block hash.
    pub hash: BlockHash,
    /// Confirmation count (`-1` if not on the active chain).
    pub confirmations: i64,
    /// Block height.
    pub height: u64,
    /// Numeric block version.
    pub version: i32,
    /// Hex-encoded block version.
    #[serde(default, rename = "versionHex")]
    pub version_hex: String,
    /// Transaction Merkle root (reversed hex).
    pub merkleroot: String,
    /// Block timestamp (Unix seconds).
    pub time: u64,
    /// Median time past (Unix seconds).
    #[serde(default)]
    pub mediantime: u64,
    /// Block nonce (32-bit legacy/MTP `nonce` or 64-bit ProgPoW `nonce64`).
    #[serde(default, alias = "nonce64")]
    pub nonce: u64,
    /// Optional ProgPoW 32-byte mix hash hex.
    #[serde(default, alias = "progpowMixHash")]
    pub mix_hash: Option<String>,
    /// Optional MTP header version (`versionMTP`).
    #[serde(default, rename = "versionMTP")]
    pub version_mtp: Option<i32>,
    /// Optional MTP hash value hex (`mtpHashValue`).
    #[serde(default, rename = "mtpHashValue")]
    pub mtp_hash_value: Option<String>,
    /// Compact difficulty target hex (`nBits`).
    pub bits: String,
    /// Mining difficulty.
    pub difficulty: f64,
    /// Cumulative chain work (hex).
    #[serde(default)]
    pub chainwork: String,
    /// Previous block hash (absent for genesis).
    #[serde(default)]
    pub previousblockhash: Option<BlockHash>,
    /// Next block hash on the active chain (absent for tip).
    #[serde(default)]
    pub nextblockhash: Option<BlockHash>,
    /// Whether this block is locked by a ChainLock (`CLSIG`).
    #[serde(default)]
    pub chainlock: Option<bool>,
}

/// Response from `getmempoolinfo`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MempoolInfo {
    /// Number of transactions currently in the mempool.
    pub size: u64,
    /// Sum of serialized transaction sizes in bytes.
    pub bytes: u64,
    /// Total memory usage for the mempool in bytes.
    pub usage: u64,
    /// Configured maximum mempool memory in bytes.
    #[serde(default)]
    pub maxmempool: u64,
    /// Minimum fee rate (FIRO/kB) for mempool acceptance.
    #[serde(default)]
    pub mempoolminfee: f64,
}

/// Response from `getmininginfo`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MiningInfo {
    /// Current block height.
    pub blocks: u64,
    /// Last assembled block size.
    #[serde(default)]
    pub currentblocksize: u64,
    /// Last assembled block transaction count.
    #[serde(default)]
    pub currentblocktx: u64,
    /// Current mining difficulty.
    pub difficulty: f64,
    /// Warnings / error banner string.
    #[serde(default)]
    pub errors: String,
    /// Estimated network hash rate (hashes/sec).
    #[serde(default)]
    pub networkhashps: f64,
    /// Number of transactions in the mempool.
    #[serde(default)]
    pub pooledtx: u64,
    /// Active chain name.
    pub chain: String,
}

/// Response from `getnetworkinfo`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkInfo {
    /// Client numeric version.
    pub version: u64,
    /// Client user-agent string.
    pub subversion: String,
    /// P2P protocol version.
    pub protocolversion: i32,
    /// Local advertised services bitmask (hex string).
    #[serde(default)]
    pub localservices: String,
    /// Whether the node relays transactions.
    #[serde(default)]
    pub localrelay: bool,
    /// Peer-adjusted time offset in seconds.
    #[serde(default)]
    pub timeoffset: i64,
    /// Whether networking is active.
    #[serde(default)]
    pub networkactive: bool,
    /// Number of active peer connections.
    pub connections: u64,
    /// Minimum relay fee rate in FIRO/kB.
    #[serde(default)]
    pub relayfee: f64,
}

/// Peer entry returned by `getpeerinfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    /// Internal peer identifier.
    pub id: u64,
    /// Remote IP:port string.
    pub addr: String,
    /// Services offered by peer (hex string).
    #[serde(default)]
    pub services: String,
    /// Whether peer accepts relayed transactions.
    #[serde(default)]
    pub relaytxes: bool,
    /// Timestamp of last send.
    #[serde(default)]
    pub lastsend: u64,
    /// Timestamp of last receive.
    #[serde(default)]
    pub lastrecv: u64,
    /// Total bytes sent.
    #[serde(default)]
    pub bytessent: u64,
    /// Total bytes received.
    #[serde(default)]
    pub bytesrecv: u64,
    /// Connection establishment timestamp.
    #[serde(default)]
    pub conntime: u64,
    /// Peer protocol version.
    #[serde(default)]
    pub version: i32,
    /// Peer user-agent string.
    #[serde(default)]
    pub subver: String,
    /// Whether the connection is inbound.
    #[serde(default)]
    pub inbound: bool,
    /// Starting block height reported by peer.
    #[serde(default)]
    pub startingheight: i64,
    /// Highest header height synced with peer.
    #[serde(default)]
    pub synced_headers: i64,
    /// Highest block height synced with peer.
    #[serde(default)]
    pub synced_blocks: i64,
}

/// ScriptPubKey metadata embedded inside `gettxout`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOutScriptPubKey {
    /// Disassembled script ASM.
    #[serde(default)]
    pub asm: String,
    /// Raw script hex.
    pub hex: String,
    /// Script classification (`"pubkeyhash"`, `"scripthash"`, etc.).
    #[serde(default, rename = "type")]
    pub script_type: String,
    /// Decoded transparent addresses, if applicable.
    #[serde(default)]
    pub addresses: Vec<String>,
}

/// Response from `gettxout`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TxOutInfo {
    /// Best block hash at the time of the lookup.
    pub bestblock: BlockHash,
    /// Confirmation count (`0` if unconfirmed in mempool).
    pub confirmations: u64,
    /// Output value in FIRO.
    pub value: f64,
    /// Output script metadata.
    #[serde(rename = "scriptPubKey")]
    pub script_pub_key: TxOutScriptPubKey,
    /// Whether this output originates from a coinbase transaction.
    pub coinbase: bool,
}

/// Response from `getsparkbalance` and `getsparkaddressbalance` (amounts in satoshis).
///
/// Accepts both `getsparkbalance` keys (`"availableBalance"`, etc.) and
/// `getsparkaddressbalance`'s `firod v0.14.18.2` keys with trailing `": "`
/// (`"availableBalance: "`, `"unconfirmedBalance: "`, `"fullBalance: "`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparkBalance {
    /// Confirmed, spendable Spark balance in satoshis.
    #[serde(rename = "availableBalance", alias = "availableBalance: ")]
    pub available_balance: u64,
    /// Unconfirmed Spark balance in satoshis.
    #[serde(rename = "unconfirmedBalance", alias = "unconfirmedBalance: ")]
    pub unconfirmed_balance: u64,
    /// Total (confirmed + unconfirmed) Spark balance in satoshis.
    #[serde(rename = "fullBalance", alias = "fullBalance: ")]
    pub full_balance: u64,
}

/// Response from `getsparknamedata`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparkNameData {
    /// Spark address bound to the name (empty if unregistered or expired).
    #[serde(default)]
    pub address: String,
    /// Block height until which the Spark Name remains valid.
    #[serde(default, rename = "validUntil")]
    pub valid_until: u64,
    /// Optional additional metadata string registered with the name.
    #[serde(default, rename = "additionalInfo")]
    pub additional_info: String,
}

/// Single entry returned by `getsparknames` in `firod v0.14.18.2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparkNameEntry {
    /// Registered Spark name.
    pub name: String,
    /// Spark address bound to `name`.
    pub address: String,
    /// Block height until which the Spark Name remains valid.
    #[serde(default, rename = "validUntil")]
    pub valid_until: u64,
    /// Optional additional metadata string registered with the name.
    #[serde(default, rename = "additionalInfo")]
    pub additional_info: String,
}

/// Recipient object accepted by `spendspark`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SparkSpendRecipient {
    /// Destination Spark or transparent address.
    pub address: String,
    /// Amount in FIRO (floating-point decimal as expected by `firod` RPC).
    pub amount: f64,
    /// Optional Spark encrypted memo string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
    /// Whether to deduct the transaction fee from this recipient's amount
    /// (serialized as `firod`'s mandatory `"subtractFee"` field, defaulting to `false`).
    #[serde(
        rename = "subtractFee",
        alias = "subtractFeeFromAmount",
        skip_serializing_if = "Option::is_none"
    )]
    pub subtract_fee_from_amount: Option<bool>,
}

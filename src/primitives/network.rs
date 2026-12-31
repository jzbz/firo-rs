//! Firo network identifiers and consensus chain parameters.
//!
//! All constants are derived directly from `src/chainparams.cpp`,
//! `src/chainparamsbase.cpp`, `src/firo_params.h`, and `src/libspark/util.h`
//! in `firoorg/firo`.

use core::fmt;
use core::str::FromStr;

use crate::hashes::{BlockHash, MerkleRoot};

/// Genesis block timestamp (`ZC_GENESIS_BLOCK_TIME`, shared across all Firo networks).
pub const GENESIS_BLOCK_TIME: u32 = 1_414_776_286;

/// BIP44 coin type registered for Firo (SLIP-0044: 136).
pub const BIP44_COIN_TYPE: u32 = 136;

/// Spark Bech32m human-readable prefix leading character (`'s'`).
pub const SPARK_ADDRESS_PREFIX_CHAR: char = 's';

/// Firo blockchain network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum Network {
    /// Firo mainnet (`"main"`).
    Mainnet,
    /// Firo public testnet (`"test"`).
    Testnet,
    /// Firo devnet (`"dev"`).
    Devnet,
    /// Local regression test network (`"regtest"`).
    Regtest,
}

impl Network {
    /// All four Firo networks.
    pub const ALL: [Self; 4] = [Self::Mainnet, Self::Testnet, Self::Devnet, Self::Regtest];

    /// Returns the static consensus and encoding parameters for this network.
    #[inline]
    pub const fn params(self) -> &'static ChainParams {
        match self {
            Self::Mainnet => &MAINNET_PARAMS,
            Self::Testnet => &TESTNET_PARAMS,
            Self::Devnet => &DEVNET_PARAMS,
            Self::Regtest => &REGTEST_PARAMS,
        }
    }

    /// Returns Firo Core's `strNetworkID` (`"main"`, `"test"`, `"dev"`, `"regtest"`).
    #[inline]
    pub const fn network_id(self) -> &'static str {
        self.params().network_id
    }

    /// 4-byte P2P message framing magic (`pchMessageStart`).
    #[inline]
    pub const fn magic(self) -> [u8; 4] {
        self.params().magic
    }

    /// Default P2P listening TCP port.
    #[inline]
    pub const fn default_p2p_port(self) -> u16 {
        self.params().default_p2p_port
    }

    /// Default JSON-RPC TCP port.
    #[inline]
    pub const fn default_rpc_port(self) -> u16 {
        self.params().default_rpc_port
    }

    /// Official DNS seed hostnames for initial P2P peer discovery.
    #[inline]
    pub const fn dns_seeds(self) -> &'static [&'static str] {
        self.params().dns_seeds
    }

    /// Base58Check prefix byte for P2PKH transparent addresses.
    #[inline]
    pub const fn p2pkh_prefix(self) -> u8 {
        self.params().p2pkh_prefix
    }

    /// Base58Check prefix byte for P2SH transparent addresses.
    #[inline]
    pub const fn p2sh_prefix(self) -> u8 {
        self.params().p2sh_prefix
    }

    /// 3-byte Base58Check prefix for Exchange (`EXX`/`EXT`/`EXD`/`EXR`) addresses.
    #[inline]
    pub const fn exchange_prefix(self) -> [u8; 3] {
        self.params().exchange_prefix
    }

    /// Base58Check prefix byte for WIF private keys.
    #[inline]
    pub const fn wif_prefix(self) -> u8 {
        self.params().wif_prefix
    }

    /// 4-byte BIP32 extended public key version bytes.
    #[inline]
    pub const fn xpub_prefix(self) -> [u8; 4] {
        self.params().xpub_prefix
    }

    /// 4-byte BIP32 extended private key version bytes.
    #[inline]
    pub const fn xprv_prefix(self) -> [u8; 4] {
        self.params().xprv_prefix
    }

    /// Spark Bech32m network identifier byte (`b'm'`, `b't'`, `b'd'`, `b'r'`).
    #[inline]
    pub const fn spark_network_byte(self) -> u8 {
        self.params().spark_network_byte
    }

    /// Spark Bech32m human-readable part (`"sm"`, `"st"`, `"sd"`, `"sr"`).
    #[inline]
    pub const fn spark_hrp(self) -> &'static str {
        self.params().spark_hrp
    }

    /// Maximum allowed proof-of-work target boundary (`consensus.powLimit`) in
    /// big-endian byte order (matching `compact_bits_to_boundary`).
    #[inline]
    pub const fn pow_limit(self) -> [u8; 32] {
        self.params().pow_limit
    }

    /// Returns `true` if a block header with timestamp `time` uses the MTP
    /// header layout on this network (and has not yet switched to FiroPoW).
    #[inline]
    pub const fn is_mtp_time(self, time: u32) -> bool {
        let p = self.params();
        time > GENESIS_BLOCK_TIME && time >= p.mtp_switch_time && !self.is_progpow_time(time)
    }

    /// Returns `true` if a block header with timestamp `time` uses the
    /// FiroPoW (ProgPoW) header layout on this network.
    #[inline]
    pub const fn is_progpow_time(self, time: u32) -> bool {
        let p = self.params();
        time > GENESIS_BLOCK_TIME && time >= p.progpow_switch_time
    }

    /// First block height enforcing single-input Chaum V1 Spark spends
    /// (`nSparkSingleInputStartBlock` in `firod`).
    #[inline]
    pub const fn spark_single_input_start_block(self) -> u32 {
        match self {
            Self::Mainnet => 1_355_970,
            Self::Testnet => 210_700,
            Self::Devnet => 3_600,
            Self::Regtest => 500,
        }
    }

    /// First block height activating Spark Names v2 transfers (`nSparkNamesV2StartBlock`).
    #[inline]
    pub const fn spark_names_v2_start_block(self) -> u32 {
        match self {
            Self::Mainnet => 1_205_100,
            Self::Testnet => 189_800,
            Self::Devnet => 3_900,
            Self::Regtest => 2_500,
        }
    }

    /// First block height activating Spark Names v2.1 (15-year max validity, `OP_SPARKNAMEID` fee
    /// outputs, and `inputsHash` transfer commitment; `nSparkNamesV21StartBlock`).
    #[inline]
    pub const fn spark_names_v21_start_block(self) -> u32 {
        match self {
            Self::Mainnet => 1_329_000,
            Self::Testnet => 200_000,
            Self::Devnet => 4_100,
            Self::Regtest => 2_700,
        }
    }

    /// Consensus Stage-3 Community Fund P2PKH address receiving Spark Name V2.1 registration
    /// and renewal fees (`stage3CommunityFundAddress` in `src/chainparams.cpp`).
    #[inline]
    pub const fn community_fund_address(self) -> &'static str {
        match self {
            Self::Mainnet => "aFA2TbqG9cnhhzX5Yny2pBJRK5EaEqLCH7",
            Self::Testnet => "TCkC4uoErEyCB4MK3d6ouyJELoXnuyqe9L",
            Self::Devnet => "TgoL9nh8vDTz7UB5WkBbknBksBdUaD9qbT",
            Self::Regtest => "TJmPzeJF4DECrBwUftc265U7rTPxKmpa4F",
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.network_id())
    }
}

/// Error returned when parsing a [`Network`] from a string fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseNetworkError;

impl fmt::Display for ParseNetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unknown Firo network (expected main/mainnet, test/testnet, dev/devnet, or regtest)"
        )
    }
}

impl core::error::Error for ParseNetworkError {}

impl FromStr for Network {
    type Err = ParseNetworkError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.eq_ignore_ascii_case("main") || s.eq_ignore_ascii_case("mainnet") {
            Ok(Self::Mainnet)
        } else if s.eq_ignore_ascii_case("test")
            || s.eq_ignore_ascii_case("testnet")
            || s.eq_ignore_ascii_case("testnet3")
        {
            Ok(Self::Testnet)
        } else if s.eq_ignore_ascii_case("dev") || s.eq_ignore_ascii_case("devnet") {
            Ok(Self::Devnet)
        } else if s.eq_ignore_ascii_case("regtest") {
            Ok(Self::Regtest)
        } else {
            Err(ParseNetworkError)
        }
    }
}

/// Static network and consensus parameters for a Firo network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainParams {
    /// Network variant.
    pub network: Network,
    /// Firo Core network ID string (`"main"`, `"test"`, `"dev"`, `"regtest"`).
    pub network_id: &'static str,
    /// 4-byte P2P network magic (`pchMessageStart`).
    pub magic: [u8; 4],
    /// Default P2P port.
    pub default_p2p_port: u16,
    /// Default JSON-RPC port.
    pub default_rpc_port: u16,
    /// Official DNS seed hostnames (`vSeeds` in `src/chainparams.cpp`).
    pub dns_seeds: &'static [&'static str],
    /// Base58Check P2PKH prefix byte.
    pub p2pkh_prefix: u8,
    /// Base58Check P2SH prefix byte.
    pub p2sh_prefix: u8,
    /// 3-byte Base58Check Exchange address prefix (`EXX`/`EXT`/`EXD`/`EXR`).
    pub exchange_prefix: [u8; 3],
    /// Base58Check WIF private key prefix byte.
    pub wif_prefix: u8,
    /// BIP32 extended public key prefix bytes.
    pub xpub_prefix: [u8; 4],
    /// BIP32 extended private key prefix bytes.
    pub xprv_prefix: [u8; 4],
    /// Spark Bech32m network byte (`b'm'`, `b't'`, `b'd'`, `b'r'`).
    pub spark_network_byte: u8,
    /// Spark Bech32m HRP (`"sm"`, `"st"`, `"sd"`, `"sr"`).
    pub spark_hrp: &'static str,
    /// Timestamp when MTP block headers activate (`nMTPSwitchTime`).
    pub mtp_switch_time: u32,
    /// First block height using MTP (`nMTPStartBlock`).
    pub mtp_start_block: u32,
    /// Timestamp when FiroPoW / ProgPoW headers activate (`nPPSwitchTime`).
    pub progpow_switch_time: u32,
    /// First block height using FiroPoW (`nPPBlockNumber`).
    pub progpow_start_block: u32,
    /// Maximum FiroPoW epoch before clamping memory growth (`nMaxPPEpoch`).
    pub max_pp_epoch: u32,
    /// Terminal FiroPoW epoch used once `epoch > max_pp_epoch` (`nTerminalPPEpoch`).
    pub terminal_pp_epoch: u32,
    /// First block height activating Spark (`nSparkStartBlock`).
    pub spark_start_block: u32,
    /// First block height activating Spark Names (`nSparkNamesStartBlock`).
    pub spark_names_start_block: u32,
    /// First block height activating Spark Chaum v2 (`TRANSACTION_SPARK_V2`).
    pub spark_chaum_v2_start_block: u32,
    /// Genesis block `nVersion`.
    pub genesis_version: i32,
    /// Genesis block `nTime`.
    pub genesis_time: u32,
    /// Genesis block `nBits`.
    pub genesis_bits: u32,
    /// Genesis block `nNonce`.
    pub genesis_nonce: u32,
    /// 4-byte `extraNonce` pushed into the genesis coinbase `scriptSig`.
    pub genesis_extra_nonce: [u8; 4],
    /// Expected genesis block hash (`hashGenesisBlock`) in internal little-endian bytes.
    pub genesis_hash: BlockHash,
    /// Expected genesis merkle root (`hashMerkleRoot`) in internal little-endian bytes.
    pub genesis_merkle_root: MerkleRoot,
    /// Maximum allowed proof-of-work target (`consensus.powLimit`) in big-endian bytes.
    pub pow_limit: [u8; 32],
}

/// Standard Firo `powLimit` (`00ff...ff` big-endian) for Mainnet, Testnet, and Devnet.
const POW_LIMIT_STANDARD: [u8; 32] = {
    let mut b = [0xffu8; 32];
    b[0] = 0x00;
    b
};

/// Regtest `powLimit` (`7fff...ff` big-endian).
const POW_LIMIT_REGTEST: [u8; 32] = {
    let mut b = [0xffu8; 32];
    b[0] = 0x7f;
    b
};

/// Converts a 64-character big-endian hex string into a 32-byte little-endian array at compile time.
const fn hex_be_to_le_32(hex: &[u8; 64]) -> [u8; 32] {
    const fn nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("invalid hex nibble"),
        }
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let hi = nibble(hex[i * 2]);
        let lo = nibble(hex[i * 2 + 1]);
        out[31 - i] = (hi << 4) | lo;
        i += 1;
    }
    out
}

/// Mainnet consensus parameters.
pub const MAINNET_PARAMS: ChainParams = ChainParams {
    network: Network::Mainnet,
    network_id: "main",
    magic: [0xe3, 0xd9, 0xfe, 0xf1],
    default_p2p_port: 8168,
    default_rpc_port: 8888,
    dns_seeds: &[
        "amsterdam.firo.org",
        "australia.firo.org",
        "chicago.firo.org",
        "london.firo.org",
        "frankfurt.firo.org",
        "newjersey.firo.org",
        "sanfrancisco.firo.org",
        "tokyo.firo.org",
        "singapore.firo.org",
    ],
    p2pkh_prefix: 82,
    p2sh_prefix: 7,
    exchange_prefix: [0x01, 0xb9, 0xbb],
    wif_prefix: 210,
    xpub_prefix: [0x04, 0x88, 0xb2, 0x1e],
    xprv_prefix: [0x04, 0x88, 0xad, 0xe4],
    spark_network_byte: b'm',
    spark_hrp: "sm",
    mtp_switch_time: 1_544_443_200,
    mtp_start_block: 117_564,
    progpow_switch_time: 1_635_228_000,
    progpow_start_block: 419_264,
    max_pp_epoch: 926,
    terminal_pp_epoch: 650,
    spark_start_block: 819_300,
    spark_names_start_block: 1_104_500,
    spark_chaum_v2_start_block: 1_371_000,
    genesis_version: 2,
    genesis_time: GENESIS_BLOCK_TIME,
    genesis_bits: 0x1e0f_fff0,
    genesis_nonce: 142_392,
    genesis_extra_nonce: [0x82, 0x3f, 0x00, 0x00],
    genesis_hash: BlockHash::from_bytes(hex_be_to_le_32(
        b"4381deb85b1b2c9843c222944b616d997516dcbd6a964e1eaf0def0830695233",
    )),
    genesis_merkle_root: MerkleRoot::from_bytes(hex_be_to_le_32(
        b"365d2aa75d061370c9aefdabac3985716b1e3b4bb7c4af4ed54f25e5aaa42783",
    )),
    pow_limit: POW_LIMIT_STANDARD,
};

/// Testnet consensus parameters.
pub const TESTNET_PARAMS: ChainParams = ChainParams {
    network: Network::Testnet,
    network_id: "test",
    magic: [0xcf, 0xfc, 0xbe, 0xea],
    default_p2p_port: 18168,
    default_rpc_port: 18888,
    dns_seeds: &["evo1.firo.org", "evo2.firo.org"],
    p2pkh_prefix: 65,
    p2sh_prefix: 178,
    exchange_prefix: [0x01, 0xb9, 0xb1],
    wif_prefix: 185,
    xpub_prefix: [0x04, 0x35, 0x87, 0xcf],
    xprv_prefix: [0x04, 0x35, 0x83, 0x94],
    spark_network_byte: b't',
    spark_hrp: "st",
    mtp_switch_time: 1_539_172_800,
    mtp_start_block: 1,
    progpow_switch_time: 1_630_069_200,
    progpow_start_block: 37_305,
    max_pp_epoch: 145,
    terminal_pp_epoch: 100,
    spark_start_block: 107_000,
    spark_names_start_block: 174_000,
    spark_chaum_v2_start_block: 210_800,
    genesis_version: 2,
    genesis_time: GENESIS_BLOCK_TIME,
    genesis_bits: 0x1e0f_fff0,
    genesis_nonce: 3_577_337,
    genesis_extra_nonce: [0x09, 0x00, 0x00, 0x00],
    genesis_hash: BlockHash::from_bytes(hex_be_to_le_32(
        b"aa22adcc12becaf436027ffe62a8fb21b234c58c23865291e5dc52cf53f64fca",
    )),
    genesis_merkle_root: MerkleRoot::from_bytes(hex_be_to_le_32(
        b"f70dba2d976778b985de7b5503ede884988d78fbb998d6969e4f676b40b9a741",
    )),
    pow_limit: POW_LIMIT_STANDARD,
};

/// Devnet consensus parameters.
pub const DEVNET_PARAMS: ChainParams = ChainParams {
    network: Network::Devnet,
    network_id: "dev",
    magic: [0xcf, 0xfc, 0xbe, 0xeb],
    default_p2p_port: 38168,
    default_rpc_port: 38888,
    dns_seeds: &["devnet1.firo.org", "devnet2.firo.org"],
    p2pkh_prefix: 66,
    p2sh_prefix: 179,
    exchange_prefix: [0x01, 0xb9, 0x8e],
    wif_prefix: 186,
    xpub_prefix: [0x04, 0x35, 0x87, 0xd0],
    xprv_prefix: [0x04, 0x35, 0x83, 0x95],
    spark_network_byte: b'd',
    spark_hrp: "sd",
    mtp_switch_time: 0,
    mtp_start_block: 1,
    progpow_switch_time: 1_631_261_566,
    progpow_start_block: 1,
    max_pp_epoch: 2,
    terminal_pp_epoch: 1,
    spark_start_block: 1_500,
    spark_names_start_block: 3_500,
    spark_chaum_v2_start_block: 3_700,
    genesis_version: 2,
    genesis_time: GENESIS_BLOCK_TIME,
    genesis_bits: 0x1e0f_fff0,
    genesis_nonce: 440_914,
    genesis_extra_nonce: [0x1a, 0x00, 0x00, 0x00],
    genesis_hash: BlockHash::from_bytes(hex_be_to_le_32(
        b"c4c408cfedb0a03a259d4b3046425a0ac9582f4a33960d6a34d1555538621961",
    )),
    genesis_merkle_root: MerkleRoot::from_bytes(hex_be_to_le_32(
        b"b84e4b6a3743eb4f24ed7e4b88355d7d5fc0aba0cbe8f04e96556ad35c52c873",
    )),
    pow_limit: POW_LIMIT_STANDARD,
};

/// Regtest consensus parameters.
pub const REGTEST_PARAMS: ChainParams = ChainParams {
    network: Network::Regtest,
    network_id: "regtest",
    magic: [0xfa, 0xbf, 0xb5, 0xda],
    default_p2p_port: 18444,
    default_rpc_port: 28888,
    dns_seeds: &[],
    p2pkh_prefix: 65,
    p2sh_prefix: 178,
    exchange_prefix: [0x01, 0xb9, 0xac],
    wif_prefix: 239,
    xpub_prefix: [0x04, 0x35, 0x87, 0xcf],
    xprv_prefix: [0x04, 0x35, 0x83, 0x94],
    spark_network_byte: b'r',
    spark_hrp: "sr",
    mtp_switch_time: i32::MAX as u32,
    mtp_start_block: 0,
    progpow_switch_time: i32::MAX as u32,
    progpow_start_block: i32::MAX as u32,
    max_pp_epoch: 2,
    terminal_pp_epoch: 1,
    spark_start_block: 100,
    spark_names_start_block: 2_000,
    spark_chaum_v2_start_block: 700,
    genesis_version: 1,
    genesis_time: GENESIS_BLOCK_TIME,
    genesis_bits: 0x207f_ffff,
    genesis_nonce: 414_098_459,
    genesis_extra_nonce: [0x08, 0x00, 0x00, 0x00],
    // Derived from CreateGenesisBlock(ZC_GENESIS_BLOCK_TIME, 414098459, 0x207fffff, 1, 0, {0x08,0,0,0})
    genesis_hash: BlockHash::from_bytes(hex_be_to_le_32(
        b"a42b98f04cc2916e8adfb5d9db8a2227c4629bc205748ed2f33180b636ee885b",
    )),
    genesis_merkle_root: MerkleRoot::from_bytes(hex_be_to_le_32(
        b"25b361d60bc7a66b311e72389bf5d9add911c735102bcb6425f63aceeff5b7b8",
    )),
    pow_limit: POW_LIMIT_REGTEST,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_roundtrip() {
        for net in Network::ALL {
            assert_eq!(net.network_id().parse::<Network>(), Ok(net));
        }
        assert_eq!("mainnet".parse::<Network>(), Ok(Network::Mainnet));
        assert_eq!("testnet3".parse::<Network>(), Ok(Network::Testnet));
        assert!("unknown".parse::<Network>().is_err());
    }

    #[test]
    fn era_detection() {
        assert!(!Network::Mainnet.is_mtp_time(GENESIS_BLOCK_TIME));
        assert!(!Network::Mainnet.is_progpow_time(GENESIS_BLOCK_TIME));
        assert!(Network::Mainnet.is_mtp_time(1_544_443_200));
        assert!(!Network::Mainnet.is_progpow_time(1_544_443_200));
        assert!(Network::Mainnet.is_progpow_time(1_635_228_000));
        assert!(!Network::Mainnet.is_mtp_time(1_635_228_000));
    }
}

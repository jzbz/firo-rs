//! Firo script opcodes, `ScriptBuf` builder, and standard script classifiers.
//!
//! Includes Bitcoin script opcodes plus Firo-specific opcodes from
//! `src/script/script.h`, including `OP_EXCHANGEADDR (0xe0)`,
//! `OP_SPARKMINT (0xd1)`, `OP_SPARKSMINT (0xd2)`, `OP_SPARKSPEND (0xd3)`,
//! `OP_SPARKNAMEID (0xe1)`, and legacy privacy opcodes (`0xc1..=0xc9`).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::hashes::{PubkeyHash, ScriptHash};

use crate::primitives::encoding::{
    Decodable, Encodable, EncodeError, Read, Write, decode_bytes, encode_bytes,
};

/// Firo script opcodes (`opcodetype` in `src/script/script.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[allow(non_camel_case_types, missing_docs)]
pub enum Opcode {
    // Push value
    OP_0 = 0x00,
    OP_PUSHDATA1 = 0x4c,
    OP_PUSHDATA2 = 0x4d,
    OP_PUSHDATA4 = 0x4e,
    OP_1NEGATE = 0x4f,
    OP_RESERVED = 0x50,
    OP_1 = 0x51,
    OP_2 = 0x52,
    OP_3 = 0x53,
    OP_4 = 0x54,
    OP_5 = 0x55,
    OP_6 = 0x56,
    OP_7 = 0x57,
    OP_8 = 0x58,
    OP_9 = 0x59,
    OP_10 = 0x5a,
    OP_11 = 0x5b,
    OP_12 = 0x5c,
    OP_13 = 0x5d,
    OP_14 = 0x5e,
    OP_15 = 0x5f,
    OP_16 = 0x60,

    // Control
    OP_NOP = 0x61,
    OP_VER = 0x62,
    OP_IF = 0x63,
    OP_NOTIF = 0x64,
    OP_VERIF = 0x65,
    OP_VERNOTIF = 0x66,
    OP_ELSE = 0x67,
    OP_ENDIF = 0x68,
    OP_VERIFY = 0x69,
    OP_RETURN = 0x6a,

    // Stack ops
    OP_TOALTSTACK = 0x6b,
    OP_FROMALTSTACK = 0x6c,
    OP_2DROP = 0x6d,
    OP_2DUP = 0x6e,
    OP_3DUP = 0x6f,
    OP_2OVER = 0x70,
    OP_2ROT = 0x71,
    OP_2SWAP = 0x72,
    OP_IFDUP = 0x73,
    OP_DEPTH = 0x74,
    OP_DROP = 0x75,
    OP_DUP = 0x76,
    OP_NIP = 0x77,
    OP_OVER = 0x78,
    OP_PICK = 0x79,
    OP_ROLL = 0x7a,
    OP_ROT = 0x7b,
    OP_SWAP = 0x7c,
    OP_TUCK = 0x7d,

    // Splice ops
    OP_CAT = 0x7e,
    OP_SUBSTR = 0x7f,
    OP_LEFT = 0x80,
    OP_RIGHT = 0x81,
    OP_SIZE = 0x82,

    // Bit logic
    OP_INVERT = 0x83,
    OP_AND = 0x84,
    OP_OR = 0x85,
    OP_XOR = 0x86,
    OP_EQUAL = 0x87,
    OP_EQUALVERIFY = 0x88,
    OP_RESERVED1 = 0x89,
    OP_RESERVED2 = 0x8a,

    // Numeric
    OP_1ADD = 0x8b,
    OP_1SUB = 0x8c,
    OP_2MUL = 0x8d,
    OP_2DIV = 0x8e,
    OP_NEGATE = 0x8f,
    OP_ABS = 0x90,
    OP_NOT = 0x91,
    OP_0NOTEQUAL = 0x92,
    OP_ADD = 0x93,
    OP_SUB = 0x94,
    OP_MUL = 0x95,
    OP_DIV = 0x96,
    OP_MOD = 0x97,
    OP_LSHIFT = 0x98,
    OP_RSHIFT = 0x99,
    OP_BOOLAND = 0x9a,
    OP_BOOLOR = 0x9b,
    OP_NUMEQUAL = 0x9c,
    OP_NUMEQUALVERIFY = 0x9d,
    OP_NUMNOTEQUAL = 0x9e,
    OP_LESSTHAN = 0x9f,
    OP_GREATERTHAN = 0xa0,
    OP_LESSTHANOREQUAL = 0xa1,
    OP_GREATERTHANOREQUAL = 0xa2,
    OP_MIN = 0xa3,
    OP_MAX = 0xa4,
    OP_WITHIN = 0xa5,

    // Crypto
    OP_RIPEMD160 = 0xa6,
    OP_SHA1 = 0xa7,
    OP_SHA256 = 0xa8,
    OP_HASH160 = 0xa9,
    OP_HASH256 = 0xaa,
    OP_CODESEPARATOR = 0xab,
    OP_CHECKSIG = 0xac,
    OP_CHECKSIGVERIFY = 0xad,
    OP_CHECKMULTISIG = 0xae,
    OP_CHECKMULTISIGVERIFY = 0xaf,

    // Expansion
    OP_NOP1 = 0xb0,
    OP_CHECKLOCKTIMEVERIFY = 0xb1,
    OP_CHECKSEQUENCEVERIFY = 0xb2,
    OP_NOP4 = 0xb3,
    OP_NOP5 = 0xb4,
    OP_NOP6 = 0xb5,
    OP_NOP7 = 0xb6,
    OP_NOP8 = 0xb7,
    OP_NOP9 = 0xb8,
    OP_NOP10 = 0xb9,

    // Legacy Firo privacy opcodes (retained for historical chain parsing)
    OP_ZEROCOINMINT = 0xc1,
    OP_ZEROCOINSPEND = 0xc2,
    OP_SIGMAMINT = 0xc3,
    OP_SIGMASPEND = 0xc4,
    OP_LELANTUSMINT = 0xc5,
    OP_LELANTUSJMINT = 0xc6,
    OP_LELANTUSJOINSPLIT = 0xc7,
    OP_ZEROCOINTOSIGMAREMINT = 0xc8,
    OP_LELANTUSJOINSPLITPAYLOAD = 0xc9,

    // Spark privacy opcodes
    OP_SPARKMINT = 0xd1,
    OP_SPARKSMINT = 0xd2,
    OP_SPARKSPEND = 0xd3,

    // Exchange address NOP prefix & Spark Name ID tag
    OP_EXCHANGEADDR = 0xe0,
    OP_SPARKNAMEID = 0xe1,

    // Invalid opcode sentinel
    OP_INVALIDOPCODE = 0xff,
}

impl Opcode {
    /// Returns the raw byte value of this opcode.
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }
}

/// Owned Firo script buffer (`CScript` in Firo Core).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ScriptBuf(Vec<u8>);

impl ScriptBuf {
    /// Creates an empty script.
    #[inline]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Creates a script from raw bytes.
    #[inline]
    pub const fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Returns the raw script bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the script and returns its underlying byte vector.
    #[inline]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Returns the length of the script in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the script contains no bytes.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Builds a standard P2PKH locking script (`OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG`).
    pub fn new_p2pkh(pubkey_hash: &PubkeyHash) -> Self {
        let mut s = Vec::with_capacity(25);
        s.push(Opcode::OP_DUP.to_u8());
        s.push(Opcode::OP_HASH160.to_u8());
        s.push(20);
        s.extend_from_slice(pubkey_hash.as_bytes());
        s.push(Opcode::OP_EQUALVERIFY.to_u8());
        s.push(Opcode::OP_CHECKSIG.to_u8());
        Self(s)
    }

    /// Builds a Firo Exchange-address locking script:
    /// `OP_EXCHANGEADDR OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG`.
    pub fn new_exchange_p2pkh(pubkey_hash: &PubkeyHash) -> Self {
        let mut s = Vec::with_capacity(26);
        s.push(Opcode::OP_EXCHANGEADDR.to_u8());
        s.push(Opcode::OP_DUP.to_u8());
        s.push(Opcode::OP_HASH160.to_u8());
        s.push(20);
        s.extend_from_slice(pubkey_hash.as_bytes());
        s.push(Opcode::OP_EQUALVERIFY.to_u8());
        s.push(Opcode::OP_CHECKSIG.to_u8());
        Self(s)
    }

    /// Builds a standard P2SH locking script (`OP_HASH160 <20B> OP_EQUAL`).
    pub fn new_p2sh(script_hash: &ScriptHash) -> Self {
        let mut s = Vec::with_capacity(23);
        s.push(Opcode::OP_HASH160.to_u8());
        s.push(20);
        s.extend_from_slice(script_hash.as_bytes());
        s.push(Opcode::OP_EQUAL.to_u8());
        Self(s)
    }

    /// Builds an `OP_RETURN <data>` provably unspendable output script.
    pub fn new_op_return(data: &[u8]) -> Self {
        let mut s = Self(Vec::with_capacity(
            1 + push_header_len(data.len()) + data.len(),
        ));
        s.push_opcode(Opcode::OP_RETURN);
        s.push_slice(data);
        s
    }

    /// Builds an `OP_SPARKMINT <serialized_coin>` locking script.
    pub fn new_spark_mint(coin_bytes: &[u8]) -> Self {
        let mut s = Vec::with_capacity(1 + coin_bytes.len());
        s.push(Opcode::OP_SPARKMINT.to_u8());
        s.extend_from_slice(coin_bytes);
        Self(s)
    }

    /// Builds an `OP_SPARKSMINT <serialized_coin>` locking script (Spark spend output mint).
    pub fn new_spark_smint(coin_bytes: &[u8]) -> Self {
        let mut s = Vec::with_capacity(1 + coin_bytes.len());
        s.push(Opcode::OP_SPARKSMINT.to_u8());
        s.extend_from_slice(coin_bytes);
        Self(s)
    }

    /// Builds an `OP_SPARKSPEND` input script (`scriptSig` marker for Spark spend inputs).
    pub fn new_spark_spend() -> Self {
        Self(alloc::vec![Opcode::OP_SPARKSPEND.to_u8()])
    }

    /// Builds a Spark Name V2.1 fee locking script (`GetScriptForSparkNameFee`):
    /// `P2PKH(pubkey_hash) || OP_SPARKNAMEID <spark_name> OP_DROP <spark_address> OP_DROP`.
    pub fn new_spark_name_fee(
        pubkey_hash: &PubkeyHash,
        spark_name: &str,
        spark_address: &str,
    ) -> Self {
        let name_b = spark_name.as_bytes();
        let addr_b = spark_address.as_bytes();
        let cap = 25
            + 1
            + push_header_len(name_b.len())
            + name_b.len()
            + 1
            + push_header_len(addr_b.len())
            + addr_b.len()
            + 1;
        let mut raw = Vec::with_capacity(cap);
        raw.push(Opcode::OP_DUP.to_u8());
        raw.push(Opcode::OP_HASH160.to_u8());
        raw.push(20);
        raw.extend_from_slice(pubkey_hash.as_bytes());
        raw.push(Opcode::OP_EQUALVERIFY.to_u8());
        raw.push(Opcode::OP_CHECKSIG.to_u8());
        let mut s = Self(raw);
        s.push_opcode(Opcode::OP_SPARKNAMEID);
        s.push_slice(name_b);
        s.push_opcode(Opcode::OP_DROP);
        s.push_slice(addr_b);
        s.push_opcode(Opcode::OP_DROP);
        s
    }

    /// Appends a single opcode byte.
    #[inline]
    pub fn push_opcode(&mut self, op: Opcode) {
        self.0.push(op.to_u8());
    }

    /// Pushes a byte slice using Bitcoin/Firo `CScript` push-data framing.
    ///
    /// # Panics
    ///
    /// Panics if `data.len() > u32::MAX as usize` (`OP_PUSHDATA4` maximum).
    pub fn push_slice(&mut self, data: &[u8]) {
        let len = data.len();
        if len < Opcode::OP_PUSHDATA1.to_u8() as usize {
            self.0.push(len as u8);
        } else if len <= 0xff {
            self.0.push(Opcode::OP_PUSHDATA1.to_u8());
            self.0.push(len as u8);
        } else if len <= 0xffff {
            self.0.push(Opcode::OP_PUSHDATA2.to_u8());
            self.0.extend_from_slice(&(len as u16).to_le_bytes());
        } else {
            let len32 = u32::try_from(len).expect("CScript push slice exceeds u32::MAX bytes");
            self.0.push(Opcode::OP_PUSHDATA4.to_u8());
            self.0.extend_from_slice(&len32.to_le_bytes());
        }
        self.0.extend_from_slice(data);
    }

    /// Pushes a signed script integer using minimal Bitcoin `CScriptNum` encoding.
    pub fn push_int(&mut self, n: i64) {
        if n == -1 {
            self.push_opcode(Opcode::OP_1NEGATE);
            return;
        }
        if n == 0 {
            self.push_opcode(Opcode::OP_0);
            return;
        }
        if (1..=16).contains(&n) {
            self.0.push(Opcode::OP_1.to_u8() - 1 + n as u8);
            return;
        }
        let neg = n < 0;
        let mut abs = n.unsigned_abs();
        let mut buf = [0u8; 9];
        let mut len = 0usize;
        while abs > 0 {
            buf[len] = (abs & 0xff) as u8;
            len += 1;
            abs >>= 8;
        }
        if buf[len - 1] & 0x80 != 0 {
            buf[len] = if neg { 0x80 } else { 0x00 };
            len += 1;
        } else if neg {
            buf[len - 1] |= 0x80;
        }
        self.push_slice(&buf[..len]);
    }

    /// Returns `true` if this is a standard P2PKH script.
    pub fn is_p2pkh(&self) -> bool {
        self.0.len() == 25
            && self.0[0] == Opcode::OP_DUP.to_u8()
            && self.0[1] == Opcode::OP_HASH160.to_u8()
            && self.0[2] == 20
            && self.0[23] == Opcode::OP_EQUALVERIFY.to_u8()
            && self.0[24] == Opcode::OP_CHECKSIG.to_u8()
    }

    /// Extracts the 20-byte [`PubkeyHash`] if this is a standard P2PKH script.
    pub fn p2pkh_pubkey_hash(&self) -> Option<PubkeyHash> {
        if !self.is_p2pkh() {
            return None;
        }
        let mut arr = [0u8; 20];
        arr.copy_from_slice(&self.0[3..23]);
        Some(PubkeyHash::from_bytes(arr))
    }

    /// Returns `true` if this is a Firo Exchange-address script (`OP_EXCHANGEADDR` + P2PKH).
    pub fn is_exchange_p2pkh(&self) -> bool {
        self.0.len() == 26
            && self.0[0] == Opcode::OP_EXCHANGEADDR.to_u8()
            && self.0[1] == Opcode::OP_DUP.to_u8()
            && self.0[2] == Opcode::OP_HASH160.to_u8()
            && self.0[3] == 20
            && self.0[24] == Opcode::OP_EQUALVERIFY.to_u8()
            && self.0[25] == Opcode::OP_CHECKSIG.to_u8()
    }

    /// Extracts the 20-byte [`PubkeyHash`] if this is a Firo Exchange-address script.
    pub fn exchange_pubkey_hash(&self) -> Option<PubkeyHash> {
        if !self.is_exchange_p2pkh() {
            return None;
        }
        let mut arr = [0u8; 20];
        arr.copy_from_slice(&self.0[4..24]);
        Some(PubkeyHash::from_bytes(arr))
    }

    /// Returns `true` if this is a standard P2SH script.
    pub fn is_p2sh(&self) -> bool {
        self.0.len() == 23
            && self.0[0] == Opcode::OP_HASH160.to_u8()
            && self.0[1] == 20
            && self.0[22] == Opcode::OP_EQUAL.to_u8()
    }

    /// Extracts the 20-byte [`ScriptHash`] if this is a standard P2SH script.
    pub fn p2sh_script_hash(&self) -> Option<ScriptHash> {
        if !self.is_p2sh() {
            return None;
        }
        let mut arr = [0u8; 20];
        arr.copy_from_slice(&self.0[2..22]);
        Some(ScriptHash::from_bytes(arr))
    }

    /// Returns `true` if the script begins with `OP_RETURN`.
    #[inline]
    pub fn is_op_return(&self) -> bool {
        self.0.first() == Some(&Opcode::OP_RETURN.to_u8())
    }

    /// Returns `true` if the script is a Spark mint output (`OP_SPARKMINT`).
    #[inline]
    pub fn is_spark_mint(&self) -> bool {
        self.0.first() == Some(&Opcode::OP_SPARKMINT.to_u8())
    }

    /// Returns `true` if the script is a Spark spend-mint output (`OP_SPARKSMINT`).
    #[inline]
    pub fn is_spark_smint(&self) -> bool {
        self.0.first() == Some(&Opcode::OP_SPARKSMINT.to_u8())
    }

    /// Returns `true` if the script is a Spark spend input (`OP_SPARKSPEND`).
    #[inline]
    pub fn is_spark_spend(&self) -> bool {
        self.0.first() == Some(&Opcode::OP_SPARKSPEND.to_u8())
    }

    /// Returns `true` if the script is a Spark Name V2.1 fee script (`CScript::IsSparkNameFee`).
    pub fn is_spark_name_fee(&self) -> bool {
        parse_spark_name_fee_parts(&self.0).is_some()
    }

    /// Extracts the 20-byte recipient [`PubkeyHash`] from a Spark Name V2.1 fee script
    /// (`CScript::IsSparkNameFee`) without allocating strings for the name or Spark address.
    pub fn spark_name_fee_pubkey_hash(&self) -> Option<PubkeyHash> {
        let (pkh, _, _) = parse_spark_name_fee_parts(&self.0)?;
        Some(pkh)
    }

    /// Extracts `(pubkey_hash, spark_name, spark_address)` from a Spark Name V2.1 fee script
    /// (`P2PKH(pkh) || OP_SPARKNAMEID <name> OP_DROP <spark_address> OP_DROP`).
    pub fn extract_spark_name_fee(&self) -> Option<(PubkeyHash, String, String)> {
        let (pkh, name_bytes, addr_bytes) = parse_spark_name_fee_parts(&self.0)?;
        let name = core::str::from_utf8(name_bytes).ok()?;
        let addr = core::str::from_utf8(addr_bytes).ok()?;
        Some((pkh, String::from(name), String::from(addr)))
    }

    /// Returns `true` if the script begins with `OP_ZEROCOINMINT (0xc1)`.
    #[inline]
    pub fn is_zerocoin_mint(&self) -> bool {
        self.0.first() == Some(&Opcode::OP_ZEROCOINMINT.to_u8())
    }

    /// Returns `true` if the script begins with `OP_ZEROCOINSPEND (0xc2)`.
    #[inline]
    pub fn is_zerocoin_spend(&self) -> bool {
        self.0.first() == Some(&Opcode::OP_ZEROCOINSPEND.to_u8())
    }

    /// Returns `true` if the script begins with `OP_SIGMAMINT (0xc3)`.
    #[inline]
    pub fn is_sigma_mint(&self) -> bool {
        self.0.first() == Some(&Opcode::OP_SIGMAMINT.to_u8())
    }

    /// Returns `true` if the script begins with `OP_SIGMASPEND (0xc4)`.
    #[inline]
    pub fn is_sigma_spend(&self) -> bool {
        self.0.first() == Some(&Opcode::OP_SIGMASPEND.to_u8())
    }

    /// Returns `true` if the script begins with `OP_LELANTUSMINT (0xc5)`.
    #[inline]
    pub fn is_lelantus_mint(&self) -> bool {
        self.0.first() == Some(&Opcode::OP_LELANTUSMINT.to_u8())
    }

    /// Returns `true` if the script begins with `OP_LELANTUSJMINT (0xc6)`.
    #[inline]
    pub fn is_lelantus_jmint(&self) -> bool {
        self.0.first() == Some(&Opcode::OP_LELANTUSJMINT.to_u8())
    }

    /// Returns `true` if the script begins with `OP_LELANTUSJOINSPLIT (0xc7)` or
    /// `OP_LELANTUSJOINSPLITPAYLOAD (0xc9)`.
    #[inline]
    pub fn is_lelantus_joinsplit(&self) -> bool {
        matches!(
            self.0.first().copied(),
            Some(b)
                if b == Opcode::OP_LELANTUSJOINSPLIT.to_u8()
                    || b == Opcode::OP_LELANTUSJOINSPLITPAYLOAD.to_u8()
        )
    }

    /// Returns `true` if the script begins with `OP_ZEROCOINTOSIGMAREMINT (0xc8)`.
    #[inline]
    pub fn is_zerocoin_remint(&self) -> bool {
        self.0.first() == Some(&Opcode::OP_ZEROCOINTOSIGMAREMINT.to_u8())
    }

    /// Returns `true` if the script begins with a legacy Firo privacy spend/remint
    /// opcode (`OP_ZEROCOINSPEND`, `OP_SIGMASPEND`, `OP_ZEROCOINTOSIGMAREMINT`,
    /// `OP_LELANTUSJOINSPLIT`, or `OP_LELANTUSJOINSPLITPAYLOAD`).
    #[inline]
    pub fn is_legacy_privacy_spend(&self) -> bool {
        self.is_zerocoin_spend()
            || self.is_sigma_spend()
            || self.is_zerocoin_remint()
            || self.is_lelantus_joinsplit()
    }

    /// Returns `true` if the script is provably unspendable (`OP_RETURN` or `> 10_000` bytes).
    #[inline]
    pub fn is_unspendable(&self) -> bool {
        self.is_op_return() || self.0.len() > 10_000
    }
}

impl From<Vec<u8>> for ScriptBuf {
    #[inline]
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for ScriptBuf {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for ScriptBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ScriptBuf(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

impl Encodable for ScriptBuf {
    #[inline]
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        encode_bytes(&self.0, writer)
    }
}

impl Decodable for ScriptBuf {
    #[inline]
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        decode_bytes(reader).map(Self)
    }
}

#[inline]
const fn push_header_len(len: usize) -> usize {
    if len < Opcode::OP_PUSHDATA1.to_u8() as usize {
        1
    } else if len <= 0xff {
        2
    } else if len <= 0xffff {
        3
    } else {
        5
    }
}

fn read_script_push<'a>(script: &'a [u8], pc: &mut usize) -> Option<&'a [u8]> {
    let op = *script.get(*pc)?;
    *pc += 1;
    let len = if (1..Opcode::OP_PUSHDATA1.to_u8()).contains(&op) {
        usize::from(op)
    } else if op == Opcode::OP_PUSHDATA1.to_u8() {
        let l = usize::from(*script.get(*pc)?);
        *pc += 1;
        l
    } else if op == Opcode::OP_PUSHDATA2.to_u8() {
        let lo = *script.get(*pc)?;
        let hi = *script.get(*pc + 1)?;
        *pc += 2;
        usize::from(u16::from_le_bytes([lo, hi]))
    } else if op == Opcode::OP_PUSHDATA4.to_u8() {
        let b: [u8; 4] = script.get(*pc..*pc + 4)?.try_into().ok()?;
        *pc += 4;
        usize::try_from(u32::from_le_bytes(b)).ok()?
    } else {
        return None;
    };
    let end = pc.checked_add(len)?;
    let slice = script.get(*pc..end)?;
    *pc = end;
    Some(slice)
}

fn parse_spark_name_fee_parts(script: &[u8]) -> Option<(PubkeyHash, &[u8], &[u8])> {
    if script.len() < 30 {
        return None;
    }
    if !(script[0] == Opcode::OP_DUP.to_u8()
        && script[1] == Opcode::OP_HASH160.to_u8()
        && script[2] == 20
        && script[23] == Opcode::OP_EQUALVERIFY.to_u8()
        && script[24] == Opcode::OP_CHECKSIG.to_u8()
        && script[25] == Opcode::OP_SPARKNAMEID.to_u8())
    {
        return None;
    }
    let mut pc = 26usize;
    let name_bytes = read_script_push(script, &mut pc)?;
    if name_bytes.is_empty() || script.get(pc) != Some(&Opcode::OP_DROP.to_u8()) {
        return None;
    }
    pc += 1;
    let addr_bytes = read_script_push(script, &mut pc)?;
    if addr_bytes.is_empty() || script.get(pc) != Some(&Opcode::OP_DROP.to_u8()) {
        return None;
    }
    pc += 1;
    if pc != script.len() {
        return None;
    }
    let mut pkh = [0u8; 20];
    pkh.copy_from_slice(&script[3..23]);
    Some((PubkeyHash::from_bytes(pkh), name_bytes, addr_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_scripts_roundtrip() {
        let pkh = PubkeyHash::from_bytes([0x11; 20]);
        let p2pkh = ScriptBuf::new_p2pkh(&pkh);
        assert!(p2pkh.is_p2pkh());
        assert!(!p2pkh.is_exchange_p2pkh());
        assert_eq!(p2pkh.p2pkh_pubkey_hash(), Some(pkh));

        let ex = ScriptBuf::new_exchange_p2pkh(&pkh);
        assert!(ex.is_exchange_p2pkh());
        assert!(!ex.is_p2pkh());
        assert_eq!(ex.exchange_pubkey_hash(), Some(pkh));
        assert_eq!(ex.len(), 26);
        assert_eq!(ex.as_bytes()[0], Opcode::OP_EXCHANGEADDR.to_u8());

        let sh = ScriptHash::from_bytes([0x22; 20]);
        let p2sh = ScriptBuf::new_p2sh(&sh);
        assert!(p2sh.is_p2sh());
        assert_eq!(p2sh.p2sh_script_hash(), Some(sh));

        let ret = ScriptBuf::new_op_return(b"firo");
        assert!(ret.is_op_return());
        assert!(ret.is_unspendable());

        let sm = ScriptBuf::new_spark_mint(&[1, 2, 3]);
        assert!(sm.is_spark_mint());
        assert_eq!(sm.as_bytes(), &[0xd1, 1, 2, 3]);

        let long_addr = alloc::format!("sm1{}", "q".repeat(142));
        let sn_fee = ScriptBuf::new_spark_name_fee(&pkh, "alice-1.firo", &long_addr);
        assert!(sn_fee.is_spark_name_fee());
        assert_eq!(sn_fee.spark_name_fee_pubkey_hash(), Some(pkh));
        assert_eq!(p2pkh.spark_name_fee_pubkey_hash(), None);
        assert_eq!(
            sn_fee.extract_spark_name_fee(),
            Some((pkh, String::from("alice-1.firo"), long_addr))
        );

        assert!(ScriptBuf::from_bytes(alloc::vec![0xc1, 1]).is_zerocoin_mint());
        assert!(ScriptBuf::from_bytes(alloc::vec![0xc2]).is_zerocoin_spend());
        assert!(ScriptBuf::from_bytes(alloc::vec![0xc3, 1]).is_sigma_mint());
        assert!(ScriptBuf::from_bytes(alloc::vec![0xc4]).is_sigma_spend());
        assert!(ScriptBuf::from_bytes(alloc::vec![0xc5, 1]).is_lelantus_mint());
        assert!(ScriptBuf::from_bytes(alloc::vec![0xc6, 1]).is_lelantus_jmint());
        assert!(ScriptBuf::from_bytes(alloc::vec![0xc7]).is_lelantus_joinsplit());
        assert!(ScriptBuf::from_bytes(alloc::vec![0xc9]).is_lelantus_joinsplit());
        assert!(ScriptBuf::from_bytes(alloc::vec![0xc8]).is_zerocoin_remint());
    }
}

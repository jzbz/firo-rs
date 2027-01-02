//! Async JSON-RPC client for `firod`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::hashes::{BlockHash, Txid, Uint256};
use crate::primitives::encoding::{EncodeError, deserialize, try_serialize};
use crate::primitives::{Block, BlockHeader, Network, Transaction};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::rpc::auth::RpcAuth;
use crate::rpc::error::RpcError;
use crate::rpc::types::{
    BlockHeaderInfo, BlockchainInfo, MempoolInfo, MiningInfo, NetworkInfo, PeerInfo, SparkBalance,
    SparkNameData, SparkNameEntry, SparkSpendRecipient, TxOutInfo,
};

#[derive(Serialize)]
struct JsonRpcRequest<'a> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: &'a [Value],
}

#[derive(Deserialize)]
struct JsonRpcErrorObj {
    code: i64,
    message: String,
}

fn option_none<T>() -> Option<T> {
    None
}

fn deserialize_present<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
struct JsonRpcResponse<T = Value> {
    id: Option<u64>,
    #[serde(default = "option_none", deserialize_with = "deserialize_present")]
    result: Option<T>,
    error: Option<JsonRpcErrorObj>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StringOrSingleArray {
    Single(String),
    Array(Vec<String>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SparkAddressList {
    Map(BTreeMap<String, String>),
    Array(Vec<String>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SparkNamesList {
    Entries(Vec<SparkNameEntry>),
    Strings(Vec<String>),
}

/// Maximum HTTP response body size buffered by [`FiroRpcClient`] (128 MiB, sufficient
/// for hex-encoded 32 MiB blocks plus JSON overhead).
pub const MAX_RPC_RESPONSE_BYTES: usize = 128 * 1024 * 1024;
/// Maximum HTTP error body preview stored in [`RpcError::HttpStatus`].
const MAX_HTTP_ERROR_BODY_BYTES: usize = 4 * 1024;

fn truncate_error_body(body: &str) -> String {
    if body.len() <= MAX_HTTP_ERROR_BODY_BYTES {
        return body.to_string();
    }
    let mut end = MAX_HTTP_ERROR_BODY_BYTES;
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &body[..end])
}

async fn read_bounded_text(mut resp: reqwest::Response, limit: usize) -> Result<String, RpcError> {
    if let Some(len) = resp.content_length()
        && len > limit as u64
    {
        return Err(RpcError::ResponseTooLarge { limit });
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > limit {
            return Err(RpcError::ResponseTooLarge { limit });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(buf)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

async fn attach_auth_header(
    req: reqwest::RequestBuilder,
    auth: &RpcAuth,
) -> Result<reqwest::RequestBuilder, RpcError> {
    use zeroize::Zeroize;
    if let Some(mut auth_hdr) = auth.authorization_header_async().await? {
        let res = reqwest::header::HeaderValue::from_str(&auth_hdr).map_err(|_| {
            RpcError::InvalidParameter("invalid Authorization header value".to_string())
        });
        auth_hdr.zeroize();
        let mut val = res?;
        val.set_sensitive(true);
        Ok(req.header(reqwest::header::AUTHORIZATION, val))
    } else {
        Ok(req)
    }
}

/// Asynchronous JSON-RPC client for communicating with a `firod` node.
pub struct FiroRpcClient {
    http: reqwest::Client,
    url: String,
    auth: RpcAuth,
    next_id: AtomicU64,
}

impl std::fmt::Debug for FiroRpcClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FiroRpcClient")
            .field("url", &redact_url_userinfo(&self.url))
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

fn redact_url_userinfo(url: &str) -> String {
    if let Some((scheme, rest)) = url.split_once("://") {
        let authority_end = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some((_, host_port)) = authority.rsplit_once('@') {
            return format!(
                "{scheme}://[REDACTED]@{host_port}{}",
                &rest[authority_end..]
            );
        }
    }
    url.to_string()
}

fn is_loopback_rpc_url(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

impl FiroRpcClient {
    /// Creates a new client targeting `url` with a default 30-second request timeout.
    pub fn new(url: impl Into<String>, auth: RpcAuth) -> Result<Self, RpcError> {
        Self::with_timeout(url, auth, Duration::from_secs(30))
    }

    /// Creates a new client targeting `url` with a custom HTTP request timeout.
    ///
    /// Automatic HTTP redirects are disabled so RPC credentials are never forwarded to
    /// third-party targets, and loopback endpoints automatically bypass ambient HTTP proxies.
    pub fn with_timeout(
        url: impl Into<String>,
        auth: RpcAuth,
        timeout: Duration,
    ) -> Result<Self, RpcError> {
        let url = url.into();
        let lower_prefix = url.get(..8).unwrap_or(&url);
        let is_http = lower_prefix
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"));
        let is_https = lower_prefix.eq_ignore_ascii_case("https://");
        if !is_http && !is_https {
            return Err(RpcError::InvalidParameter(
                "RPC URL must start with http:// or https://".to_string(),
            ));
        }
        #[cfg(not(feature = "rustls-tls"))]
        if is_https {
            return Err(RpcError::InvalidParameter(
                "HTTPS RPC URLs require enabling the `rustls-tls` crate feature".to_string(),
            ));
        }

        let mut builder = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none());
        if is_loopback_rpc_url(&url) {
            builder = builder.no_proxy();
        }
        let http = builder.build()?;
        Ok(Self {
            http,
            url,
            auth,
            next_id: AtomicU64::new(1),
        })
    }

    /// Creates a client pointing at `http://127.0.0.1:<default_rpc_port>` for `network`,
    /// bypassing ambient HTTP proxy environment variables and disabling redirects.
    pub fn for_local_network(network: Network, auth: RpcAuth) -> Result<Self, RpcError> {
        let url = format!("http://127.0.0.1:{}", network.default_rpc_port());
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()?;
        Ok(Self {
            http,
            url,
            auth,
            next_id: AtomicU64::new(1),
        })
    }

    /// Returns the configured endpoint URL.
    #[inline]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Invokes an arbitrary `firod` RPC method and returns the raw JSON `result` value.
    pub async fn call_raw(&self, method: &str, params: &[Value]) -> Result<Value, RpcError> {
        self.call(method, params).await
    }

    /// Invokes a `firod` RPC method and deserializes the JSON `result` directly into `T`
    /// without constructing an intermediate `serde_json::Value` DOM.
    pub async fn call<T: DeserializeOwned>(
        &self,
        method: &str,
        params: &[Value],
    ) -> Result<T, RpcError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = JsonRpcRequest {
            jsonrpc: "1.0",
            id,
            method,
            params,
        };

        let req = attach_auth_header(self.http.post(&self.url).json(&body), &self.auth).await?;

        let resp = req.send().await?;
        let status = resp.status();
        let text = read_bounded_text(resp, MAX_RPC_RESPONSE_BYTES).await?;

        // Bitcoin/Firo Core returns HTTP 500 with a JSON-RPC error payload on RPC errors;
        // try decoding typed JSON first, falling back to untyped error extraction on failure
        // so structured JSON-RPC errors (where `result: null` may not deserialize as `T`)
        // are always preserved.
        if let Ok(parsed) = serde_json::from_str::<JsonRpcResponse<T>>(&text) {
            if let Some(err) = parsed.error {
                return Err(RpcError::Rpc {
                    code: err.code,
                    message: err.message,
                });
            }
            if status.is_success() {
                if parsed.id != Some(id) {
                    return Err(RpcError::ResponseIdMismatch {
                        expected: id,
                        got: parsed.id,
                    });
                }
                return parsed.result.ok_or(RpcError::MissingResult);
            }
            return Err(RpcError::HttpStatus {
                status: status.as_u16(),
                body: truncate_error_body(&text),
            });
        }

        // If `result` is `null` alongside a JSON-RPC `error` object, decode the error cleanly.
        if let Ok(parsed) = serde_json::from_str::<JsonRpcResponse<Value>>(&text) {
            if let Some(err) = parsed.error {
                return Err(RpcError::Rpc {
                    code: err.code,
                    message: err.message,
                });
            }
            if !status.is_success() {
                return Err(RpcError::HttpStatus {
                    status: status.as_u16(),
                    body: truncate_error_body(&text),
                });
            }
        }

        if status.is_success() {
            // Re-run typed deserialize to surface the exact serde_json error for `T`.
            Err(serde_json::from_str::<JsonRpcResponse<T>>(&text)
                .err()
                .expect("typed parse failed above")
                .into())
        } else {
            Err(RpcError::HttpStatus {
                status: status.as_u16(),
                body: truncate_error_body(&text),
            })
        }
    }

    /// Sends a JSON-RPC batch request and returns results ordered to match `requests`.
    pub async fn batch(
        &self,
        requests: &[(&str, Vec<Value>)],
    ) -> Result<Vec<Result<Value, RpcError>>, RpcError> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }

        let base_id = self
            .next_id
            .fetch_add(requests.len() as u64, Ordering::Relaxed);
        let max_id = base_id.saturating_add(requests.len() as u64);
        let wire_reqs: Vec<JsonRpcRequest<'_>> = requests
            .iter()
            .enumerate()
            .map(|(i, (method, params))| JsonRpcRequest {
                jsonrpc: "1.0",
                id: base_id + i as u64,
                method,
                params: params.as_slice(),
            })
            .collect();

        let req =
            attach_auth_header(self.http.post(&self.url).json(&wire_reqs), &self.auth).await?;

        let resp = req.send().await?;
        let status = resp.status();
        let text = read_bounded_text(resp, MAX_RPC_RESPONSE_BYTES).await?;
        if !status.is_success() {
            // Preserve structured JSON-RPC errors returned with non-2xx HTTP status
            // (matching firod's HTTP 500 JSON-RPC error responses).
            if let Ok(parsed) = serde_json::from_str::<JsonRpcResponse>(&text)
                && let Some(err) = parsed.error
            {
                return Err(RpcError::Rpc {
                    code: err.code,
                    message: err.message,
                });
            }
            if let Ok(mut responses) = serde_json::from_str::<Vec<JsonRpcResponse>>(&text) {
                if responses.len() == requests.len()
                    && responses
                        .iter()
                        .any(|r| r.error.is_some() || r.result.is_some())
                {
                    return Self::order_batch_responses(responses, requests.len(), base_id, max_id);
                }
                if responses.len() == 1
                    && let Some(err) = responses.remove(0).error
                {
                    return Err(RpcError::Rpc {
                        code: err.code,
                        message: err.message,
                    });
                }
            }
            return Err(RpcError::HttpStatus {
                status: status.as_u16(),
                body: truncate_error_body(&text),
            });
        }

        if let Ok(responses) = serde_json::from_str::<Vec<JsonRpcResponse>>(&text) {
            return Self::order_batch_responses(responses, requests.len(), base_id, max_id);
        }
        if let Ok(single) = serde_json::from_str::<JsonRpcResponse>(&text)
            && let Some(err) = single.error
        {
            return Err(RpcError::Rpc {
                code: err.code,
                message: err.message,
            });
        }
        let responses: Vec<JsonRpcResponse> = serde_json::from_str(&text)?;
        Self::order_batch_responses(responses, requests.len(), base_id, max_id)
    }

    fn order_batch_responses(
        responses: Vec<JsonRpcResponse>,
        expected_len: usize,
        base_id: u64,
        max_id: u64,
    ) -> Result<Vec<Result<Value, RpcError>>, RpcError> {
        if responses.len() != expected_len {
            return Err(RpcError::BatchLengthMismatch {
                expected: expected_len,
                got: responses.len(),
            });
        }

        let mut by_id: HashMap<u64, Result<Value, RpcError>> =
            HashMap::with_capacity(responses.len());
        for r in responses {
            let Some(id) = r.id else {
                return Err(RpcError::ResponseIdMismatch {
                    expected: base_id,
                    got: None,
                });
            };
            if id < base_id || id >= max_id {
                return Err(RpcError::ResponseIdMismatch {
                    expected: base_id,
                    got: Some(id),
                });
            }
            let entry = if let Some(err) = r.error {
                Err(RpcError::Rpc {
                    code: err.code,
                    message: err.message,
                })
            } else {
                r.result.ok_or(RpcError::MissingResult)
            };
            if by_id.insert(id, entry).is_some() {
                return Err(RpcError::ResponseIdMismatch {
                    expected: base_id,
                    got: Some(id),
                });
            }
        }

        let mut ordered = Vec::with_capacity(expected_len);
        for i in 0..expected_len {
            let id = base_id + i as u64;
            ordered.push(by_id.remove(&id).unwrap_or(Err(RpcError::MissingResult)));
        }
        Ok(ordered)
    }

    // -------------------------------------------------------------------------
    // Blockchain RPCs
    // -------------------------------------------------------------------------

    /// Calls `getblockchaininfo`.
    pub async fn get_blockchain_info(&self) -> Result<BlockchainInfo, RpcError> {
        self.call("getblockchaininfo", &[]).await
    }

    /// Calls `getblockcount`.
    pub async fn get_block_count(&self) -> Result<u64, RpcError> {
        self.call("getblockcount", &[]).await
    }

    /// Calls `getbestblockhash`.
    pub async fn get_best_block_hash(&self) -> Result<BlockHash, RpcError> {
        self.call("getbestblockhash", &[]).await
    }

    /// Calls `getblockhash <height>`.
    pub async fn get_block_hash(&self, height: u64) -> Result<BlockHash, RpcError> {
        self.call("getblockhash", &[json!(height)]).await
    }

    /// Calls `getblockheader <hash> true` and returns verbose header metadata.
    pub async fn get_block_header_info(
        &self,
        hash: &BlockHash,
    ) -> Result<BlockHeaderInfo, RpcError> {
        self.call("getblockheader", &[json!(hash.to_string()), json!(true)])
            .await
    }

    /// Calls `getblockheader <hash> false` and decodes the consensus [`BlockHeader`].
    pub async fn get_block_header_raw(
        &self,
        hash: &BlockHash,
        network: Network,
    ) -> Result<BlockHeader, RpcError> {
        let hex_str: String = self
            .call("getblockheader", &[json!(hash.to_string()), json!(false)])
            .await?;
        let bytes = decode_hex(&hex_str)?;
        let mut slice = bytes.as_slice();
        let header = BlockHeader::decode_for_network(&mut slice, network, false)?;
        if !slice.is_empty() {
            return Err(RpcError::ConsensusDecode(EncodeError::TrailingBytes(
                slice.len(),
            )));
        }
        Ok(header)
    }

    /// Calls `getblock <hash> 0` and decodes the full consensus [`Block`].
    pub async fn get_block_raw(
        &self,
        hash: &BlockHash,
        network: Network,
    ) -> Result<Block, RpcError> {
        let hex_str: String = self
            .call("getblock", &[json!(hash.to_string()), json!(0)])
            .await?;
        let bytes = decode_hex(&hex_str)?;
        let mut slice = bytes.as_slice();
        let block = Block::decode_for_network(&mut slice, network)?;
        if !slice.is_empty() {
            return Err(RpcError::ConsensusDecode(EncodeError::TrailingBytes(
                slice.len(),
            )));
        }
        Ok(block)
    }

    /// Calls `getmempoolinfo`.
    pub async fn get_mempool_info(&self) -> Result<MempoolInfo, RpcError> {
        self.call("getmempoolinfo", &[]).await
    }

    /// Calls `getrawmempool false`.
    pub async fn get_raw_mempool(&self) -> Result<Vec<Txid>, RpcError> {
        self.call("getrawmempool", &[json!(false)]).await
    }

    /// Calls `gettxout <txid> <vout> <include_mempool>`.
    ///
    /// Returns `Ok(None)` when the UTXO is spent or unknown.
    pub async fn get_tx_out(
        &self,
        txid: &Txid,
        vout: u32,
        include_mempool: bool,
    ) -> Result<Option<TxOutInfo>, RpcError> {
        let value = self
            .call_raw(
                "gettxout",
                &[json!(txid.to_string()), json!(vout), json!(include_mempool)],
            )
            .await?;
        if value.is_null() {
            Ok(None)
        } else {
            Ok(Some(serde_json::from_value(value)?))
        }
    }

    /// Calls `invalidateblock <hash>` to mark a block and its descendants invalid (regtest/reorg testing).
    pub async fn invalidate_block(&self, hash: &BlockHash) -> Result<(), RpcError> {
        let _ = self
            .call_raw("invalidateblock", &[json!(hash.to_string())])
            .await?;
        Ok(())
    }

    /// Calls `reconsiderblock <hash>` to remove invalidity status from a block and its descendants.
    pub async fn reconsider_block(&self, hash: &BlockHash) -> Result<(), RpcError> {
        let _ = self
            .call_raw("reconsiderblock", &[json!(hash.to_string())])
            .await?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Raw transaction RPCs
    // -------------------------------------------------------------------------

    /// Calls `getrawtransaction <txid> false` and returns the hex-encoded transaction.
    pub async fn get_raw_transaction_hex(&self, txid: &Txid) -> Result<String, RpcError> {
        self.call(
            "getrawtransaction",
            &[json!(txid.to_string()), json!(false)],
        )
        .await
    }

    /// Calls `getrawtransaction <txid> false` and decodes the consensus [`Transaction`].
    pub async fn get_raw_transaction(&self, txid: &Txid) -> Result<Transaction, RpcError> {
        let hex_str = self.get_raw_transaction_hex(txid).await?;
        let bytes = decode_hex(&hex_str)?;
        Ok(deserialize(&bytes)?)
    }

    /// Calls `sendrawtransaction <hex> <allow_high_fees>` and returns the accepted [`Txid`].
    pub async fn send_raw_transaction_hex(
        &self,
        tx_hex: &str,
        allow_high_fees: bool,
    ) -> Result<Txid, RpcError> {
        self.call(
            "sendrawtransaction",
            &[json!(tx_hex), json!(allow_high_fees)],
        )
        .await
    }

    /// Serializes `tx` and broadcasts it via `sendrawtransaction`.
    pub async fn send_raw_transaction(
        &self,
        tx: &Transaction,
        allow_high_fees: bool,
    ) -> Result<Txid, RpcError> {
        let tx_hex = encode_hex(&try_serialize(tx)?);
        self.send_raw_transaction_hex(&tx_hex, allow_high_fees)
            .await
    }

    // -------------------------------------------------------------------------
    // Mining & Regtest RPCs
    // -------------------------------------------------------------------------

    /// Calls `getmininginfo`.
    pub async fn get_mining_info(&self) -> Result<MiningInfo, RpcError> {
        self.call("getmininginfo", &[]).await
    }

    /// Calls `generate <nblocks>` (regtest/testing helper).
    pub async fn generate(&self, nblocks: u32) -> Result<Vec<BlockHash>, RpcError> {
        self.call("generate", &[json!(nblocks)]).await
    }

    /// Calls `generatetoaddress <nblocks> <address>`.
    pub async fn generate_to_address(
        &self,
        nblocks: u32,
        address: &str,
    ) -> Result<Vec<BlockHash>, RpcError> {
        self.call("generatetoaddress", &[json!(nblocks), json!(address)])
            .await
    }

    /// Serializes `block` and submits it via `submitblock`.
    ///
    /// Returns `Ok(None)` on acceptance or `Ok(Some(reason))` if rejected by `firod`.
    pub async fn submit_block(&self, block: &Block) -> Result<Option<String>, RpcError> {
        let raw = try_serialize(block)?;
        let hex_str = encode_hex(&raw);
        let val = self.call_raw("submitblock", &[json!(hex_str)]).await?;
        if val.is_null() {
            Ok(None)
        } else {
            Ok(Some(serde_json::from_value(val)?))
        }
    }

    // -------------------------------------------------------------------------
    // Network RPCs
    // -------------------------------------------------------------------------

    /// Calls `getnetworkinfo`.
    pub async fn get_network_info(&self) -> Result<NetworkInfo, RpcError> {
        self.call("getnetworkinfo", &[]).await
    }

    /// Calls `getconnectioncount`.
    pub async fn get_connection_count(&self) -> Result<u64, RpcError> {
        self.call("getconnectioncount", &[]).await
    }

    /// Calls `getpeerinfo`.
    pub async fn get_peer_info(&self) -> Result<Vec<PeerInfo>, RpcError> {
        self.call("getpeerinfo", &[]).await
    }

    // -------------------------------------------------------------------------
    // Evolution / Masternode / LLMQ / Spork RPCs
    // -------------------------------------------------------------------------

    /// Calls `protx list <list_type> <detailed> [height]`.
    pub async fn protx_list(
        &self,
        list_type: &str,
        detailed: bool,
        height: Option<u32>,
    ) -> Result<Value, RpcError> {
        let mut params = vec![json!("list"), json!(list_type), json!(detailed)];
        if let Some(h) = height {
            params.push(json!(h));
        }
        self.call_raw("protx", &params).await
    }

    /// Calls `protx info <pro_tx_hash>`.
    pub async fn protx_info(&self, pro_tx_hash: &Txid) -> Result<Value, RpcError> {
        self.call_raw("protx", &[json!("info"), json!(pro_tx_hash.to_string())])
            .await
    }

    /// Calls `protx diff <base_height> <block_height>`.
    pub async fn protx_diff(&self, base_height: u32, block_height: u32) -> Result<Value, RpcError> {
        self.call_raw(
            "protx",
            &[json!("diff"), json!(base_height), json!(block_height)],
        )
        .await
    }

    /// Calls `quorum list [count]`.
    pub async fn quorum_list(&self, count: Option<u32>) -> Result<Value, RpcError> {
        let mut params = vec![json!("list")];
        if let Some(c) = count {
            params.push(json!(c));
        }
        self.call_raw("quorum", &params).await
    }

    /// Calls `quorum info <llmq_type> <quorum_hash> [include_sk_share]`.
    pub async fn quorum_info(
        &self,
        llmq_type: u8,
        quorum_hash: &Uint256,
        include_sk_share: bool,
    ) -> Result<Value, RpcError> {
        self.call_raw(
            "quorum",
            &[
                json!("info"),
                json!(llmq_type),
                json!(quorum_hash.to_string()),
                json!(include_sk_share),
            ],
        )
        .await
    }

    /// Calls `quorum hasrecsig <llmq_type> <id> <msg_hash>`.
    pub async fn quorum_has_recsig(
        &self,
        llmq_type: u8,
        id: &Uint256,
        msg_hash: &Uint256,
    ) -> Result<bool, RpcError> {
        self.call(
            "quorum",
            &[
                json!("hasrecsig"),
                json!(llmq_type),
                json!(id.to_string()),
                json!(msg_hash.to_string()),
            ],
        )
        .await
    }

    /// Calls `spork list` (Firo Core `src/rpc/rpcevo.cpp:1283` subcommand for active sporks).
    pub async fn spork_list(&self) -> Result<Value, RpcError> {
        self.call_raw("spork", &[json!("list")]).await
    }

    /// Alias for [`Self::spork_list`] calling `spork list` (matching `firod v0.14.18.2`).
    pub async fn spork_show(&self) -> Result<Value, RpcError> {
        self.spork_list().await
    }

    /// Calls `znode count`.
    pub async fn znode_count(&self) -> Result<Value, RpcError> {
        self.call_raw("znode", &[json!("count")]).await
    }

    // -------------------------------------------------------------------------
    // Spark & Spark Names RPCs
    // -------------------------------------------------------------------------

    /// Calls `getnewsparkaddress` (`firod` returns a 1-element JSON array `["sm1..."]`).
    pub async fn get_new_spark_address(&self) -> Result<String, RpcError> {
        match self
            .call::<StringOrSingleArray>("getnewsparkaddress", &[])
            .await?
        {
            StringOrSingleArray::Single(s) => Ok(s),
            StringOrSingleArray::Array(mut arr) if arr.len() == 1 => Ok(arr.remove(0)),
            StringOrSingleArray::Array(_) => Err(RpcError::MissingResult),
        }
    }

    /// Calls `getsparkdefaultaddress` (`firod` returns a 1-element JSON array `["sm1..."]`).
    pub async fn get_spark_default_address(&self) -> Result<String, RpcError> {
        match self
            .call::<StringOrSingleArray>("getsparkdefaultaddress", &[])
            .await?
        {
            StringOrSingleArray::Single(s) => Ok(s),
            StringOrSingleArray::Array(mut arr) if arr.len() == 1 => Ok(arr.remove(0)),
            StringOrSingleArray::Array(_) => Err(RpcError::MissingResult),
        }
    }

    /// Calls `getallsparkaddresses`, returning addresses ordered by numeric diversifier
    /// (`firod` returns a JSON object `{"0": "sm1...", "1": "sm1..."}`).
    pub async fn get_all_spark_addresses(&self) -> Result<Vec<String>, RpcError> {
        match self
            .call::<SparkAddressList>("getallsparkaddresses", &[])
            .await?
        {
            SparkAddressList::Array(v) => Ok(v),
            SparkAddressList::Map(m) => {
                let mut pairs: Vec<(i64, String, String)> = m
                    .into_iter()
                    .map(|(k, v)| (k.parse::<i64>().unwrap_or(i64::MAX), k, v))
                    .collect();
                pairs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                Ok(pairs.into_iter().map(|(_, _, addr)| addr).collect())
            }
        }
    }

    /// Calls `getallsparkaddresses` and returns the `(diversifier -> address)` map directly.
    pub async fn get_all_spark_addresses_map(&self) -> Result<BTreeMap<i32, String>, RpcError> {
        let raw: BTreeMap<String, String> = self.call("getallsparkaddresses", &[]).await?;
        let mut out = BTreeMap::new();
        for (k, v) in raw {
            let div = k.parse::<i32>().map_err(|_| {
                RpcError::InvalidParameter(format!("invalid diversifier key in RPC response: {k}"))
            })?;
            out.insert(div, v);
        }
        Ok(out)
    }

    /// Calls `getsparkbalance`.
    pub async fn get_spark_balance(&self) -> Result<SparkBalance, RpcError> {
        self.call("getsparkbalance", &[]).await
    }

    /// Calls `getsparkaddressbalance <address>`.
    pub async fn get_spark_address_balance(&self, address: &str) -> Result<SparkBalance, RpcError> {
        self.call("getsparkaddressbalance", &[json!(address)]).await
    }

    /// Calls `mintspark` with `{"address": {"amount": n, "memo": ""}}` (matching `firod v0.14.18.2`).
    pub async fn mint_spark(&self, outputs: &[(&str, f64)]) -> Result<Value, RpcError> {
        let with_memos: Vec<(&str, f64, &str)> =
            outputs.iter().map(|&(addr, amt)| (addr, amt, "")).collect();
        self.mint_spark_with_memos(&with_memos).await
    }

    /// Calls `mintspark` with `{"address": {"amount": n, "memo": "..."}}` entries.
    pub async fn mint_spark_with_memos(
        &self,
        outputs: &[(&str, f64, &str)],
    ) -> Result<Value, RpcError> {
        let mut map = serde_json::Map::with_capacity(outputs.len());
        for &(addr, amount, memo) in outputs {
            if !amount.is_finite() || amount <= 0.0 {
                return Err(RpcError::InvalidParameter(format!(
                    "mint_spark amount for {addr} must be finite and positive, got {amount}"
                )));
            }
            let mut entry = serde_json::Map::new();
            entry.insert("amount".to_string(), json!(amount));
            if !memo.is_empty() {
                entry.insert("memo".to_string(), json!(memo));
            }
            if map.insert(addr.to_string(), Value::Object(entry)).is_some() {
                return Err(RpcError::InvalidParameter(format!(
                    "duplicate destination address in mint_spark: {addr}"
                )));
            }
        }
        self.call_raw("mintspark", &[Value::Object(map)]).await
    }

    /// Calls `spendspark` with recipient objects (`amount`, optional `memo`, mandatory
    /// `subtractFee` boolean matching `firod v0.14.18.2`).
    pub async fn spend_spark(&self, recipients: &[SparkSpendRecipient]) -> Result<Value, RpcError> {
        let mut map = serde_json::Map::with_capacity(recipients.len());
        for r in recipients {
            if !r.amount.is_finite() || r.amount <= 0.0 {
                return Err(RpcError::InvalidParameter(format!(
                    "spend_spark amount for {} must be finite and positive, got {}",
                    r.address, r.amount
                )));
            }
            let mut entry = serde_json::Map::new();
            entry.insert("amount".to_string(), json!(r.amount));
            if let Some(memo) = &r.memo {
                entry.insert("memo".to_string(), json!(memo));
            }
            entry.insert(
                "subtractFee".to_string(),
                json!(r.subtract_fee_from_amount.unwrap_or(false)),
            );
            if map
                .insert(r.address.clone(), Value::Object(entry))
                .is_some()
            {
                return Err(RpcError::InvalidParameter(format!(
                    "duplicate destination address in spend_spark: {}",
                    r.address
                )));
            }
        }
        self.call_raw("spendspark", &[Value::Object(map)]).await
    }

    /// Calls `listsparkmints`.
    pub async fn list_spark_mints(&self) -> Result<Value, RpcError> {
        self.call_raw("listsparkmints", &[]).await
    }

    /// Calls `listunspentsparkmints`.
    pub async fn list_unspent_spark_mints(&self) -> Result<Value, RpcError> {
        self.call_raw("listunspentsparkmints", &[]).await
    }

    /// Calls `getsparkanonymityset <coin_group_id> <start_block_hash>` (mobile/light-wallet RPC).
    ///
    /// Passes an empty string `""` for `start_block_hash` when `None` to fetch the full set.
    pub async fn get_spark_anonymity_set(
        &self,
        coin_group_id: u32,
        start_block_hash: Option<&BlockHash>,
    ) -> Result<Value, RpcError> {
        let start = start_block_hash
            .map(ToString::to_string)
            .unwrap_or_default();
        self.call_raw(
            "getsparkanonymityset",
            &[json!(coin_group_id.to_string()), json!(start)],
        )
        .await
    }

    /// Calls `getsparkanonymitysetmeta <coin_group_id>`.
    pub async fn get_spark_anonymity_set_meta(
        &self,
        coin_group_id: u32,
    ) -> Result<Value, RpcError> {
        self.call_raw(
            "getsparkanonymitysetmeta",
            &[json!(coin_group_id.to_string())],
        )
        .await
    }

    /// Calls `getsparkanonymitysetsector <coin_group_id> <latest_coin_id> <sector_index>`
    /// (paginated light-wallet cover-set RPC).
    pub async fn get_spark_anonymity_set_sector(
        &self,
        coin_group_id: u32,
        latest_coin_id: u32,
        sector_index: u32,
    ) -> Result<Value, RpcError> {
        self.call_raw(
            "getsparkanonymitysetsector",
            &[
                json!(coin_group_id.to_string()),
                json!(latest_coin_id.to_string()),
                json!(sector_index.to_string()),
            ],
        )
        .await
    }

    /// Calls `getsparklatestcoinid`, returning `Ok(None)` when `firod` reports `-1`
    /// (no Spark coins minted on chain yet).
    pub async fn get_spark_latest_coin_id_opt(&self) -> Result<Option<u32>, RpcError> {
        let raw: i64 = self.call("getsparklatestcoinid", &[]).await?;
        if raw == -1 {
            return Ok(None);
        }
        u32::try_from(raw).map(Some).map_err(|_| {
            RpcError::InvalidParameter(format!("unexpected Spark coin group ID {raw}"))
        })
    }

    /// Calls `getsparklatestcoinid` (`firod` returns `-1` when no Spark coins exist yet,
    /// mapped here to [`RpcError::Rpc`]; see [`Self::get_spark_latest_coin_id_opt`] for `Option<u32>`).
    pub async fn get_spark_latest_coin_id(&self) -> Result<u32, RpcError> {
        self.get_spark_latest_coin_id_opt()
            .await?
            .ok_or_else(|| RpcError::Rpc {
                code: -1,
                message: "no Spark coins minted yet (getsparklatestcoinid returned -1)".to_string(),
            })
    }

    /// Calls `getusedcoinstags "<start_number>"` (`firod` `src/rpc/misc.cpp:1352` requires
    /// a single decimal string specifying how many tags the caller already has, returning an
    /// array of `[tag_hex, txid_hex]` pairs).
    pub async fn get_used_coin_tags(&self, start_number: u64) -> Result<Value, RpcError> {
        self.call_raw("getusedcoinstags", &[json!(start_number.to_string())])
            .await
    }

    /// Typed wrapper around `getusedcoinstags "<start_number>"` parsing `firod`'s
    /// `[[tag_hex, txid_hex], ...]` array.
    pub async fn get_used_coin_tags_with_txids(
        &self,
        start_number: u64,
    ) -> Result<Vec<(String, Txid)>, RpcError> {
        self.call("getusedcoinstags", &[json!(start_number.to_string())])
            .await
    }

    /// Calls `getsparknamedata <name>` (accepting either `"alice"` or `"@alice"`).
    pub async fn get_spark_name_data(&self, name: &str) -> Result<SparkNameData, RpcError> {
        let clean = name.strip_prefix('@').unwrap_or(name);
        self.call("getsparknamedata", &[json!(clean)]).await
    }

    /// Calls `getsparknames`, returning the list of registered Spark name strings
    /// (parsing `firod`'s array of `{name, address, validUntil, additionalInfo}` objects).
    pub async fn get_spark_names(&self) -> Result<Vec<String>, RpcError> {
        match self.call::<SparkNamesList>("getsparknames", &[]).await? {
            SparkNamesList::Entries(entries) => Ok(entries.into_iter().map(|e| e.name).collect()),
            SparkNamesList::Strings(names) => Ok(names),
        }
    }

    /// Calls `getsparknames` and returns full [`SparkNameEntry`] metadata records.
    pub async fn get_spark_name_entries(
        &self,
        only_own: bool,
    ) -> Result<Vec<SparkNameEntry>, RpcError> {
        self.call("getsparknames", &[json!(only_own)]).await
    }

    /// Calls `registersparkname <name> <spark_address> <valid_years> [additional_info]`.
    pub async fn register_spark_name(
        &self,
        name: &str,
        spark_address: &str,
        valid_years: u32,
        additional_info: Option<&str>,
    ) -> Result<Value, RpcError> {
        let mut params = vec![json!(name), json!(spark_address), json!(valid_years)];
        if let Some(info) = additional_info {
            params.push(json!(info));
        }
        self.call_raw("registersparkname", &params).await
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(s: &str) -> Result<Vec<u8>, RpcError> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err(RpcError::HexDecode("odd hex string length".to_string()));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, RpcError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(RpcError::HexDecode(format!("invalid hex byte: 0x{b:02x}"))),
    }
}

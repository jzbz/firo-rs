//! Async JSON-RPC client for `firod`.
//!
//! Covers standard blockchain, raw transaction, mining, and network RPCs alongside
//! Firo-specific Evolution (`protx`, `quorum`, `spork`, `znode`), Spark (`mintspark`,
//! `spendspark`, `getsparkbalance`, light-wallet anonymity set queries), and Spark Names
//! (`getsparknamedata`, `getsparknames`, `registersparkname`) endpoints.
//!
//! # Examples
//!
//! ```
//! use firo_rs::primitives::Network;
//! use firo_rs::rpc::{FiroRpcClient, RpcAuth};
//!
//! let auth = RpcAuth::user_pass("firouser", "firopass");
//! let client = FiroRpcClient::for_local_network(Network::Mainnet, auth).unwrap();
//! assert_eq!(client.url(), "http://127.0.0.1:8888");
//! ```

pub mod auth;
pub mod client;
pub mod error;
pub mod types;

pub use auth::{RpcAuth, default_cookie_path};
pub use client::FiroRpcClient;
pub use error::RpcError;
pub use types::{
    BlockHeaderInfo, BlockchainInfo, MempoolInfo, MiningInfo, NetworkInfo, PeerInfo, SparkBalance,
    SparkNameData, SparkNameEntry, SparkSpendRecipient, TxOutInfo, TxOutScriptPubKey,
};

#[cfg(test)]
mod tests {
    use crate::primitives::encoding::serialize;
    use crate::primitives::{Block, Network};
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::vec;
    use alloc::vec::Vec;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// Spawns a single-shot local HTTP/1.1 mock JSON-RPC server that verifies the Basic Auth
    /// header and responds to `firod` requests.
    async fn spawn_mock_server(
        expected_auth: &'static str,
        handler: impl Fn(Value) -> (u16, Value) + Send + Sync + 'static,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = std::sync::Arc::new(handler);

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = stream.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let headers_str = String::from_utf8_lossy(&buf[..header_end]);
                    assert!(
                        headers_str
                            .lines()
                            .any(|l| l
                                .eq_ignore_ascii_case(&format!("authorization: {expected_auth}"))),
                        "missing/mismatched auth header: {headers_str}"
                    );
                    let content_len: usize = headers_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);

                    while buf.len() < header_end + content_len {
                        let n = stream.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }

                    let req_json: Value =
                        serde_json::from_slice(&buf[header_end..header_end + content_len]).unwrap();
                    let (status, resp_json) = handler(req_json);
                    let body = serde_json::to_vec(&resp_json).unwrap();
                    let reason = if status == 200 {
                        "OK"
                    } else {
                        "Internal Server Error"
                    };
                    let reply = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                });
            }
        });

        format!("http://{addr}")
    }

    #[tokio::test]
    async fn mock_rpc_single_batch_raw_block_and_error() {
        let auth = RpcAuth::user_pass("firouser", "firopass");
        let expected_hdr = auth.authorization_header().unwrap().unwrap();
        let expected_hdr_static: &'static str = Box::leak(expected_hdr.into_boxed_str());

        let genesis = Block::genesis(Network::Mainnet);
        let genesis_hash = genesis.block_hash();
        let genesis_hex = serialize(&genesis)
            .iter()
            .fold(String::new(), |mut acc, b| {
                use std::fmt::Write;
                let _ = write!(acc, "{b:02x}");
                acc
            });

        let genesis_hash_str = genesis_hash.to_string();
        let url = spawn_mock_server(expected_hdr_static, move |req| {
            if let Some(arr) = req.as_array() {
                let mut replies = Vec::new();
                for item in arr {
                    let id = item["id"].as_u64().unwrap();
                    let method = item["method"].as_str().unwrap();
                    let res = match method {
                        "getblockcount" => json!({"id": id, "result": 900_000, "error": null}),
                        "getsparklatestcoinid" => json!({"id": id, "result": 42, "error": null}),
                        _ => json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
                    };
                    replies.push(res);
                }
                return (200, Value::Array(replies));
            }

            let id = req["id"].as_u64().unwrap();
            let method = req["method"].as_str().unwrap();
            match method {
                "getsparkbalance" => (
                    200,
                    json!({
                        "id": id,
                        "result": {
                            "availableBalance": 123_456_789u64,
                            "unconfirmedBalance": 50_000u64,
                            "fullBalance": 123_506_789u64
                        },
                        "error": null
                    }),
                ),
                "getsparknamedata" => (
                    200,
                    json!({
                        "id": id,
                        "result": {
                            "address": "sm1exampleaddress",
                            "validUntil": 1_200_000u64,
                            "additionalInfo": "firo-rs"
                        },
                        "error": null
                    }),
                ),
                "getblock" => (
                    200,
                    json!({
                        "id": id,
                        "result": genesis_hex,
                        "error": null
                    }),
                ),
                "getblockchaininfo" => (
                    200,
                    json!({
                        "id": id,
                        "result": {
                            "chain": "main",
                            "blocks": 900_000,
                            "headers": 900_000,
                            "bestblockhash": genesis_hash_str,
                            "difficulty": 42_000.5
                        },
                        "error": null
                    }),
                ),
                _ => (
                    500,
                    json!({
                        "id": id,
                        "result": null,
                        "error": {"code": -5, "message": "No such mempool or blockchain transaction"}
                    }),
                ),
            }
        })
        .await;

        let client = FiroRpcClient::new(url, auth).unwrap();

        let info = client.get_blockchain_info().await.unwrap();
        assert_eq!(info.chain, "main");
        assert_eq!(info.blocks, 900_000);
        assert_eq!(info.bestblockhash, genesis_hash);

        let bal = client.get_spark_balance().await.unwrap();
        assert_eq!(bal.available_balance, 123_456_789);
        assert_eq!(bal.full_balance, 123_506_789);

        let name = client.get_spark_name_data("alice").await.unwrap();
        assert_eq!(name.address, "sm1exampleaddress");
        assert_eq!(name.valid_until, 1_200_000);

        let decoded_block = client
            .get_block_raw(&genesis_hash, Network::Mainnet)
            .await
            .unwrap();
        assert_eq!(decoded_block.block_hash(), genesis_hash);

        // Structured RPC error on HTTP 500
        let err = client.call_raw("unknownmethod", &[]).await.unwrap_err();
        assert!(matches!(err, RpcError::Rpc { code: -5, .. }));

        // Batch call preserving order and mixing Ok/Err
        let batch = client
            .batch(&[
                ("getblockcount", vec![]),
                ("getsparklatestcoinid", vec![]),
                ("nosuchmethod", vec![]),
            ])
            .await
            .unwrap();
        assert_eq!(batch.len(), 3);
        assert_eq!(batch[0].as_ref().unwrap().as_u64(), Some(900_000));
        assert_eq!(batch[1].as_ref().unwrap().as_u64(), Some(42));
        assert!(matches!(batch[2], Err(RpcError::Rpc { code: -32601, .. })));
    }

    #[test]
    fn cookie_file_auth_and_default_paths() {
        let dir = std::env::temp_dir().join(format!("firo-rpc-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cookie_path = default_cookie_path(&dir, Network::Mainnet);
        std::fs::write(&cookie_path, "__cookie__:secret_token_123\n").unwrap();

        let auth = RpcAuth::cookie_file(&cookie_path);
        let hdr = auth.authorization_header().unwrap().unwrap();
        assert_eq!(
            hdr,
            RpcAuth::user_pass("__cookie__", "secret_token_123")
                .authorization_header()
                .unwrap()
                .unwrap()
        );
        assert_eq!(
            default_cookie_path(&dir, Network::Testnet),
            dir.join("testnet3").join(".cookie")
        );
        assert_eq!(
            default_cookie_path(&dir, Network::Regtest),
            dir.join("regtest").join(".cookie")
        );

        let _ = std::fs::remove_file(&cookie_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[tokio::test]
    async fn spark_latest_coin_id_minus_one_at_name_prefix_and_url_redaction() {
        let auth = RpcAuth::user_pass("firouser", "firopass");
        let expected_hdr = auth.authorization_header().unwrap().unwrap();
        let expected_hdr_static: &'static str = Box::leak(expected_hdr.into_boxed_str());

        let url = spawn_mock_server(expected_hdr_static, move |req| {
            let id = req["id"].as_u64().unwrap();
            let method = req["method"].as_str().unwrap();
            let params = req["params"].as_array().unwrap();
            match method {
                "getsparklatestcoinid" => (200, json!({"id": id, "result": -1, "error": null})),
                "getsparknamedata" => {
                    assert_eq!(params[0].as_str(), Some("alice"));
                    (
                        200,
                        json!({"id": id, "result": {"address": "sm1alice", "validUntil": 100, "additionalInfo": ""}, "error": null}),
                    )
                }
                _ => (500, json!({"id": id, "result": null, "error": {"code": -1, "message": "err"}})),
            }
        })
        .await;

        let client = FiroRpcClient::new(&url, auth.clone()).unwrap();
        assert_eq!(client.get_spark_latest_coin_id_opt().await.unwrap(), None);
        assert!(matches!(
            client.get_spark_latest_coin_id().await,
            Err(RpcError::Rpc { code: -1, .. })
        ));
        assert_eq!(
            client.get_spark_name_data("@alice").await.unwrap().address,
            "sm1alice"
        );

        // URL userinfo is redacted in Debug output.
        let url_with_creds = url.replacen("http://", "http://admin:topsecret@", 1);
        let cred_client = FiroRpcClient::new(url_with_creds, auth).unwrap();
        let dbg = format!("{cred_client:?}");
        assert!(!dbg.contains("topsecret"));
        assert!(dbg.contains("[REDACTED]@"));

        // Invalid UserPass characters and malformed cookies are rejected.
        assert!(
            RpcAuth::user_pass("bad:user", "pw")
                .authorization_header()
                .is_err()
        );
        assert!(
            RpcAuth::user_pass("user", "pw\n")
                .authorization_header()
                .is_err()
        );
        let dir = std::env::temp_dir().join(format!("firo-rpc-bad-cookie-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bad_cookie = dir.join(".cookie");
        for bad_contents in [":", "user:", ":pass", "user:pass\x07"] {
            std::fs::write(&bad_cookie, bad_contents).unwrap();
            assert!(matches!(
                RpcAuth::cookie_file(&bad_cookie).authorization_header(),
                Err(RpcError::InvalidCookieFormat)
            ));
        }
        let _ = std::fs::remove_file(&bad_cookie);
        let _ = std::fs::remove_dir(&dir);
    }

    #[tokio::test]
    async fn mint_and_spend_spark_reject_duplicate_addresses_and_invalid_amounts() {
        let auth = RpcAuth::user_pass("firouser", "firopass");
        let expected_hdr = auth.authorization_header().unwrap().unwrap();
        let expected_hdr_static: &'static str = Box::leak(expected_hdr.into_boxed_str());

        let url = spawn_mock_server(expected_hdr_static, move |req| {
            let id = req["id"].as_u64().unwrap();
            (200, json!({"id": id, "result": "ok", "error": null}))
        })
        .await;
        let client = FiroRpcClient::new(url, auth).unwrap();

        // Duplicate address in mint_spark must be rejected before RPC send.
        let err = client
            .mint_spark(&[("sm1alice", 1.0), ("sm1alice", 2.0)])
            .await
            .unwrap_err();
        assert!(
            matches!(err, RpcError::InvalidParameter(_)),
            "expected InvalidParameter for duplicate mint_spark address, got {err:?}"
        );

        // Non-finite / non-positive amounts in mint_spark must be rejected.
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, -1.0] {
            let err = client.mint_spark(&[("sm1alice", bad)]).await.unwrap_err();
            assert!(
                matches!(err, RpcError::InvalidParameter(_)),
                "expected InvalidParameter for mint_spark amount {bad}, got {err:?}"
            );
        }

        let recipient = |addr: &str, amount: f64| SparkSpendRecipient {
            address: addr.to_string(),
            amount,
            memo: None,
            subtract_fee_from_amount: None,
        };

        // Duplicate address in spend_spark must be rejected.
        let err = client
            .spend_spark(&[recipient("sm1bob", 1.0), recipient("sm1bob", 2.0)])
            .await
            .unwrap_err();
        assert!(
            matches!(err, RpcError::InvalidParameter(_)),
            "expected InvalidParameter for duplicate spend_spark address, got {err:?}"
        );

        // Non-finite / non-positive amounts in spend_spark must be rejected.
        for bad in [f64::NAN, f64::INFINITY, 0.0, -0.5] {
            let err = client
                .spend_spark(&[recipient("sm1bob", bad)])
                .await
                .unwrap_err();
            assert!(
                matches!(err, RpcError::InvalidParameter(_)),
                "expected InvalidParameter for spend_spark amount {bad}, got {err:?}"
            );
        }

        // Valid distinct positive outputs still succeed.
        assert!(
            client
                .mint_spark(&[("sm1alice", 1.0), ("sm1bob", 2.0)])
                .await
                .is_ok()
        );
        assert!(
            client
                .spend_spark(&[recipient("sm1alice", 1.0), recipient("sm1bob", 2.0)])
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn get_block_and_header_raw_reject_trailing_bytes() {
        let auth = RpcAuth::user_pass("firouser", "firopass");
        let expected_hdr = auth.authorization_header().unwrap().unwrap();
        let expected_hdr_static: &'static str = Box::leak(expected_hdr.into_boxed_str());

        let genesis = Block::genesis(Network::Mainnet);
        let genesis_hash = genesis.block_hash();
        let to_hex = |bytes: &[u8]| {
            bytes.iter().fold(String::new(), |mut acc, b| {
                use std::fmt::Write;
                let _ = write!(acc, "{b:02x}");
                acc
            })
        };
        let block_with_trailing = format!("{}deadbeef", to_hex(&serialize(&genesis)));
        let header_with_trailing = format!("{}cafe", to_hex(&serialize(&genesis.header)));

        let url = spawn_mock_server(expected_hdr_static, move |req| {
            let id = req["id"].as_u64().unwrap();
            let method = req["method"].as_str().unwrap();
            match method {
                "getblock" => (
                    200,
                    json!({"id": id, "result": block_with_trailing, "error": null}),
                ),
                "getblockheader" => (
                    200,
                    json!({"id": id, "result": header_with_trailing, "error": null}),
                ),
                _ => (500, json!({"id": id, "result": null, "error": null})),
            }
        })
        .await;

        let client = FiroRpcClient::new(url, auth).unwrap();
        let err_block = client
            .get_block_raw(&genesis_hash, Network::Mainnet)
            .await
            .unwrap_err();
        assert!(matches!(
            err_block,
            RpcError::ConsensusDecode(crate::primitives::EncodeError::TrailingBytes(4))
        ));
        let err_header = client
            .get_block_header_raw(&genesis_hash, Network::Mainnet)
            .await
            .unwrap_err();
        assert!(matches!(
            err_header,
            RpcError::ConsensusDecode(crate::primitives::EncodeError::TrailingBytes(2))
        ));
    }

    #[tokio::test]
    async fn rpc_auth_redacts_debug_and_client_validates_ids_and_redirects() {
        let auth = RpcAuth::user_pass("firouser", "super-secret-rpc-pw");
        let dbg = format!("{auth:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-rpc-pw"));

        let expected_hdr = auth.authorization_header().unwrap().unwrap();
        let expected_hdr_static: &'static str = Box::leak(expected_hdr.into_boxed_str());

        // Mock server returning a mismatched JSON-RPC response id for "wrongid" and HTTP 302 for "redir".
        let url = spawn_mock_server(expected_hdr_static, move |req| {
            let method = req["method"].as_str().unwrap_or("");
            match method {
                "wrongid" => (200, json!({"id": 999_999, "result": "ok", "error": null})),
                "redir" => (302, json!({"id": 1, "result": null, "error": null})),
                _ => (200, json!({"id": req["id"], "result": 1, "error": null})),
            }
        })
        .await;

        let client = FiroRpcClient::new(url, auth).unwrap();
        let client_dbg = format!("{client:?}");
        assert!(!client_dbg.contains("super-secret-rpc-pw"));

        assert!(matches!(
            client.call_raw("wrongid", &[]).await,
            Err(RpcError::ResponseIdMismatch {
                got: Some(999_999),
                ..
            })
        ));
        assert!(matches!(
            client.call_raw("redir", &[]).await,
            Err(RpcError::HttpStatus { status: 302, .. })
        ));
    }

    #[tokio::test]
    async fn batch_preserves_structured_json_rpc_errors_on_http_500() {
        let auth = RpcAuth::user_pass("firouser", "firopass");
        let expected_hdr = auth.authorization_header().unwrap().unwrap();
        let expected_hdr_static: &'static str = Box::leak(expected_hdr.into_boxed_str());

        let url = spawn_mock_server(expected_hdr_static, move |req| {
            let arr = req.as_array().unwrap();
            let first_method = arr[0]["method"].as_str().unwrap_or("");
            if first_method == "top_error" {
                (
                    500,
                    json!({"id": null, "result": null, "error": {"code": -28, "message": "Loading block index..."}}),
                )
            } else {
                let replies: Vec<Value> = arr
                    .iter()
                    .map(|item| {
                        json!({
                            "id": item["id"],
                            "result": null,
                            "error": {"code": -5, "message": "Not found"}
                        })
                    })
                    .collect();
                (500, Value::Array(replies))
            }
        })
        .await;

        let client = FiroRpcClient::new(url, auth).unwrap();
        let err = client.batch(&[("top_error", vec![])]).await.unwrap_err();
        assert!(matches!(err, RpcError::Rpc { code: -28, .. }));

        let res = client
            .batch(&[("gettxout", vec![]), ("getblock", vec![])])
            .await
            .unwrap();
        assert_eq!(res.len(), 2);
        assert!(matches!(res[0], Err(RpcError::Rpc { code: -5, .. })));
        assert!(matches!(res[1], Err(RpcError::Rpc { code: -5, .. })));
    }

    #[tokio::test]
    async fn firod_v0_14_18_2_spark_and_spork_rpc_schemas() {
        let auth = RpcAuth::user_pass("firouser", "firopass");
        let expected_hdr = auth.authorization_header().unwrap().unwrap();
        let expected_hdr_static: &'static str = Box::leak(expected_hdr.into_boxed_str());

        let url = spawn_mock_server(expected_hdr_static, move |req| {
            let id = req["id"].as_u64().unwrap();
            let method = req["method"].as_str().unwrap();
            let params = req["params"].as_array().unwrap();
            match method {
                "spork" => {
                    assert_eq!(params, &[json!("list")]);
                    (
                        200,
                        json!({"id": id, "result": {"SPORK_SPARK": 1}, "error": null}),
                    )
                }
                "getnewsparkaddress" => (
                    200,
                    json!({"id": id, "result": ["sm1newaddr"], "error": null}),
                ),
                "getsparkdefaultaddress" => (
                    200,
                    json!({"id": id, "result": ["sm1defaultaddr"], "error": null}),
                ),
                "getallsparkaddresses" => (
                    200,
                    json!({
                        "id": id,
                        "result": {"2": "sm1addr2", "0": "sm1addr0", "1": "sm1addr1"},
                        "error": null
                    }),
                ),
                "getsparkbalance" | "getsparkaddressbalance" => (
                    200,
                    json!({
                        "id": id,
                        "result": {
                            "availableBalance: ": 1000u64,
                            "unconfirmedBalance: ": 250u64,
                            "fullBalance: ": 1250u64
                        },
                        "error": null
                    }),
                ),
                "mintspark" => {
                    let obj = params[0].as_object().unwrap();
                    let entry = obj["sm1mint"].as_object().unwrap();
                    assert_eq!(entry["amount"].as_f64(), Some(2.5));
                    if let Some(m) = entry.get("memo") {
                        assert_eq!(m.as_str(), Some("hello"));
                    }
                    (200, json!({"id": id, "result": ["txid1"], "error": null}))
                }
                "spendspark" => {
                    let obj = params[0].as_object().unwrap();
                    let entry = obj["sm1dest"].as_object().unwrap();
                    assert_eq!(entry["amount"].as_f64(), Some(1.25));
                    assert_eq!(entry["subtractFee"].as_bool(), Some(false));
                    assert!(entry.get("subtractFeeFromAmount").is_none());
                    (200, json!({"id": id, "result": "spendtxid", "error": null}))
                }
                "getusedcoinstags" => {
                    assert_eq!(params, &[json!("42")]);
                    (200, json!({"id": id, "result": ["taghex"], "error": null}))
                }
                "getsparknames" => (
                    200,
                    json!({
                        "id": id,
                        "result": [{
                            "name": "alice",
                            "address": "sm1alice",
                            "validUntil": 1_500_000u64,
                            "additionalInfo": "bio"
                        }],
                        "error": null
                    }),
                ),
                "submitblock" => {
                    assert_ne!(params[0].as_str().unwrap(), "");
                    (200, json!({"id": id, "result": null, "error": null}))
                }
                _ => (
                    500,
                    json!({"id": id, "result": null, "error": {"code": -32601, "message": "unexpected"}}),
                ),
            }
        })
        .await;

        let client = FiroRpcClient::new(url, auth).unwrap();

        assert_eq!(client.spork_list().await.unwrap()["SPORK_SPARK"], 1);
        assert_eq!(client.spork_show().await.unwrap()["SPORK_SPARK"], 1);
        assert_eq!(client.get_new_spark_address().await.unwrap(), "sm1newaddr");
        assert_eq!(
            client.get_spark_default_address().await.unwrap(),
            "sm1defaultaddr"
        );
        assert_eq!(
            client.get_all_spark_addresses().await.unwrap(),
            vec!["sm1addr0", "sm1addr1", "sm1addr2"]
        );
        let addr_map = client.get_all_spark_addresses_map().await.unwrap();
        assert_eq!(addr_map.get(&0).map(String::as_str), Some("sm1addr0"));
        assert_eq!(addr_map.get(&2).map(String::as_str), Some("sm1addr2"));

        let bal = client.get_spark_balance().await.unwrap();
        assert_eq!(bal.available_balance, 1000);
        assert_eq!(bal.unconfirmed_balance, 250);
        assert_eq!(bal.full_balance, 1250);
        let addr_bal = client.get_spark_address_balance("sm1addr0").await.unwrap();
        assert_eq!(addr_bal, bal);

        client.mint_spark(&[("sm1mint", 2.5)]).await.unwrap();
        client
            .mint_spark_with_memos(&[("sm1mint", 2.5, "hello")])
            .await
            .unwrap();
        client
            .spend_spark(&[SparkSpendRecipient {
                address: "sm1dest".to_string(),
                amount: 1.25,
                memo: Some("memo".to_string()),
                subtract_fee_from_amount: None,
            }])
            .await
            .unwrap();
        let tags = client.get_used_coin_tags(42).await.unwrap();
        assert_eq!(tags, json!(["taghex"]));

        assert_eq!(client.get_spark_names().await.unwrap(), vec!["alice"]);
        let entries = client.get_spark_name_entries(false).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "alice");
        assert_eq!(entries[0].valid_until, 1_500_000);

        let genesis = Block::genesis(Network::Mainnet);
        assert_eq!(client.submit_block(&genesis).await.unwrap(), None);
    }

    #[tokio::test]
    async fn cookie_file_auth_async_matches_sync() {
        let dir =
            std::env::temp_dir().join(format!("firo-rpc-async-cookie-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cookie_path = default_cookie_path(&dir, Network::Mainnet);
        std::fs::write(&cookie_path, "__cookie__:async_token_456\n").unwrap();

        let auth = RpcAuth::cookie_file(&cookie_path);
        assert_eq!(
            auth.authorization_header_async().await.unwrap(),
            auth.authorization_header().unwrap()
        );

        let _ = std::fs::remove_file(&cookie_path);
        let _ = std::fs::remove_dir(&dir);
    }
}

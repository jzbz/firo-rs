//! Authentication mechanisms for `firod` JSON-RPC connections.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use std::fmt;
use std::path::{Path, PathBuf};

use crate::primitives::Network;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use std::io::Read as _;
use zeroize::{Zeroize, Zeroizing};

use crate::rpc::error::RpcError;

/// Maximum `.cookie` file size read from disk (4 KiB).
const MAX_COOKIE_FILE_BYTES: u64 = 4096;

/// Authentication credentials for a `firod` JSON-RPC endpoint.
#[derive(Clone, PartialEq, Eq)]
pub enum RpcAuth {
    /// No `Authorization` header (e.g. behind a reverse proxy or unauthenticated mock).
    None,
    /// HTTP Basic authentication using `rpcuser` and `rpcpassword`.
    UserPass {
        /// RPC username.
        username: String,
        /// RPC password.
        password: String,
    },
    /// Cookie-file authentication reading `username:password` from `firod`'s `.cookie` file.
    ///
    /// The file is read on each request so daemon restarts that regenerate `.cookie` work
    /// seamlessly without recreating the client.
    CookieFile(PathBuf),
}

impl fmt::Debug for RpcAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("RpcAuth::None"),
            Self::UserPass { username, .. } => f
                .debug_struct("RpcAuth::UserPass")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::CookieFile(path) => f.debug_tuple("RpcAuth::CookieFile").field(path).finish(),
        }
    }
}

impl Drop for RpcAuth {
    fn drop(&mut self) {
        if let Self::UserPass { password, .. } = self {
            password.zeroize();
        }
    }
}

impl RpcAuth {
    /// Convenience constructor for HTTP Basic `username`/`password` authentication.
    pub fn user_pass(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self::UserPass {
            username: username.into(),
            password: password.into(),
        }
    }

    /// Convenience constructor for `.cookie` file authentication.
    pub fn cookie_file(path: impl Into<PathBuf>) -> Self {
        Self::CookieFile(path.into())
    }

    /// Resolves the HTTP `Authorization` header value (`"Basic ..."`), if any.
    pub fn authorization_header(&self) -> Result<Option<String>, RpcError> {
        match self {
            Self::None => Ok(None),
            Self::UserPass { username, password } => {
                if username.contains(':')
                    || username.bytes().any(|b| b.is_ascii_control())
                    || password.bytes().any(|b| b.is_ascii_control())
                {
                    return Err(RpcError::InvalidParameter(
                        "RPC username/password contains invalid characters".to_string(),
                    ));
                }
                let mut raw = Zeroizing::new(format!("{username}:{password}"));
                let mut encoded = Zeroizing::new(STANDARD.encode(raw.as_bytes()));
                raw.zeroize();
                let header = format!("Basic {}", encoded.as_str());
                encoded.zeroize();
                Ok(Some(header))
            }
            Self::CookieFile(path) => {
                let meta = std::fs::metadata(path).map_err(RpcError::CookieIo)?;
                if !meta.is_file() {
                    return Err(RpcError::InvalidCookieFormat);
                }
                if meta.len() > MAX_COOKIE_FILE_BYTES {
                    return Err(RpcError::InvalidCookieFormat);
                }
                let file = std::fs::File::open(path).map_err(RpcError::CookieIo)?;
                let mut raw_bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
                file.take(MAX_COOKIE_FILE_BYTES + 1)
                    .read_to_end(&mut raw_bytes)
                    .map_err(RpcError::CookieIo)?;
                if raw_bytes.len() as u64 > MAX_COOKIE_FILE_BYTES {
                    return Err(RpcError::InvalidCookieFormat);
                }
                encode_cookie_bytes(&raw_bytes).map(Some)
            }
        }
    }

    /// Async counterpart to [`Self::authorization_header`] that uses `tokio::fs` for
    /// [`Self::CookieFile`] so async RPC calls never block Tokio worker threads.
    pub async fn authorization_header_async(&self) -> Result<Option<String>, RpcError> {
        use tokio::io::AsyncReadExt as _;
        match self {
            Self::None | Self::UserPass { .. } => self.authorization_header(),
            Self::CookieFile(path) => {
                let meta = tokio::fs::metadata(path)
                    .await
                    .map_err(RpcError::CookieIo)?;
                if !meta.is_file() || meta.len() > MAX_COOKIE_FILE_BYTES {
                    return Err(RpcError::InvalidCookieFormat);
                }
                let file = tokio::fs::File::open(path)
                    .await
                    .map_err(RpcError::CookieIo)?;
                let mut raw_bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
                file.take(MAX_COOKIE_FILE_BYTES + 1)
                    .read_to_end(&mut raw_bytes)
                    .await
                    .map_err(RpcError::CookieIo)?;
                if raw_bytes.len() as u64 > MAX_COOKIE_FILE_BYTES {
                    return Err(RpcError::InvalidCookieFormat);
                }
                encode_cookie_bytes(&raw_bytes).map(Some)
            }
        }
    }
}

fn encode_cookie_bytes(raw_bytes: &[u8]) -> Result<String, RpcError> {
    let text = core::str::from_utf8(raw_bytes).map_err(|_| RpcError::InvalidCookieFormat)?;
    let trimmed = text.trim();
    let Some((user, pass)) = trimmed.split_once(':') else {
        return Err(RpcError::InvalidCookieFormat);
    };
    if user.is_empty() || pass.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(RpcError::InvalidCookieFormat);
    }
    let encoded = Zeroizing::new(STANDARD.encode(trimmed.as_bytes()));
    Ok(format!("Basic {}", encoded.as_str()))
}

/// Computes the conventional `firod` `.cookie` file path inside `data_dir` for `network`.
pub fn default_cookie_path(data_dir: &Path, network: Network) -> PathBuf {
    match network {
        Network::Mainnet => data_dir.join(".cookie"),
        Network::Testnet => data_dir.join("testnet3").join(".cookie"),
        Network::Devnet => data_dir.join("devnet").join(".cookie"),
        Network::Regtest => data_dir.join("regtest").join(".cookie"),
    }
}

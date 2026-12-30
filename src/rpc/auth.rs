//! Authentication mechanisms for `firod` JSON-RPC connections.

use alloc::format;
use alloc::string::String;

use std::fmt;
use std::path::{Path, PathBuf};

use crate::primitives::Network;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroize;

use crate::rpc::error::RpcError;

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
                let mut raw = format!("{username}:{password}");
                let mut encoded = STANDARD.encode(raw.as_bytes());
                raw.zeroize();
                let header = format!("Basic {encoded}");
                encoded.zeroize();
                Ok(Some(header))
            }
            Self::CookieFile(path) => {
                let mut contents = std::fs::read_to_string(path).map_err(RpcError::CookieIo)?;
                let trimmed = contents.trim();
                let res = if trimmed.contains(':') {
                    let mut encoded = STANDARD.encode(trimmed.as_bytes());
                    let header = format!("Basic {encoded}");
                    encoded.zeroize();
                    Ok(Some(header))
                } else {
                    Err(RpcError::InvalidCookieFormat)
                };
                contents.zeroize();
                res
            }
        }
    }

    /// Async counterpart to [`Self::authorization_header`] that uses `tokio::fs` for
    /// [`Self::CookieFile`] so async RPC calls never block Tokio worker threads.
    pub async fn authorization_header_async(&self) -> Result<Option<String>, RpcError> {
        match self {
            Self::None | Self::UserPass { .. } => self.authorization_header(),
            Self::CookieFile(path) => {
                let mut contents = tokio::fs::read_to_string(path)
                    .await
                    .map_err(RpcError::CookieIo)?;
                let trimmed = contents.trim();
                let res = if trimmed.contains(':') {
                    let mut encoded = STANDARD.encode(trimmed.as_bytes());
                    let header = format!("Basic {encoded}");
                    encoded.zeroize();
                    Ok(Some(header))
                } else {
                    Err(RpcError::InvalidCookieFormat)
                };
                contents.zeroize();
                res
            }
        }
    }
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

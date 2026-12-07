//! Decoding configuration.

use crate::report::NetworkRef;

/// The testnet network passphrase.
pub const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
/// The public network passphrase.
pub const PUBLIC_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";

/// Which network to interpret the transaction against, and where to reach its RPC.
#[derive(Debug, Clone)]
pub struct NetworkConfig {
    /// Network passphrase.
    pub passphrase: String,
    /// A friendly label (`"testnet"`, `"public"`, `"custom"`).
    pub label: String,
    /// The Stellar RPC endpoint used by the `rpc` feature's client.
    pub rpc_url: String,
}

impl NetworkConfig {
    /// The public (mainnet) network, pointed at the given RPC URL.
    pub fn public(rpc_url: impl Into<String>) -> Self {
        NetworkConfig {
            passphrase: PUBLIC_PASSPHRASE.to_string(),
            label: "public".to_string(),
            rpc_url: rpc_url.into(),
        }
    }

    /// The testnet network, pointed at the given RPC URL.
    pub fn testnet(rpc_url: impl Into<String>) -> Self {
        NetworkConfig {
            passphrase: TESTNET_PASSPHRASE.to_string(),
            label: "testnet".to_string(),
            rpc_url: rpc_url.into(),
        }
    }

    /// A custom network.
    pub fn custom(passphrase: impl Into<String>, rpc_url: impl Into<String>) -> Self {
        NetworkConfig {
            passphrase: passphrase.into(),
            label: "custom".to_string(),
            rpc_url: rpc_url.into(),
        }
    }

    pub(crate) fn to_ref(&self) -> NetworkRef {
        NetworkRef {
            passphrase: self.passphrase.clone(),
            label: self.label.clone(),
        }
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        NetworkConfig::testnet("https://soroban-testnet.stellar.org")
    }
}

/// Options that control decoding.
#[derive(Debug, Clone)]
pub struct DecodeConfig {
    /// The network and RPC endpoint.
    pub network: NetworkConfig,

    /// Whether to include the raw, untyped simulation response in
    /// [`IntentReport::raw`](crate::report::IntentReport::raw).
    ///
    /// Defaults to `true` in this crate. A full simulation payload is heavy;
    /// fihan-service should default this to `false` and expose it as an opt-in
    /// request parameter.
    pub include_raw: bool,

    /// Whether to resolve custom (SEP-41) token decimals by calling each token's
    /// `decimals()` getter over the network.
    ///
    /// Defaults to `false`: it costs one extra `simulateTransaction` round-trip
    /// per distinct custom token, and only the `rpc`-featured `decode` /
    /// `decode_with` entry points honor it (the pure, network-free decoder
    /// cannot). Native and SAC-wrapped classic assets already carry decimals (7)
    /// without it.
    pub resolve_token_decimals: bool,
}

impl DecodeConfig {
    /// A config for the given network with defaults (`include_raw = true`,
    /// `resolve_token_decimals = false`).
    pub fn new(network: NetworkConfig) -> Self {
        DecodeConfig {
            network,
            include_raw: true,
            resolve_token_decimals: false,
        }
    }
}

impl Default for DecodeConfig {
    fn default() -> Self {
        DecodeConfig::new(NetworkConfig::default())
    }
}

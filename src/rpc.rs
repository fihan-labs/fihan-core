//! The `simulateTransaction` RPC client, behind a trait so decoding is testable
//! from fixtures with no network.
//!
//! This module is available only with the `rpc` feature. The pure, network-free
//! decoder ([`decode_from_rpc_json`](crate::decode_from_rpc_json)) is always
//! available and is what the test suite exercises.

use async_trait::async_trait;

use crate::config::DecodeConfig;
use crate::decode::{build_report, decimals, extract_result};
use crate::error::DecodeError;
use crate::report::IntentReport;

/// A source of `simulateTransaction` responses.
///
/// Implementations return the **full JSON-RPC response value** (the envelope with
/// `result`/`error`), leaving interpretation to the decoder. This keeps the trait
/// a thin transport seam: a test implementation can return a canned value.
#[async_trait]
pub trait SimulateTransaction {
    /// Simulate the given base64 transaction envelope and return the raw JSON-RPC
    /// response.
    async fn simulate(&self, envelope_xdr: &str) -> Result<serde_json::Value, DecodeError>;
}

/// A [`SimulateTransaction`] backed by `reqwest`.
pub struct ReqwestRpcClient {
    http: reqwest::Client,
    url: String,
}

impl ReqwestRpcClient {
    /// Build a client pointed at a Stellar RPC endpoint.
    pub fn new(url: impl Into<String>) -> Result<Self, DecodeError> {
        let http = reqwest::Client::builder()
            .build()
            .map_err(|e| DecodeError::Transport(e.to_string()))?;
        Ok(ReqwestRpcClient {
            http,
            url: url.into(),
        })
    }
}

#[async_trait]
impl SimulateTransaction for ReqwestRpcClient {
    async fn simulate(&self, envelope_xdr: &str) -> Result<serde_json::Value, DecodeError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "simulateTransaction",
            "params": { "transaction": envelope_xdr },
        });
        tracing::debug!(url = %self.url, "sending simulateTransaction");
        let resp = self
            .http
            .post(&self.url)
            .json(&body)
            .send()
            .await
            .map_err(|e| DecodeError::Transport(e.to_string()))?;
        let value = resp
            .json::<serde_json::Value>()
            .await
            .map_err(|e| DecodeError::Transport(e.to_string()))?;
        Ok(value)
    }
}

/// Simulate and decode a transaction, using the default reqwest client built from
/// `config.network.rpc_url`.
pub async fn decode(
    envelope_xdr: &str,
    config: &DecodeConfig,
) -> Result<IntentReport, DecodeError> {
    let client = ReqwestRpcClient::new(&config.network.rpc_url)?;
    decode_with(&client, envelope_xdr, config).await
}

/// Simulate and decode a transaction using a caller-provided client. Accepts any
/// [`SimulateTransaction`], including `&dyn SimulateTransaction` and test mocks.
pub async fn decode_with<C: SimulateTransaction + ?Sized>(
    client: &C,
    envelope_xdr: &str,
    config: &DecodeConfig,
) -> Result<IntentReport, DecodeError> {
    let value = client.simulate(envelope_xdr).await?;
    let result = extract_result(value)?;
    let mut report = build_report(envelope_xdr, result, config)?;
    if config.resolve_token_decimals {
        resolve_token_decimals(&mut report, client).await;
    }
    Ok(report)
}

/// Resolve custom (SEP-41) token decimals in place by calling each token's
/// read-only `decimals()` getter via `client`.
///
/// Best-effort: a token that does not implement `decimals()`, or whose lookup
/// fails, is simply left unresolved (`asset_decimals == None`) — it never fails
/// the surrounding decode. One `simulateTransaction` call per distinct custom
/// token whose decimals are not already known.
pub async fn resolve_token_decimals<C: SimulateTransaction + ?Sized>(
    report: &mut IntentReport,
    client: &C,
) {
    for contract in decimals::tokens_needing_decimals(report) {
        let Ok(envelope) = decimals::build_decimals_envelope(&contract) else {
            continue;
        };
        let Ok(value) = client.simulate(&envelope).await else {
            continue;
        };
        if let Some(d) = decimals::decimals_from_result_value(&value) {
            decimals::apply_decimals(report, &contract, d);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NetworkConfig;

    /// A mock client that returns a canned response — proving the full
    /// `decode_with` path works with no network.
    struct MockRpc(serde_json::Value);

    #[async_trait]
    impl SimulateTransaction for MockRpc {
        async fn simulate(&self, _envelope_xdr: &str) -> Result<serde_json::Value, DecodeError> {
            Ok(self.0.clone())
        }
    }

    #[tokio::test]
    async fn decode_with_mock_client_needs_no_network() {
        // A minimal successful response with no invocations needed from the body.
        let response = serde_json::json!({
            "jsonrpc": "2.0", "id": 1,
            "result": { "latestLedger": 10, "minResourceFee": "100", "events": [], "results": [] }
        });
        // A minimal valid envelope (an InvokeContract with no args is enough to parse).
        let envelope = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/nested_auth.envelope.txt"
        ))
        .unwrap();

        let client = MockRpc(response);
        let config = DecodeConfig::new(NetworkConfig::testnet("http://127.0.0.1:0"));
        let report = decode_with(&client, envelope.trim(), &config)
            .await
            .unwrap();
        assert_eq!(report.network.label, "testnet");
        assert_eq!(report.fee.min_resource_fee_stroops, Some(100));
    }

    #[tokio::test]
    async fn resolve_token_decimals_fills_custom_token() {
        use crate::report::{
            AssetRef, BalanceDirection, BalanceEffect, Confidence, Derivation, FeeEstimate,
            IntentReport, NetworkRef, ResourceUsage, RuntimeTrace, SimulationStatus,
        };

        let token = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
        let mut report = IntentReport {
            schema_version: crate::REPORT_SCHEMA_VERSION.to_string(),
            network: NetworkRef {
                passphrase: "p".into(),
                label: "testnet".into(),
            },
            summary: String::new(),
            source_account: "G...".into(),
            simulation: SimulationStatus::Success,
            fee: FeeEstimate {
                inclusion_fee_stroops: 0,
                min_resource_fee_stroops: None,
                total_estimated_stroops: None,
                note: String::new(),
            },
            resources: ResourceUsage::default(),
            invocations: vec![],
            authorizations: vec![],
            balance_effects: vec![BalanceEffect {
                address: "G...".into(),
                asset: AssetRef::contract_token(token),
                amount: "1".into(),
                direction: BalanceDirection::Debit,
                asset_decimals: None, // unknown for a custom token
                derivation: Derivation::SacEvent,
                confidence: Confidence::Medium,
                note: String::new(),
            }],
            runtime_trace: RuntimeTrace::default(),
            warnings: vec![],
            raw: None,
            disclaimer: String::new(),
        };

        // The mock answers any decimals() simulation with U32(7).
        let client = MockRpc(serde_json::json!({
            "result": { "results": [{ "xdr": "AAAAAwAAAAc=", "auth": [] }] }
        }));

        resolve_token_decimals(&mut report, &client).await;
        assert_eq!(report.balance_effects[0].asset_decimals, Some(7));
    }
}

//! A typed model of the `simulateTransaction` RPC response.
//!
//! This mirrors the fields documented at
//! <https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/simulateTransaction>.
//! It is used internally for decoding. The report's passthrough
//! ([`IntentReport::raw`](crate::report::IntentReport::raw)) is kept **untyped**
//! on purpose, so it survives fields modeled wrong here and fields a protocol
//! upgrade adds.

use serde::{Deserialize, Serialize};

/// A typed view of a `simulateTransaction` result object.
///
/// Fields are optional because the response shape depends on success/failure and
/// on the host function simulated. On error, `transaction_data`,
/// `min_resource_fee`, and `results` are absent and `error` is present.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulateTransactionResponse {
    /// Latest ledger sequence known to the RPC when it answered.
    #[serde(default)]
    pub latest_ledger: Option<u64>,
    /// Recommended minimum resource fee (stringified integer stroops).
    #[serde(default)]
    pub min_resource_fee: Option<String>,
    /// Base64 `SorobanTransactionData` to submit (footprint + resources).
    #[serde(default)]
    pub transaction_data: Option<String>,
    /// Base64 contract event XDR strings, ordered by emission.
    #[serde(default)]
    pub events: Option<Vec<String>>,
    /// Host-function results; at most one element for a valid Soroban tx.
    #[serde(default)]
    pub results: Option<Vec<SimulateHostFunctionResult>>,
    /// Ledger-entry diffs over the read-write footprint.
    #[serde(default)]
    pub state_changes: Option<Vec<LedgerEntryChange>>,
    /// Present when archived state must be restored first.
    #[serde(default)]
    pub restore_preamble: Option<RestorePreamble>,
    /// Present only when simulation failed.
    #[serde(default)]
    pub error: Option<String>,
    /// Best-effort cost breakdown (not part of the formal schema).
    #[serde(default)]
    pub cost: Option<Cost>,
}

/// One host-function result.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulateHostFunctionResult {
    /// Base64 return value (`ScVal`).
    pub xdr: String,
    /// Base64 `SorobanAuthorizationEntry` strings recomputed by simulation.
    #[serde(default)]
    pub auth: Vec<String>,
}

/// A single ledger-entry diff.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LedgerEntryChange {
    /// `"created"`, `"updated"`, or `"deleted"`.
    #[serde(rename = "type")]
    pub change_type: String,
    /// Base64 `LedgerKey`.
    pub key: String,
    /// Base64 `LedgerEntry` before (null for a creation).
    #[serde(default)]
    pub before: Option<String>,
    /// Base64 `LedgerEntry` after (null for a deletion).
    #[serde(default)]
    pub after: Option<String>,
}

/// The restore preamble for archived entries.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestorePreamble {
    /// Fee for the `RestoreFootprint` operation.
    pub min_resource_fee: String,
    /// Transaction data for the `RestoreFootprint` operation.
    pub transaction_data: String,
}

/// Best-effort cost breakdown.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Cost {
    /// CPU instructions (stringified).
    #[serde(default)]
    pub cpu_insns: Option<String>,
    /// Memory bytes (stringified).
    #[serde(default)]
    pub mem_bytes: Option<String>,
}

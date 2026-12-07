//! Decoding pipeline: envelope + simulation response -> [`IntentReport`].
//!
//! The pure core here takes an already-captured simulation response and needs no
//! network, which is what makes the crate fixture-testable. The `rpc` feature
//! adds the network-fetching convenience wrappers in [`crate::rpc`].

pub(crate) mod auth;
pub(crate) mod balance;
/// Decimals resolution is a network capability; its helpers exist only with the
/// `rpc` feature that uses them.
#[cfg(feature = "rpc")]
pub(crate) mod decimals;
pub(crate) mod envelope;
pub(crate) mod scval;
pub(crate) mod trace;

use stellar_xdr::SorobanAuthorizationEntry;

use crate::config::DecodeConfig;
use crate::error::DecodeError;
use crate::report::{
    Authorization, BalanceDirection, BalanceEffect, FeeEstimate, IntentReport, Invocation,
    InvocationKind, ResourceUsage, SimulationStatus, DISCLAIMER, REPORT_SCHEMA_VERSION,
};
use crate::sim::SimulateTransactionResponse;
use crate::warnings::{self, DetectorContext};

/// Decode a transaction from a recorded JSON-RPC `simulateTransaction` response.
///
/// `rpc_json` may be a full JSON-RPC envelope (`{ "jsonrpc": ..., "result": {...} }`)
/// or a bare result object. A JSON-RPC protocol error becomes a [`DecodeError`];
/// a *simulation* error (`result.error`) becomes a report with
/// [`SimulationStatus::Failed`]. No network is used.
pub fn decode_from_rpc_json(
    envelope_xdr: &str,
    rpc_json: &str,
    config: &DecodeConfig,
) -> Result<IntentReport, DecodeError> {
    let value: serde_json::Value =
        serde_json::from_str(rpc_json).map_err(|e| DecodeError::ResponseParse(e.to_string()))?;
    let result = extract_result(value)?;
    build_report(envelope_xdr, result, config)
}

/// Extract the simulation result object from a JSON-RPC response value, mapping a
/// JSON-RPC protocol error to a [`DecodeError`].
pub(crate) fn extract_result(value: serde_json::Value) -> Result<serde_json::Value, DecodeError> {
    let serde_json::Value::Object(mut map) = value else {
        // A bare (non-object) value cannot be a result; treat as parse failure.
        return Err(DecodeError::ResponseParse(
            "response was not a JSON object".to_string(),
        ));
    };

    if let Some(err) = map.remove("error") {
        // Only a JSON-RPC *envelope* error (with a numeric code) is a transport
        // error. (`result.error` is handled later as a simulation failure.)
        if err.is_object() {
            let code = err.get("code").and_then(|c| c.as_i64()).unwrap_or(-1);
            let message = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown RPC error")
                .to_string();
            return Err(DecodeError::RpcError { code, message });
        }
        // Not a JSON-RPC error object: put it back (it may be `result.error` on a
        // bare result object).
        map.insert("error".to_string(), err);
    }

    match map.remove("result") {
        Some(result) => Ok(result),
        None => Ok(serde_json::Value::Object(map)),
    }
}

/// Build a report from the envelope and the (untyped) simulation result value.
pub(crate) fn build_report(
    envelope_xdr: &str,
    result_value: serde_json::Value,
    config: &DecodeConfig,
) -> Result<IntentReport, DecodeError> {
    let typed: SimulateTransactionResponse = serde_json::from_value(result_value.clone())
        .map_err(|e| DecodeError::ResponseParse(e.to_string()))?;

    let parsed = envelope::parse(envelope_xdr)?;
    tracing::debug!(
        source = %parsed.source_account,
        invocations = parsed.invocations.len(),
        "decoding transaction intent"
    );

    let simulation = match &typed.error {
        Some(error) => SimulationStatus::Failed {
            error: error.clone(),
        },
        None => SimulationStatus::Success,
    };

    let auth_entries = collect_auth(&typed, &parsed)?;
    let authorizations: Vec<Authorization> = auth_entries.iter().map(auth::decode_entry).collect();

    let events = typed.events.clone().unwrap_or_default();
    let changes = typed.state_changes.clone().unwrap_or_default();
    let balance = balance::derive(&events, &changes)?;
    let known_balances = balance::known_balances(&changes);
    let runtime_trace = trace::derive(&events)?;

    let fee = build_fee(&typed, &parsed);
    let resources = build_resources(&typed);

    let mut warnings = balance.warnings;
    let ctx = DetectorContext {
        simulation: &simulation,
        invocations: &parsed.invocations,
        authorizations: &authorizations,
        balance_effects: &balance.effects,
        known_balances: &known_balances,
    };
    warnings.extend(warnings::run_detectors(&ctx));

    let summary = build_summary(&parsed.invocations, &balance.effects, &simulation);

    let raw = if config.include_raw {
        Some(result_value)
    } else {
        None
    };

    Ok(IntentReport {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        network: config.network.to_ref(),
        summary,
        source_account: parsed.source_account,
        simulation,
        fee,
        resources,
        invocations: parsed.invocations,
        authorizations,
        balance_effects: balance.effects,
        runtime_trace,
        warnings,
        raw,
        disclaimer: DISCLAIMER.to_string(),
    })
}

/// Authorizations come from the simulation's recomputed `results[].auth`; if the
/// simulation returned none, fall back to the entries carried in the envelope.
fn collect_auth(
    typed: &SimulateTransactionResponse,
    parsed: &envelope::ParsedEnvelope,
) -> Result<Vec<SorobanAuthorizationEntry>, DecodeError> {
    let mut entries = Vec::new();
    if let Some(results) = &typed.results {
        for result in results {
            for (i, b64) in result.auth.iter().enumerate() {
                let entry = scval::from_b64(b64)
                    .map_err(|e| DecodeError::xdr(format!("results.auth[{i}]"), e))?;
                entries.push(entry);
            }
        }
    }
    if entries.is_empty() {
        entries = parsed.envelope_auth.clone();
    }
    Ok(entries)
}

fn build_fee(
    typed: &SimulateTransactionResponse,
    parsed: &envelope::ParsedEnvelope,
) -> FeeEstimate {
    let min_resource_fee_stroops = typed
        .min_resource_fee
        .as_ref()
        .and_then(|s| s.parse::<u64>().ok());
    let total_estimated_stroops =
        min_resource_fee_stroops.map(|r| parsed.inclusion_fee_stroops.saturating_add(r));
    FeeEstimate {
        inclusion_fee_stroops: parsed.inclusion_fee_stroops,
        min_resource_fee_stroops,
        total_estimated_stroops,
        note: "resource fee is an estimate from simulation and excludes refunds; \
               the fee debit is not represented as a balance effect"
            .to_string(),
    }
}

fn build_resources(typed: &SimulateTransactionResponse) -> ResourceUsage {
    let mut resources = ResourceUsage::default();
    if let Some(cost) = &typed.cost {
        resources.cpu_instructions = cost.cpu_insns.as_ref().and_then(|s| s.parse().ok());
        resources.mem_bytes = cost.mem_bytes.as_ref().and_then(|s| s.parse().ok());
    }
    if let Some(td_b64) = &typed.transaction_data {
        if let Ok(td) = scval::from_b64::<stellar_xdr::SorobanTransactionData>(td_b64) {
            if resources.cpu_instructions.is_none() {
                resources.cpu_instructions = Some(td.resources.instructions as u64);
            }
            // Protocol 23 renamed `read_bytes` to `disk_read_bytes`.
            resources.read_bytes = Some(td.resources.disk_read_bytes as u64);
            resources.write_bytes = Some(td.resources.write_bytes as u64);
        }
    }
    resources
}

/// A short, plain-English summary. Descriptive, never a judgment.
fn build_summary(
    invocations: &[Invocation],
    effects: &[BalanceEffect],
    simulation: &SimulationStatus,
) -> String {
    if let SimulationStatus::Failed { .. } = simulation {
        return "Simulation failed; this report describes the transaction as declared in the \
                envelope, not its on-chain effect."
            .to_string();
    }

    if let Some(transfer) = single_transfer(effects) {
        return transfer;
    }

    match invocations {
        [] => "No Soroban host-function invocation in this transaction.".to_string(),
        [one] => match one.kind {
            InvocationKind::InvokeContract => {
                let contract = one.contract_id.as_deref().unwrap_or("a contract");
                let func = one.function_name.as_deref().unwrap_or("a function");
                format!("Calls {func} on contract {contract}.")
            }
            InvocationKind::CreateContract => "Deploys a contract.".to_string(),
            InvocationKind::UploadWasm => "Uploads contract Wasm bytecode.".to_string(),
        },
        many => format!("Executes {} host-function invocations.", many.len()),
    }
}

/// If the effects describe exactly one debit/credit pair of the same asset and
/// amount, phrase it as a transfer.
fn single_transfer(effects: &[BalanceEffect]) -> Option<String> {
    let debits: Vec<&BalanceEffect> = effects
        .iter()
        .filter(|e| e.direction == BalanceDirection::Debit)
        .collect();
    let credits: Vec<&BalanceEffect> = effects
        .iter()
        .filter(|e| e.direction == BalanceDirection::Credit)
        .collect();
    if debits.len() != 1 || credits.len() != 1 {
        return None;
    }
    let (from, to) = (debits[0], credits[0]);
    if from.amount != to.amount || !from.asset.same_asset(&to.asset) {
        return None;
    }
    let amount = render_amount(&from.amount, from.asset_decimals);
    Some(format!(
        "Transfers {amount} {} from {} to {}.",
        from.asset.label(),
        from.address,
        to.address
    ))
}

/// Render a raw amount, scaled only if decimals are known. Always shows the unit
/// basis so the reader is never misled about scaling.
fn render_amount(raw: &str, decimals: Option<u32>) -> String {
    match decimals {
        Some(d) => format!("{raw} (raw, {d} decimals)"),
        None => format!("{raw} (raw units)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_result_unwraps_envelope() {
        let v = serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"latestLedger":42}});
        let r = extract_result(v).unwrap();
        assert_eq!(r.get("latestLedger").unwrap().as_u64(), Some(42));
    }

    #[test]
    fn extract_result_maps_jsonrpc_error() {
        let v = serde_json::json!({"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"bad"}});
        let err = extract_result(v).unwrap_err();
        assert!(matches!(err, DecodeError::RpcError { code: -32602, .. }));
    }

    #[test]
    fn extract_result_keeps_bare_result_error() {
        // `result.error` is a string, not a JSON-RPC error object.
        let v = serde_json::json!({"error":"HostError","latestLedger":9});
        let r = extract_result(v).unwrap();
        assert!(r.get("error").is_some());
    }
}

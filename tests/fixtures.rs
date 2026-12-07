//! Fixture-driven integration tests.
//!
//! Each fixture is a pair: `<name>.envelope.txt` (a base64 transaction envelope)
//! and `<name>.response.json` (a recorded-shape `simulateTransaction` response).
//! The decoder runs with no network. Synthetic fixtures are produced by
//! `cargo run --example gen_fixtures`; testnet-captured fixtures (prefix
//! `testnet_`) are produced by `fixtures/capture.sh`.

use std::fs;
use std::path::PathBuf;

use fihan_core::report::{
    AssetKind, AuthCredentials, BalanceDirection, InvocationKind, SimulationStatus,
};
use fihan_core::warnings::Warning;
use fihan_core::{decode_from_rpc_json, DecodeConfig, IntentReport};

fn load(name: &str) -> IntentReport {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let envelope = fs::read_to_string(dir.join(format!("{name}.envelope.txt"))).unwrap();
    let response = fs::read_to_string(dir.join(format!("{name}.response.json"))).unwrap();
    decode_from_rpc_json(envelope.trim(), &response, &DecodeConfig::default())
        .unwrap_or_else(|e| panic!("decode {name} failed: {e}"))
}

#[test]
fn payment_native_transfer() {
    let report = load("payment");

    assert_eq!(report.simulation, SimulationStatus::Success);
    assert_eq!(report.invocations.len(), 1);
    assert_eq!(report.invocations[0].kind, InvocationKind::InvokeContract);
    assert_eq!(
        report.invocations[0].function_name.as_deref(),
        Some("transfer")
    );

    // One source-account authorization.
    assert_eq!(report.authorizations.len(), 1);
    assert!(matches!(
        report.authorizations[0].credentials,
        AuthCredentials::SourceAccount
    ));

    // Two balance effects: a debit and a credit of equal native amount.
    assert_eq!(report.balance_effects.len(), 2);
    let debit = report
        .balance_effects
        .iter()
        .find(|e| e.direction == BalanceDirection::Debit)
        .unwrap();
    let credit = report
        .balance_effects
        .iter()
        .find(|e| e.direction == BalanceDirection::Credit)
        .unwrap();
    assert_eq!(debit.amount, "5000000");
    assert_eq!(credit.amount, "5000000");
    assert_eq!(debit.asset.kind, AssetKind::Native);
    assert_eq!(debit.asset_decimals, Some(7));

    // Fee is inclusion + resource.
    assert_eq!(report.fee.inclusion_fee_stroops, 100);
    assert_eq!(report.fee.min_resource_fee_stroops, Some(34567));
    assert_eq!(report.fee.total_estimated_stroops, Some(34667));

    // The decoder never asserts a safety judgment.
    assert!(report.summary.to_lowercase().contains("transfers"));
    assert!(!report.disclaimer.is_empty());
}

#[test]
fn token_transfer_classic_asset() {
    let report = load("token_transfer");

    assert_eq!(report.simulation, SimulationStatus::Success);
    let debit = report
        .balance_effects
        .iter()
        .find(|e| e.direction == BalanceDirection::Debit)
        .unwrap();
    assert_eq!(debit.amount, "5000000000");
    assert_eq!(debit.asset.kind, AssetKind::ClassicCredit);
    assert_eq!(debit.asset.code.as_deref(), Some("USDC"));
    assert_eq!(debit.asset_decimals, Some(7));
    // Amount is raw/unscaled: 500.0000000 USDC is 5_000_000_000 stroops.
    assert!(debit.amount.ends_with("0000000"));
}

#[test]
fn multi_hop_authorizes_non_invoked_contract() {
    let report = load("multi_hop");

    // The AMM swap is the only direct invocation.
    assert_eq!(report.invocations.len(), 1);
    assert_eq!(report.invocations[0].function_name.as_deref(), Some("swap"));

    // The authorization is an Address credential with a nested transfer.
    assert_eq!(report.authorizations.len(), 1);
    assert!(matches!(
        report.authorizations[0].credentials,
        AuthCredentials::Address { .. }
    ));
    assert_eq!(report.authorizations[0].root.sub_invocations.len(), 1);
    assert_eq!(
        report.authorizations[0].root.sub_invocations[0]
            .function_name
            .as_deref(),
        Some("transfer")
    );

    // The token contract is authorized (inside the tree) but not directly
    // invoked -> a structural warning, not a risk score.
    assert!(report
        .warnings
        .iter()
        .any(|w| matches!(w, Warning::AuthorizesNonInvokedContract { .. })));

    // Four balance effects across two assets; not a single clean transfer.
    assert_eq!(report.balance_effects.len(), 4);
    assert!(!report.summary.to_lowercase().contains("transfers "));
}

#[test]
fn nested_auth_tree_depth() {
    let report = load("nested_auth");

    assert_eq!(report.authorizations.len(), 1);
    let root = &report.authorizations[0].root;
    assert_eq!(root.function_name.as_deref(), Some("execute"));
    assert_eq!(root.sub_invocations.len(), 1);
    let mid = &root.sub_invocations[0];
    assert_eq!(mid.function_name.as_deref(), Some("step"));
    assert_eq!(mid.sub_invocations.len(), 1);
    assert_eq!(
        mid.sub_invocations[0].function_name.as_deref(),
        Some("finalize")
    );

    // Two contracts authorized but not directly invoked.
    let count = report
        .warnings
        .iter()
        .filter(|w| matches!(w, Warning::AuthorizesNonInvokedContract { .. }))
        .count();
    assert_eq!(count, 2);
}

#[test]
fn simulation_error_still_produces_a_report() {
    let report = load("sim_error");

    match &report.simulation {
        SimulationStatus::Failed { error } => assert!(error.contains("HostError")),
        other => panic!("expected failed simulation, got {other:?}"),
    }
    assert!(report
        .warnings
        .iter()
        .any(|w| matches!(w, Warning::SimulationError { .. })));
    assert!(report.summary.to_lowercase().contains("simulation failed"));

    // No resource fee on error.
    assert_eq!(report.fee.min_resource_fee_stroops, None);

    // Still decodes the envelope's direct invocation.
    assert_eq!(report.invocations.len(), 1);
    assert_eq!(
        report.invocations[0].function_name.as_deref(),
        Some("do_thing")
    );
}

#[test]
fn report_serializes_to_stable_json() {
    let report = load("payment");
    let json = serde_json::to_value(&report).unwrap();

    // The contract fields consumers depend on are present.
    assert!(json.get("schema_version").is_some());
    assert!(json.get("summary").is_some());
    assert!(json.get("balance_effects").is_some());
    assert!(json.get("authorizations").is_some());
    assert!(json.get("disclaimer").is_some());

    // Big integers are strings (JS-safe).
    let amount = &json["balance_effects"][0]["amount"];
    assert!(amount.is_string());

    // raw passthrough is present by default and is untyped JSON.
    assert!(json.get("raw").is_some());

    // Round-trips.
    let back: IntentReport = serde_json::from_value(json).unwrap();
    assert_eq!(back.schema_version, report.schema_version);
}

#[test]
fn include_raw_false_omits_raw() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let envelope = fs::read_to_string(dir.join("payment.envelope.txt")).unwrap();
    let response = fs::read_to_string(dir.join("payment.response.json")).unwrap();
    let config = DecodeConfig {
        include_raw: false,
        ..DecodeConfig::default()
    };
    let report = decode_from_rpc_json(envelope.trim(), &response, &config).unwrap();
    assert!(report.raw.is_none());
}

// ---------------------------------------------------------------------------
// Real testnet-captured fixtures (prefix `testnet_`), produced by
// `fixtures/capture.sh`. These prove the decoder against actual RPC output,
// including DiagnosticEvent-wrapped events and real ledger-entry diffs.
// ---------------------------------------------------------------------------

/// The canonical native (XLM) Stellar Asset Contract id on testnet.
const TESTNET_NATIVE_SAC: &str = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";

#[test]
fn testnet_native_self_transfer() {
    let report = load("testnet_native_self_transfer");

    assert_eq!(report.simulation, SimulationStatus::Success);
    assert_eq!(
        report.source_account,
        "GDFVVXM3KRSBHLEA67322LO52EZEJ7RHYSBM4V5DDA46CJZ6JPJ4NZ5S"
    );
    // The decoder resolves the real native SAC and the real `transfer` call.
    assert_eq!(
        report.invocations[0].contract_id.as_deref(),
        Some(TESTNET_NATIVE_SAC)
    );
    assert_eq!(
        report.invocations[0].function_name.as_deref(),
        Some("transfer")
    );
    assert_eq!(report.authorizations.len(), 1);
    assert!(matches!(
        report.authorizations[0].credentials,
        AuthCredentials::SourceAccount
    ));

    // A self-transfer of 1 stroop: debit and credit the same account.
    assert_eq!(report.balance_effects.len(), 2);
    assert!(report
        .balance_effects
        .iter()
        .all(|e| e.amount == "1" && e.asset.kind == AssetKind::Native));
}

#[test]
fn testnet_native_transfer_event_and_diff_agree() {
    let report = load("testnet_native_transfer");

    assert_eq!(report.simulation, SimulationStatus::Success);
    assert_eq!(
        report.source_account,
        "GAQPQ7ZWDBR2Q2KCBMS5RJ75ULDVZALKNBWTM63MQNELUPLT3YEIALUQ"
    );
    assert_eq!(
        report.invocations[0].contract_id.as_deref(),
        Some(TESTNET_NATIVE_SAC)
    );

    let debit = report
        .balance_effects
        .iter()
        .find(|e| e.direction == BalanceDirection::Debit)
        .unwrap();
    let credit = report
        .balance_effects
        .iter()
        .find(|e| e.direction == BalanceDirection::Credit)
        .unwrap();
    assert_eq!(debit.amount, "50000000");
    assert_eq!(credit.amount, "50000000");
    assert_eq!(
        credit.address,
        "GDSTGW7ULFKSBYLZ6PRMPHDAHEE5ZB3R4APOK3SOH4FH6EY76IFAB2DU"
    );

    // The SAC event and the ledger-entry diff agree, so confidence is High.
    // (This also confirms the fee debit does not contaminate the account diff.)
    use fihan_core::report::{Confidence, Derivation};
    assert_eq!(debit.derivation, Derivation::EventAndDiffAgree);
    assert_eq!(debit.confidence, Confidence::High);
}

#[test]
fn testnet_runtime_trace_from_real_diagnostics() {
    // The real captured response carries fn_call/fn_return diagnostic events, so
    // the runtime trace reconstructs the actual executed call.
    let report = load("testnet_native_transfer");
    assert!(report.runtime_trace.available);
    assert_eq!(report.runtime_trace.roots.len(), 1);

    let root = &report.runtime_trace.roots[0];
    assert_eq!(root.contract_id.as_deref(), Some(TESTNET_NATIVE_SAC));
    assert_eq!(root.function_name.as_deref(), Some("transfer"));
    // transfer(from, to, amount)
    assert_eq!(root.args.len(), 3);
}

#[test]
fn runtime_trace_absent_on_simulation_error() {
    let report = load("sim_error");
    assert!(!report.runtime_trace.available);
    assert!(report.runtime_trace.roots.is_empty());
}

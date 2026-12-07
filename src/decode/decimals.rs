//! SEP-41 token `decimals()` resolution.
//!
//! Native and SAC-wrapped classic assets have known decimals (7), filled in at
//! decode time. A custom SEP-41 token's decimals are **not** derivable from the
//! simulation output — they require calling the token's `decimals()` getter. That
//! is a network round-trip, so it lives behind the `rpc` feature and is opt-in
//! (see [`DecodeConfig::resolve_token_decimals`](crate::DecodeConfig::resolve_token_decimals)).
//!
//! This module holds the network-free pieces: selecting which tokens need
//! resolving, building the read-only `decimals()` envelope (valid XDR, no
//! network), parsing the `U32` result, and applying it to the report. The async
//! loop that actually calls the RPC is in [`crate::rpc`].

use stellar_xdr::{
    HostFunction, InvokeContractArgs, InvokeHostFunctionOp, Limits, Memo, MuxedAccount, Operation,
    OperationBody, Preconditions, ScAddress, ScSymbol, ScVal, SequenceNumber, Transaction,
    TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, VecM, WriteXdr,
};

use crate::error::DecodeError;
use crate::report::{AssetKind, IntentReport};

/// The distinct contract-token ids in the report whose decimals are still
/// unknown. These are the tokens worth a `decimals()` lookup.
pub(crate) fn tokens_needing_decimals(report: &IntentReport) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for effect in &report.balance_effects {
        if effect.asset.kind == AssetKind::ContractToken && effect.asset_decimals.is_none() {
            if let Some(id) = &effect.asset.contract_id {
                if !out.contains(id) {
                    out.push(id.clone());
                }
            }
        }
    }
    out
}

/// Fill in `asset_decimals` on every balance effect whose asset is the given
/// contract token. Returns how many effects were updated.
pub(crate) fn apply_decimals(report: &mut IntentReport, contract_id: &str, decimals: u32) -> usize {
    let mut updated = 0;
    for effect in &mut report.balance_effects {
        if effect.asset.contract_id.as_deref() == Some(contract_id) {
            effect.asset_decimals = Some(decimals);
            updated += 1;
        }
    }
    updated
}

/// Build an unsigned, read-only `<contract>.decimals()` transaction envelope,
/// base64-encoded, suitable for `simulateTransaction`.
///
/// A read-only getter needs no auth and no funded source, so a zero placeholder
/// source and sequence are used (verified against live testnet simulation).
pub(crate) fn build_decimals_envelope(contract_id: &str) -> Result<String, DecodeError> {
    let contract = stellar_strkey::Contract::from_string(contract_id)
        .map_err(|e| DecodeError::EnvelopeParse(format!("bad contract id {contract_id}: {e}")))?;
    let address = ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash(contract.0)));

    let call = InvokeContractArgs {
        contract_address: address,
        function_name: ScSymbol("decimals".try_into().expect("\"decimals\" fits a symbol")),
        args: VecM::default(),
    };
    let op = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(call),
            auth: VecM::default(),
        }),
    };
    let tx = Transaction {
        source_account: MuxedAccount::Ed25519(Uint256([0u8; 32])),
        fee: 100,
        seq_num: SequenceNumber(0),
        cond: Preconditions::None,
        memo: Memo::None,
        operations: vec![op].try_into().expect("one op fits"),
        ext: TransactionExt::V0,
    };
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: VecM::default(),
    });
    env.to_xdr_base64(Limits::none())
        .map_err(|e| DecodeError::xdr("building decimals() envelope", e))
}

/// Parse a `decimals()` simulation result value into the `u32` it returned.
///
/// Lenient: any missing/unexpected shape yields `None`, so a token that does not
/// implement `decimals()` simply leaves its decimals unresolved rather than
/// failing the whole decode.
pub(crate) fn decimals_from_result_value(value: &serde_json::Value) -> Option<u32> {
    let result = crate::decode::extract_result(value.clone()).ok()?;
    let xdr = result
        .get("results")?
        .as_array()?
        .first()?
        .get("xdr")?
        .as_str()?;
    match crate::decode::scval::from_b64::<ScVal>(xdr).ok()? {
        ScVal::U32(n) => Some(n),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_u32_decimals_from_result() {
        // results[0].xdr = base64 ScVal::U32(7) == "AAAAAwAAAAc=" (real testnet shape).
        let v = serde_json::json!({
            "result": { "results": [{ "xdr": "AAAAAwAAAAc=", "auth": [] }] }
        });
        assert_eq!(decimals_from_result_value(&v), Some(7));
    }

    #[test]
    fn missing_results_yields_none() {
        let v = serde_json::json!({ "result": { "latestLedger": 1 } });
        assert_eq!(decimals_from_result_value(&v), None);
    }

    #[test]
    fn builds_a_parseable_decimals_envelope() {
        // Round-trips as a valid envelope.
        let c = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
        let env = build_decimals_envelope(c).unwrap();
        let parsed = crate::decode::envelope::parse(&env).unwrap();
        assert_eq!(parsed.invocations.len(), 1);
        assert_eq!(
            parsed.invocations[0].function_name.as_deref(),
            Some("decimals")
        );
        assert_eq!(parsed.invocations[0].contract_id.as_deref(), Some(c));
    }

    #[test]
    fn bad_contract_id_errors() {
        assert!(build_decimals_envelope("not-a-contract").is_err());
    }
}

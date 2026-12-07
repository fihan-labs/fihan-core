//! Runtime call-graph reconstruction from diagnostic events.
//!
//! Stellar RPC emits `fn_call` and `fn_return` diagnostic events around every
//! contract call in a simulation (diagnostics are on by default for
//! `simulateTransaction`). Replaying them with a call stack reconstructs the
//! actual executed call tree:
//!
//! * `fn_call` — topics `[Symbol("fn_call"), Bytes(callee contract id),
//!   Symbol(function)]`, data = the call arguments (an `ScVal::Vec`). Confirmed
//!   against real testnet output.
//! * `fn_return` — topics `[Symbol("fn_return"), Symbol(function)]`, data = the
//!   return value.
//!
//! On `fn_call` a node is pushed; on `fn_return` the top node is popped and its
//! return value recorded. Matching is by stack order (LIFO), so recursion and
//! repeated function names are handled correctly. Unlike `invocations` and
//! `authorizations`, this captures cross-contract calls that reach no
//! `require_auth` check.

use stellar_xdr::{ContractEventBody, ScVal};

use crate::decode::balance::parse_event;
use crate::decode::scval::{self, contract_to_c};
use crate::error::DecodeError;
use crate::report::{CallTraceNode, DecodedValue, RuntimeTrace};

/// Reconstruct the runtime call graph from the base64 diagnostic events.
pub(crate) fn derive(events_b64: &[String]) -> Result<RuntimeTrace, DecodeError> {
    let mut roots: Vec<CallTraceNode> = Vec::new();
    // Stack of indices into a shared arena is awkward with Rust's ownership, so
    // we keep an explicit stack of partially-built nodes and splice children in
    // on return.
    let mut stack: Vec<CallTraceNode> = Vec::new();
    let mut saw_diagnostic = false;

    for (i, b64) in events_b64.iter().enumerate() {
        let event = parse_event(b64).map_err(|e| DecodeError::xdr(format!("event[{i}]"), e))?;
        let ContractEventBody::V0(body) = &event.body;
        let topics: Vec<&ScVal> = body.topics.iter().collect();
        let Some(kind) = topics.first().and_then(|t| scval::as_symbol(t)) else {
            continue;
        };

        match kind.as_str() {
            "fn_call" => {
                saw_diagnostic = true;
                let node = CallTraceNode {
                    contract_id: topics.get(1).and_then(|t| callee_contract(t)),
                    function_name: topics.get(2).and_then(|t| scval::as_symbol(t)),
                    args: call_args(&body.data),
                    return_value: None,
                    sub_calls: Vec::new(),
                };
                stack.push(node);
            }
            "fn_return" => {
                saw_diagnostic = true;
                if let Some(mut done) = stack.pop() {
                    done.return_value = Some(scval::decode_scval(&body.data));
                    attach(&mut roots, &mut stack, done);
                }
            }
            _ => {}
        }
    }

    // Any calls left on the stack never returned (e.g. a trapped call); still
    // surface them so nothing is dropped.
    while let Some(node) = stack.pop() {
        attach(&mut roots, &mut stack, node);
    }

    let note = if saw_diagnostic {
        "reconstructed from fn_call/fn_return diagnostic events".to_string()
    } else {
        "no fn_call/fn_return diagnostics were present in the simulation response".to_string()
    };

    Ok(RuntimeTrace {
        available: saw_diagnostic,
        roots,
        note,
    })
}

/// Attach a completed node to its parent (the new top of the stack) or, if the
/// stack is empty, to the roots.
fn attach(roots: &mut Vec<CallTraceNode>, stack: &mut [CallTraceNode], node: CallTraceNode) {
    match stack.last_mut() {
        Some(parent) => parent.sub_calls.push(node),
        None => roots.push(node),
    }
}

/// The callee contract id from a `fn_call` topic: a 32-byte `Bytes`, or an
/// `Address` for formats that use one.
fn callee_contract(topic: &ScVal) -> Option<String> {
    match topic {
        ScVal::Bytes(b) => {
            let slice = b.0.as_slice();
            if slice.len() == 32 {
                let mut id = [0u8; 32];
                id.copy_from_slice(slice);
                Some(contract_to_c(id))
            } else {
                None
            }
        }
        ScVal::Address(_) => scval::as_address_string(topic),
        _ => None,
    }
}

/// The call arguments from `fn_call` data: an `ScVal::Vec` becomes the arg list;
/// anything else is wrapped as a single argument.
fn call_args(data: &ScVal) -> Vec<DecodedValue> {
    match data {
        ScVal::Vec(Some(items)) => items.iter().map(scval::decode_scval).collect(),
        ScVal::Vec(None) | ScVal::Void => Vec::new(),
        other => vec![scval::decode_scval(other)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stellar_xdr::{
        ContractEvent, ContractEventBody, ContractEventType, ContractEventV0, DiagnosticEvent,
        ExtensionPoint, Int128Parts, Limits, ScBytes, ScSymbol, ScVal, WriteXdr,
    };

    fn sym(s: &str) -> ScVal {
        ScVal::Symbol(ScSymbol(s.try_into().unwrap()))
    }

    fn event_b64(topics: Vec<ScVal>, data: ScVal) -> String {
        let ev = ContractEvent {
            ext: ExtensionPoint::V0,
            contract_id: None,
            type_: ContractEventType::Diagnostic,
            body: ContractEventBody::V0(ContractEventV0 {
                topics: topics.try_into().unwrap(),
                data,
            }),
        };
        DiagnosticEvent {
            in_successful_contract_call: true,
            event: ev,
        }
        .to_xdr_base64(Limits::none())
        .unwrap()
    }

    fn fn_call(contract: [u8; 32], func: &str, args: Vec<ScVal>) -> String {
        event_b64(
            vec![
                sym("fn_call"),
                ScVal::Bytes(ScBytes(contract.to_vec().try_into().unwrap())),
                sym(func),
            ],
            ScVal::Vec(Some(args.try_into().unwrap())),
        )
    }

    fn fn_return(func: &str, data: ScVal) -> String {
        event_b64(vec![sym("fn_return"), sym(func)], data)
    }

    fn i128v(n: i128) -> ScVal {
        ScVal::I128(Int128Parts {
            hi: (n >> 64) as i64,
            lo: n as u64,
        })
    }

    #[test]
    fn reconstructs_nested_call_tree() {
        let a = [0x0A; 32];
        let b = [0x0B; 32];
        let events = vec![
            fn_call(a, "swap", vec![i128v(10)]),
            fn_call(b, "transfer", vec![i128v(10)]),
            fn_return("transfer", ScVal::Void),
            fn_return("swap", i128v(95)),
        ];

        let trace = derive(&events).unwrap();
        assert!(trace.available);
        assert_eq!(trace.roots.len(), 1);

        let root = &trace.roots[0];
        assert_eq!(root.function_name.as_deref(), Some("swap"));
        assert!(root.contract_id.as_deref().unwrap().starts_with('C'));
        assert_eq!(root.args, vec![DecodedValue::I128("10".into())]);
        assert_eq!(root.return_value, Some(DecodedValue::I128("95".into())));

        assert_eq!(root.sub_calls.len(), 1);
        assert_eq!(root.sub_calls[0].function_name.as_deref(), Some("transfer"));
        assert!(root.sub_calls[0].sub_calls.is_empty());
    }

    #[test]
    fn two_sibling_calls_are_both_roots() {
        let a = [0x01; 32];
        let events = vec![
            fn_call(a, "first", vec![]),
            fn_return("first", ScVal::Void),
            fn_call(a, "second", vec![]),
            fn_return("second", ScVal::Void),
        ];
        let trace = derive(&events).unwrap();
        assert_eq!(trace.roots.len(), 2);
        assert_eq!(trace.roots[0].function_name.as_deref(), Some("first"));
        assert_eq!(trace.roots[1].function_name.as_deref(), Some("second"));
    }

    #[test]
    fn no_diagnostics_marks_unavailable() {
        let trace = derive(&[]).unwrap();
        assert!(!trace.available);
        assert!(trace.roots.is_empty());
    }

    #[test]
    fn unreturned_call_is_still_surfaced() {
        let a = [0x02; 32];
        // A call that never returns (e.g. trapped) must not be dropped.
        let events = vec![fn_call(a, "boom", vec![])];
        let trace = derive(&events).unwrap();
        assert_eq!(trace.roots.len(), 1);
        assert_eq!(trace.roots[0].function_name.as_deref(), Some("boom"));
        assert!(trace.roots[0].return_value.is_none());
    }
}

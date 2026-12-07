//! Generates the synthetic test fixtures under `tests/fixtures/`.
//!
//! Every XDR blob embedded in a fixture (the envelope, auth entries, events) is
//! built with `stellar-xdr` here and base64-encoded, so the fixtures contain
//! genuinely valid XDR that round-trips through the decoder — they are not
//! hand-typed strings. The JSON envelope around them mirrors the documented
//! `simulateTransaction` response shape.
//!
//! Run with: `cargo run --example gen_fixtures`
//!
//! Real testnet-captured fixtures live alongside these and are produced by
//! `fixtures/capture.sh` instead (see that script and the README).

use std::fs;
use std::path::PathBuf;

use stellar_xdr::{
    AccountId, ContractEvent, ContractEventBody, ContractEventType, ContractEventV0, ContractId,
    DiagnosticEvent, ExtensionPoint, Hash, HostFunction, Int128Parts, InvokeContractArgs,
    InvokeHostFunctionOp, Limits, Memo, MuxedAccount, Operation, OperationBody, Preconditions,
    PublicKey, ScAddress, ScString, ScSymbol, ScVal, SequenceNumber, SorobanAddressCredentials,
    SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
    SorobanCredentials, Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope,
    Uint256, VecM, WriteXdr,
};

// Deterministic 32-byte identities for the fixtures.
fn id(seed: u8) -> [u8; 32] {
    [seed; 32]
}

fn g_bytes(seed: u8) -> [u8; 32] {
    id(seed)
}

fn muxed(seed: u8) -> MuxedAccount {
    MuxedAccount::Ed25519(Uint256(g_bytes(seed)))
}

fn account_addr(seed: u8) -> ScAddress {
    ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
        g_bytes(seed),
    ))))
}

fn contract_addr(seed: u8) -> ScAddress {
    ScAddress::Contract(ContractId(Hash(id(seed))))
}

fn sym(s: &str) -> ScSymbol {
    ScSymbol(s.try_into().unwrap())
}

fn sym_val(s: &str) -> ScVal {
    ScVal::Symbol(sym(s))
}

fn str_val(s: &str) -> ScVal {
    ScVal::String(ScString(s.try_into().unwrap()))
}

fn addr_val(a: ScAddress) -> ScVal {
    ScVal::Address(a)
}

fn i128_val(n: i128) -> ScVal {
    ScVal::I128(Int128Parts {
        hi: (n >> 64) as i64,
        lo: n as u64,
    })
}

fn invoke_args(contract: ScAddress, func: &str, args: Vec<ScVal>) -> InvokeContractArgs {
    InvokeContractArgs {
        contract_address: contract,
        function_name: sym(func),
        args: args.try_into().unwrap(),
    }
}

fn b64<T: WriteXdr>(t: &T) -> String {
    t.to_xdr_base64(Limits::none()).unwrap()
}

/// A single-operation InvokeContract envelope.
fn envelope(source: u8, args: InvokeContractArgs) -> String {
    let op = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(args),
            auth: VecM::default(),
        }),
    };
    let tx = Transaction {
        source_account: muxed(source),
        fee: 100,
        seq_num: SequenceNumber(4096),
        cond: Preconditions::None,
        memo: Memo::None,
        operations: vec![op].try_into().unwrap(),
        ext: TransactionExt::V0,
    };
    let env = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: VecM::default(),
    });
    b64(&env)
}

fn authorized(
    args: InvokeContractArgs,
    subs: Vec<SorobanAuthorizedInvocation>,
) -> SorobanAuthorizedInvocation {
    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(args),
        sub_invocations: subs.try_into().unwrap(),
    }
}

fn auth_source(root: SorobanAuthorizedInvocation) -> String {
    b64(&SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: root,
    })
}

fn auth_address(addr: ScAddress, root: SorobanAuthorizedInvocation) -> String {
    b64(&SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: addr,
            nonce: 987654,
            signature_expiration_ledger: 500_000,
            signature: ScVal::Void,
        }),
        root_invocation: root,
    })
}

fn transfer_event(
    token: u8,
    from: ScAddress,
    to: ScAddress,
    asset_sep11: &str,
    amount: i128,
) -> String {
    let topics: VecM<ScVal> = vec![
        sym_val("transfer"),
        addr_val(from),
        addr_val(to),
        str_val(asset_sep11),
    ]
    .try_into()
    .unwrap();
    let event = ContractEvent {
        ext: ExtensionPoint::V0,
        contract_id: Some(ContractId(Hash(id(token)))),
        type_: ContractEventType::Contract,
        body: ContractEventBody::V0(ContractEventV0 {
            topics,
            data: i128_val(amount),
        }),
    };
    // Stellar RPC returns events as DiagnosticEvent XDR; match that shape.
    b64(&DiagnosticEvent {
        in_successful_contract_call: true,
        event,
    })
}

fn void_xdr() -> String {
    b64(&ScVal::Void)
}

fn write(name: &str, envelope_xdr: &str, response: serde_json::Value) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(format!("{name}.envelope.txt")), envelope_xdr).unwrap();
    fs::write(
        dir.join(format!("{name}.response.json")),
        serde_json::to_string_pretty(&response).unwrap(),
    )
    .unwrap();
    println!("wrote {name}");
}

// Seeds
const SRC: u8 = 0xA1;
const DST: u8 = 0xB2;
const NATIVE_SAC: u8 = 0x11;
const USDC_SAC: u8 = 0x22;
const AMM: u8 = 0x33;
const ROOT_C: u8 = 0x44;
const MID_C: u8 = 0x55;
const LEAF_C: u8 = 0x66;
const XLM_SAC: u8 = 0x77;

fn main() {
    payment();
    token_transfer();
    multi_hop();
    nested_auth();
    sim_error();
}

/// A native XLM transfer, where the source sends its entire balance.
fn payment() {
    let args = invoke_args(
        contract_addr(NATIVE_SAC),
        "transfer",
        vec![
            addr_val(account_addr(SRC)),
            addr_val(account_addr(DST)),
            i128_val(5_000_000),
        ],
    );
    let env = envelope(SRC, args.clone());
    let auth = auth_source(authorized(args, vec![]));
    let event = transfer_event(
        NATIVE_SAC,
        account_addr(SRC),
        account_addr(DST),
        "native",
        5_000_000,
    );
    let response = serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": {
            "latestLedger": 1200,
            "minResourceFee": "34567",
            "events": [event],
            "results": [{ "xdr": void_xdr(), "auth": [auth] }],
            "cost": { "cpuInsns": "1500000", "memBytes": "750000" }
        }
    });
    write("payment", &env, response);
}

/// A USDC (classic asset SAC) transfer of 500.0000000.
fn token_transfer() {
    let args = invoke_args(
        contract_addr(USDC_SAC),
        "transfer",
        vec![
            addr_val(account_addr(SRC)),
            addr_val(account_addr(DST)),
            i128_val(5_000_000_000),
        ],
    );
    let env = envelope(SRC, args.clone());
    let auth = auth_source(authorized(args, vec![]));
    let issuer = stellar_strkey::ed25519::PublicKey(id(0xCC)).to_string();
    let event = transfer_event(
        USDC_SAC,
        account_addr(SRC),
        account_addr(DST),
        &format!("USDC:{issuer}"),
        5_000_000_000,
    );
    let response = serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": {
            "latestLedger": 1201,
            "minResourceFee": "41200",
            "events": [event],
            "results": [{ "xdr": void_xdr(), "auth": [auth] }],
            "cost": { "cpuInsns": "1800000", "memBytes": "820000" }
        }
    });
    write("token_transfer", &env, response);
}

/// A swap on an AMM contract that internally moves two tokens. The auth tree is
/// an Address credential whose root (swap) has a nested token transfer, so the
/// token contract is authorized but not directly invoked.
fn multi_hop() {
    let swap_args = invoke_args(
        contract_addr(AMM),
        "swap",
        vec![
            addr_val(account_addr(SRC)),
            addr_val(contract_addr(USDC_SAC)),
            addr_val(contract_addr(XLM_SAC)),
            i128_val(100),
        ],
    );
    let env = envelope(SRC, swap_args.clone());

    let nested_transfer = authorized(
        invoke_args(
            contract_addr(USDC_SAC),
            "transfer",
            vec![
                addr_val(account_addr(SRC)),
                addr_val(contract_addr(AMM)),
                i128_val(100),
            ],
        ),
        vec![],
    );
    let auth = auth_address(
        account_addr(SRC),
        authorized(swap_args, vec![nested_transfer]),
    );

    let issuer = stellar_strkey::ed25519::PublicKey(id(0xCC)).to_string();
    let ev_in = transfer_event(
        USDC_SAC,
        account_addr(SRC),
        contract_addr(AMM),
        &format!("USDC:{issuer}"),
        100,
    );
    let ev_out = transfer_event(XLM_SAC, contract_addr(AMM), account_addr(SRC), "native", 95);

    let response = serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": {
            "latestLedger": 1202,
            "minResourceFee": "98765",
            "events": [ev_in, ev_out],
            "results": [{ "xdr": void_xdr(), "auth": [auth] }],
            "cost": { "cpuInsns": "4200000", "memBytes": "1900000" }
        }
    });
    write("multi_hop", &env, response);
}

/// An auth entry with a two-level nested invocation tree and no balance effects.
fn nested_auth() {
    let exec_args = invoke_args(contract_addr(ROOT_C), "execute", vec![]);
    let env = envelope(SRC, exec_args.clone());

    let leaf = authorized(
        invoke_args(contract_addr(LEAF_C), "finalize", vec![]),
        vec![],
    );
    let mid = authorized(
        invoke_args(contract_addr(MID_C), "step", vec![]),
        vec![leaf],
    );
    let root = authorized(exec_args, vec![mid]);
    let auth = auth_address(account_addr(SRC), root);

    let response = serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": {
            "latestLedger": 1203,
            "minResourceFee": "22222",
            "events": [],
            "results": [{ "xdr": void_xdr(), "auth": [auth] }],
            "cost": { "cpuInsns": "900000", "memBytes": "400000" }
        }
    });
    write("nested_auth", &env, response);
}

/// A simulation that returns an error.
fn sim_error() {
    let args = invoke_args(contract_addr(0x99), "do_thing", vec![i128_val(1)]);
    let env = envelope(SRC, args);
    let response = serde_json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": {
            "latestLedger": 1204,
            "error": "HostError: Error(Contract, #3) \"insufficient balance\"",
            "events": []
        }
    });
    write("sim_error", &env, response);
}

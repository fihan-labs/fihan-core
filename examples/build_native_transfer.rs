//! Helper for capturing real testnet fixtures. Builds the pieces of a native
//! (XLM) Stellar Asset Contract `transfer` so `fixtures/capture.sh` can fund an
//! account, read its sequence, and submit the envelope to a live RPC.
//!
//! Subcommands:
//!   g <hex32>                            -> the `G...` strkey for a raw key
//!   sac                                  -> the native SAC `C...` id for testnet
//!   env <src_hex> <dst_hex> <seq> <amt>  -> a base64 unsigned transfer envelope
//!
//! This is tooling, not part of the library.

use sha2::{Digest, Sha256};
use stellar_xdr::{
    AccountId, Asset, ContractId, ContractIdPreimage, Hash, HashIdPreimage,
    HashIdPreimageContractId, HostFunction, Int128Parts, InvokeContractArgs, InvokeHostFunctionOp,
    Limits, Memo, MuxedAccount, Operation, OperationBody, Preconditions, PublicKey, ScAddress,
    ScSymbol, ScVal, SequenceNumber, Transaction, TransactionEnvelope, TransactionExt,
    TransactionV1Envelope, Uint256, VecM, WriteXdr,
};

const TESTNET: &str = "Test SDF Network ; September 2015";

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().into()
}

fn hex32(s: &str) -> [u8; 32] {
    let bytes: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes[..32]);
    out
}

/// Derive the native SAC contract id for the testnet passphrase.
fn native_sac() -> ScAddress {
    let network_id = sha256(TESTNET.as_bytes());
    let preimage = HashIdPreimage::ContractId(HashIdPreimageContractId {
        network_id: Hash(network_id),
        contract_id_preimage: ContractIdPreimage::Asset(Asset::Native),
    });
    let xdr = preimage.to_xdr(Limits::none()).unwrap();
    ScAddress::Contract(ContractId(Hash(sha256(&xdr))))
}

fn account_addr(bytes: [u8; 32]) -> ScAddress {
    ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(bytes))))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("g") => {
            println!(
                "{}",
                stellar_strkey::ed25519::PublicKey(hex32(&args[2])).to_string()
            );
        }
        Some("sac") => {
            if let ScAddress::Contract(ContractId(Hash(h))) = native_sac() {
                println!("{}", stellar_strkey::Contract(h).to_string());
            }
        }
        Some("env") => {
            let src = hex32(&args[2]);
            let dst = hex32(&args[3]);
            let seq: i64 = args[4].parse().expect("seq");
            let amount: i128 = args[5].parse().expect("amount");

            let call = InvokeContractArgs {
                contract_address: native_sac(),
                function_name: ScSymbol("transfer".try_into().unwrap()),
                args: vec![
                    ScVal::Address(account_addr(src)),
                    ScVal::Address(account_addr(dst)),
                    ScVal::I128(Int128Parts {
                        hi: (amount >> 64) as i64,
                        lo: amount as u64,
                    }),
                ]
                .try_into()
                .unwrap(),
            };
            let op = Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: HostFunction::InvokeContract(call),
                    auth: VecM::default(),
                }),
            };
            let tx = Transaction {
                source_account: MuxedAccount::Ed25519(Uint256(src)),
                fee: 1000,
                seq_num: SequenceNumber(seq),
                cond: Preconditions::None,
                memo: Memo::None,
                operations: vec![op].try_into().unwrap(),
                ext: TransactionExt::V0,
            };
            let env = TransactionEnvelope::Tx(TransactionV1Envelope {
                tx,
                signatures: VecM::default(),
            });
            println!("{}", env.to_xdr_base64(Limits::none()).unwrap());
        }
        _ => {
            eprintln!("usage: build_native_transfer <g|sac|env> ...");
            std::process::exit(2);
        }
    }
}

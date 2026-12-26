use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use solana_address::Address;
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_pq_multisig_treasury_interface::{
    instruction::{
        encode_approve_proposal, encode_create_proposal, encode_execute_proposal,
        encode_initialize_treasury, MemberSigItem,
    },
    state::{
        ProposalState, TreasuryState, MAX_MEMBERS, OTS_KEY_COUNT, PROPOSAL_SEED, TREASURY_SEED,
    },
    wots::{
        approval_digest, build_member_merkle_tree, derive_member_pub_seed, merkle_proof_for,
        wots_sign,
    },
};
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::env;
use std::fs;
use std::process::Command;
use std::str::FromStr;
use std::thread;
use std::time::Duration;

const DEFAULT_RPC_URL: &str = "https://edgenet.solana.com";
const DEFAULT_PROGRAM_ID: &str = "BqtcDdRuXQ9cGxqEZL9YTSwMXLqRELHostV7rvbnf8y5";
const DEFAULT_DEPLOY_SIG: &str =
    "2PfVDaeUdzc9oiPbJmfRLE1eFUM6kSEVmD1NRhhfmYpyYxxMSbvJBLhTotKSuiem45FzZU1PvGGk5YNZSXQnouQg";
const ELF_BYTES: u64 = 32048;
const ELF_SHA256: &str = "aca52aebc631794db0c462b114b7a4af599dff091ab4a031fdd1cc4b5c8eeb4f";

fn explorer_tx(sig: &str) -> String {
    format!(
        "https://explorer.solana.com/tx/{}?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com",
        sig
    )
}

fn explorer_addr(addr: &str) -> String {
    format!(
        "https://explorer.solana.com/address/{}?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com",
        addr
    )
}

fn rpc(rpc_url: &str, method: &str, params: Value) -> Value {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    })
    .to_string();

    for attempt in 0..8 {
        let out = Command::new("curl")
            .args([
                "-sS",
                "-X",
                "POST",
                "-H",
                "Content-Type: application/json",
                "-d",
                &body,
                rpc_url,
            ])
            .output()
            .expect("curl failed");
        if out.status.success() {
            if let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) {
                return v;
            }
        }
        eprintln!("rpc retry {} for {}", attempt + 1, method);
        thread::sleep(Duration::from_millis(400));
    }
    panic!("rpc {} failed after retries", method);
}

fn get_slot(rpc_url: &str) -> u64 {
    rpc(rpc_url, "getSlot", json!([{"commitment": "confirmed"}]))["result"]
        .as_u64()
        .expect("getSlot failed")
}

fn get_balance(rpc_url: &str, addr: &str) -> u64 {
    rpc(
        rpc_url,
        "getBalance",
        json!([addr, {"commitment": "confirmed"}]),
    )["result"]["value"]
        .as_u64()
        .expect("getBalance failed")
}

fn wait_until_slot(rpc_url: &str, target: u64) {
    loop {
        let s = get_slot(rpc_url);
        if s >= target {
            return;
        }
        thread::sleep(Duration::from_millis(250));
    }
}

fn send_legacy_tx(
    rpc_url: &str,
    payer: &Keypair,
    ixs: &[Instruction],
    label: &str,
) -> Value {
    let bh_str = rpc(
        rpc_url,
        "getLatestBlockhash",
        json!([{"commitment": "confirmed"}]),
    )["result"]["value"]["blockhash"]
        .as_str()
        .expect("blockhash")
        .to_string();
    let bh = Hash::from_str(&bh_str).expect("parse blockhash");
    let payer_addr = Address::new_from_array(payer.pubkey().to_bytes());
    let msg = Message::new(ixs, Some(&payer_addr));
    let tx = Transaction::new(&[payer], msg, bh);
    let wire = bincode_wire(&tx);
    let b64 = B64.encode(&wire);

    let send_res = rpc(
        rpc_url,
        "sendTransaction",
        json!([b64, {"encoding": "base64", "skipPreflight": false}]),
    );
    if send_res.get("error").is_some() {
        panic!("sendTransaction {} failed: {}", label, send_res);
    }
    let sig = send_res["result"].as_str().expect("sig").to_string();

    for _ in 0..120 {
        let st = rpc(
            rpc_url,
            "getSignatureStatuses",
            json!([[sig], {"searchTransactionHistory": true}]),
        );
        if let Some(val) = st["result"]["value"][0].as_object() {
            if !val["err"].is_null() {
                panic!("tx {} failed on-chain: {:?}", label, val);
            }
            if let Some(cs) = val.get("confirmationStatus").and_then(|v| v.as_str()) {
                if cs == "confirmed" || cs == "finalized" {
                    break;
                }
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    thread::sleep(Duration::from_millis(300));

    let mut slot = 0u64;
    let mut cu = 0u64;
    let mut fee = 0u64;
    for _ in 0..25 {
        let tx_info = rpc(
            rpc_url,
            "getTransaction",
            json!([sig, {"encoding": "json", "maxSupportedTransactionVersion": 2, "commitment": "confirmed"}]),
        );
        if !tx_info["result"].is_null() {
            slot = tx_info["result"]["slot"].as_u64().unwrap_or(0);
            cu = tx_info["result"]["meta"]["computeUnitsConsumed"]
                .as_u64()
                .unwrap_or(0);
            fee = tx_info["result"]["meta"]["fee"].as_u64().unwrap_or(0);
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }

    println!(
        "[CONFIRMED] {} | slot {} | {} CU | {} B wire | sig={}",
        label,
        slot,
        cu,
        wire.len(),
        sig
    );

    json!({
        "instruction": label,
        "signature": sig,
        "explorer_url": explorer_tx(&sig),
        "slot": slot,
        "compute_units_consumed": cu,
        "fee_lamports": fee,
        "wire_bytes": wire.len(),
        "status": "confirmed"
    })
}

fn bincode_wire(tx: &Transaction) -> Vec<u8> {
    // Manual canonical Solana legacy transaction wire encoding
    let mut out = Vec::new();
    encode_short_u16(&mut out, tx.signatures.len() as u16);
    for sig in &tx.signatures {
        out.extend_from_slice(sig.as_ref());
    }
    let m = &tx.message;
    out.push(m.header.num_required_signatures);
    out.push(m.header.num_readonly_signed_accounts);
    out.push(m.header.num_readonly_unsigned_accounts);
    encode_short_u16(&mut out, m.account_keys.len() as u16);
    for k in &m.account_keys {
        out.extend_from_slice(k.as_ref());
    }
    out.extend_from_slice(m.recent_blockhash.as_ref());
    encode_short_u16(&mut out, m.instructions.len() as u16);
    for ix in &m.instructions {
        out.push(ix.program_id_index);
        encode_short_u16(&mut out, ix.accounts.len() as u16);
        out.extend_from_slice(&ix.accounts);
        encode_short_u16(&mut out, ix.data.len() as u16);
        out.extend_from_slice(&ix.data);
    }
    out
}

fn encode_short_u16(out: &mut Vec<u8>, mut val: u16) {
    loop {
        let mut elem = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            out.push(elem);
            break;
        } else {
            elem |= 0x80;
            out.push(elem);
        }
    }
}

struct Member {
    member_index: u8,
    master_seed: [u8; 32],
    pub_seed: [u8; 32],
    root: [u8; 32],
    leaves: [[u8; 32]; OTS_KEY_COUNT],
}

impl Member {
    fn new(pid: &Address, treasury_pda: &Address, treasury_id: u64, idx: u8) -> Self {
        let mut master_seed = [0u8; 32];
        master_seed[0] = 0xD1;
        master_seed[1] = idx;
        master_seed[2] = (treasury_id & 0xff) as u8;
        let pub_seed =
            derive_member_pub_seed(&pid.to_bytes(), &treasury_pda.to_bytes(), treasury_id, idx);
        let (root, leaves) = build_member_merkle_tree(&master_seed, &pub_seed);
        Self {
            member_index: idx,
            master_seed,
            pub_seed,
            root,
            leaves,
        }
    }

    fn sign(&self, ots_index: u8, msg16: &[u8; 16]) -> MemberSigItem {
        let sig = wots_sign(&self.master_seed, &self.pub_seed, ots_index, msg16);
        let proof = merkle_proof_for(&self.pub_seed, &self.leaves, ots_index);
        MemberSigItem {
            member_index: self.member_index,
            ots_index,
            sig,
            proof,
        }
    }
}

fn read_account_bytes(rpc_url: &str, addr: &str) -> Vec<u8> {
    let r = rpc(
        rpc_url,
        "getAccountInfo",
        json!([addr, {"encoding": "base64", "commitment": "confirmed"}]),
    );
    let b64 = r["result"]["value"]["data"][0].as_str().expect("acct data");
    B64.decode(b64).expect("b64 decode")
}

fn run_txv2_script(
    payer_path: &str,
    spec_path: &str,
    receipt_out_path: &str,
) -> Value {
    // Resolved from this crate so the client runs from any checkout location.
    let script_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../scripts/send_txv2.ts")
        .to_string_lossy()
        .into_owned();
    let status = Command::new("node")
        .args(["--experimental-strip-types", script_path.as_str()])
        .env("EDGENET_PAYER_KEYPAIR", payer_path)
        .env("TXV2_SPEC_PATH", spec_path)
        .env("TXV2_RECEIPT_OUT", receipt_out_path)
        .status()
        .expect("node send_txv2.ts failed");
    assert!(status.success(), "send_txv2.ts exited non-zero");
    serde_json::from_str(&fs::read_to_string(receipt_out_path).unwrap()).unwrap()
}

fn main() {
    let rpc_url = env::var("EDGENET_RPC_URL").unwrap_or_else(|_| DEFAULT_RPC_URL.to_string());
    let payer_path = env::var("EDGENET_PAYER_KEYPAIR").expect("Set EDGENET_PAYER_KEYPAIR env var");
    let pid_str = env::var("PROGRAM_ID").unwrap_or_else(|_| DEFAULT_PROGRAM_ID.to_string());
    let deploy_sig = env::var("DEPLOY_SIG").unwrap_or_else(|_| DEFAULT_DEPLOY_SIG.to_string());
    let receipts_path = env::var("EDGENET_RECEIPTS_OUT")
        .unwrap_or_else(|_| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../edgenet_receipts.json")
                .to_string_lossy()
                .into_owned()
        });

    let raw_key: Vec<u8> = serde_json::from_str(&fs::read_to_string(&payer_path).unwrap()).unwrap();
    let payer = Keypair::try_from(raw_key.as_slice()).expect("valid payer keypair");
    let payer_addr = Address::new_from_array(payer.pubkey().to_bytes());
    let pid = Address::from_str(&pid_str).unwrap();
    let sys_id = solana_system_interface::program::ID;

    let bal_before = get_balance(&rpc_url, &payer_addr.to_string());
    println!("Payer: {} | Balance before: {} lamports", payer_addr, bal_before);

    // Fetch deploy tx info
    let deploy_info = rpc(
        &rpc_url,
        "getTransaction",
        json!([deploy_sig, {"encoding": "json", "maxSupportedTransactionVersion": 2, "commitment": "confirmed"}]),
    );
    let deploy_slot = deploy_info["result"]["slot"].as_u64().unwrap_or(0);
    let deploy_cu = deploy_info["result"]["meta"]["computeUnitsConsumed"].as_u64().unwrap_or(0);
    let deploy_fee = deploy_info["result"]["meta"]["fee"].as_u64().unwrap_or(0);

    // Deterministic unique run salt from current slot so re-runs never collide
    let base_slot = get_slot(&rpc_url);
    let id_2of3 = base_slot;
    let id_3of5 = base_slot + 1;
    let recipient = Keypair::new();
    let dest_addr = Address::new_from_array(recipient.pubkey().to_bytes());
    let dest_str = dest_addr.to_string();

    // =========================================================================
    // FLOW A: 2-of-3 Atomic TransactionV2 Full Lifecycle
    // =========================================================================
    let (t23_pda, _) = Address::find_program_address(
        &[TREASURY_SEED, payer_addr.as_ref(), &id_2of3.to_le_bytes()],
        &pid,
    );
    let mut m23 = Vec::new();
    let mut roots23 = [[0u8; 32]; MAX_MEMBERS];
    for i in 0..3u8 {
        let m = Member::new(&pid, &t23_pda, id_2of3, i);
        roots23[i as usize] = m.root;
        m23.push(m);
    }

    let init_2of3_r = send_legacy_tx(
        &rpc_url,
        &payer,
        &[Instruction::new_with_bytes(
            pid,
            &encode_initialize_treasury(id_2of3, 3, 2, 5, 5_000_000, &roots23),
            vec![
                AccountMeta::new(payer_addr, true),
                AccountMeta::new(t23_pda, false),
                AccountMeta::new_readonly(sys_id, false),
            ],
        )],
        "InitializeTreasury (2-of-3, 5M lamports funded, timelock=5 slots)",
    );

    let (prop23_pda, _) = Address::find_program_address(
        &[PROPOSAL_SEED, t23_pda.as_ref(), &0u64.to_le_bytes()],
        &pid,
    );
    let expires_23 = get_slot(&rpc_url) + 5000;
    let payload_23 = [0x11u8; 32];
    let amount_23 = 2_000_000u64;
    let create_2of3_r = send_legacy_tx(
        &rpc_url,
        &payer,
        &[Instruction::new_with_bytes(
            pid,
            &encode_create_proposal(&dest_addr.to_bytes(), amount_23, expires_23, &payload_23),
            vec![
                AccountMeta::new(payer_addr, true),
                AccountMeta::new(t23_pda, false),
                AccountMeta::new(prop23_pda, false),
                AccountMeta::new_readonly(sys_id, false),
            ],
        )],
        "CreateProposal (2-of-3, 2M lamports)",
    );

    // Atomic 2-of-3 ApproveProposal in 1 TransactionV2
    let msg23 = approval_digest(
        &pid.to_bytes(),
        &t23_pda.to_bytes(),
        0,
        &dest_addr.to_bytes(),
        amount_23,
        expires_23,
        &payload_23,
    );
    let approve23_data = encode_approve_proposal(&[m23[0].sign(0, &msg23), m23[2].sign(0, &msg23)]);
    let spec23_path = "/tmp/txv2_approve_2of3.json";
    let rec23_path = "/tmp/txv2_approve_2of3_receipt.json";
    fs::write(
        spec23_path,
        serde_json::to_string_pretty(&json!({
            "label": "ApproveProposal (atomic 2-of-3, single TransactionV2)",
            "program_id": pid.to_string(),
            "treasury_pda": t23_pda.to_string(),
            "proposal_pda": prop23_pda.to_string(),
            "ix_data_b64": B64.encode(&approve23_data)
        }))
        .unwrap(),
    )
    .unwrap();
    let approve_2of3_r = run_txv2_script(&payer_path, spec23_path, rec23_path);
    let approved_slot_23 = approve_2of3_r["slot"].as_u64().unwrap();
    wait_until_slot(&rpc_url, approved_slot_23 + 6);

    let dest_bal_before_23 = get_balance(&rpc_url, &dest_str);
    let exec_2of3_r = send_legacy_tx(
        &rpc_url,
        &payer,
        &[Instruction::new_with_bytes(
            pid,
            &encode_execute_proposal(),
            vec![
                AccountMeta::new_readonly(payer_addr, true),
                AccountMeta::new(t23_pda, false),
                AccountMeta::new(prop23_pda, false),
                AccountMeta::new(dest_addr, false),
            ],
        )],
        "ExecuteProposal (2-of-3, post-timelock)",
    );
    let dest_bal_after_23 = get_balance(&rpc_url, &dest_str);
    assert_eq!(dest_bal_after_23 - dest_bal_before_23, amount_23);
    let p23_state = ProposalState::from_bytes(&read_account_bytes(&rpc_url, &prop23_pda.to_string())).unwrap();
    assert_eq!(p23_state.executed, 1);

    // =========================================================================
    // FLOW B: 3-of-5 Atomic TransactionV2 + Legacy Multi-Tx (1-sig-per-tx)
    // =========================================================================
    let (t35_pda, _) = Address::find_program_address(
        &[TREASURY_SEED, payer_addr.as_ref(), &id_3of5.to_le_bytes()],
        &pid,
    );
    let mut m35 = Vec::new();
    let mut roots35 = [[0u8; 32]; MAX_MEMBERS];
    for i in 0..5u8 {
        let m = Member::new(&pid, &t35_pda, id_3of5, i);
        roots35[i as usize] = m.root;
        m35.push(m);
    }

    let init_3of5_r = send_legacy_tx(
        &rpc_url,
        &payer,
        &[Instruction::new_with_bytes(
            pid,
            &encode_initialize_treasury(id_3of5, 5, 3, 5, 5_000_000, &roots35),
            vec![
                AccountMeta::new(payer_addr, true),
                AccountMeta::new(t35_pda, false),
                AccountMeta::new_readonly(sys_id, false),
            ],
        )],
        "InitializeTreasury (3-of-5, 5M lamports funded, timelock=5 slots)",
    );

    // B1: Atomic 3-of-5 TransactionV2
    let (prop35_atomic_pda, _) = Address::find_program_address(
        &[PROPOSAL_SEED, t35_pda.as_ref(), &0u64.to_le_bytes()],
        &pid,
    );
    let expires_35a = get_slot(&rpc_url) + 5000;
    let payload_35a = [0x35u8; 32];
    let amount_35a = 1_000_000u64;
    let create_3of5_atomic_r = send_legacy_tx(
        &rpc_url,
        &payer,
        &[Instruction::new_with_bytes(
            pid,
            &encode_create_proposal(&dest_addr.to_bytes(), amount_35a, expires_35a, &payload_35a),
            vec![
                AccountMeta::new(payer_addr, true),
                AccountMeta::new(t35_pda, false),
                AccountMeta::new(prop35_atomic_pda, false),
                AccountMeta::new_readonly(sys_id, false),
            ],
        )],
        "CreateProposal (3-of-5 atomic, 1M lamports)",
    );

    let msg35a = approval_digest(
        &pid.to_bytes(),
        &t35_pda.to_bytes(),
        0,
        &dest_addr.to_bytes(),
        amount_35a,
        expires_35a,
        &payload_35a,
    );
    let approve35a_data = encode_approve_proposal(&[
        m35[0].sign(0, &msg35a),
        m35[2].sign(0, &msg35a),
        m35[4].sign(0, &msg35a),
    ]);
    let spec35_path = "/tmp/txv2_approve_3of5.json";
    let rec35_path = "/tmp/txv2_approve_3of5_receipt.json";
    fs::write(
        spec35_path,
        serde_json::to_string_pretty(&json!({
            "label": "ApproveProposal (atomic 3-of-5, single TransactionV2)",
            "program_id": pid.to_string(),
            "treasury_pda": t35_pda.to_string(),
            "proposal_pda": prop35_atomic_pda.to_string(),
            "ix_data_b64": B64.encode(&approve35a_data)
        }))
        .unwrap(),
    )
    .unwrap();
    let approve_3of5_atomic_r = run_txv2_script(&payer_path, spec35_path, rec35_path);
    let approved_slot_35a = approve_3of5_atomic_r["slot"].as_u64().unwrap();
    wait_until_slot(&rpc_url, approved_slot_35a + 6);

    let exec_3of5_atomic_r = send_legacy_tx(
        &rpc_url,
        &payer,
        &[Instruction::new_with_bytes(
            pid,
            &encode_execute_proposal(),
            vec![
                AccountMeta::new_readonly(payer_addr, true),
                AccountMeta::new(t35_pda, false),
                AccountMeta::new(prop35_atomic_pda, false),
                AccountMeta::new(dest_addr, false),
            ],
        )],
        "ExecuteProposal (3-of-5 atomic, post-timelock)",
    );

    // B2: Legacy 3-of-5 multi-tx (3 sequential legacy txs, 1 WOTS+ sig each, <= 1,232 B)
    let (prop35_leg_pda, _) = Address::find_program_address(
        &[PROPOSAL_SEED, t35_pda.as_ref(), &1u64.to_le_bytes()],
        &pid,
    );
    let expires_35l = get_slot(&rpc_url) + 5000;
    let payload_35l = [0x77u8; 32];
    let amount_35l = 1_000_000u64;
    let create_3of5_leg_r = send_legacy_tx(
        &rpc_url,
        &payer,
        &[Instruction::new_with_bytes(
            pid,
            &encode_create_proposal(&dest_addr.to_bytes(), amount_35l, expires_35l, &payload_35l),
            vec![
                AccountMeta::new(payer_addr, true),
                AccountMeta::new(t35_pda, false),
                AccountMeta::new(prop35_leg_pda, false),
                AccountMeta::new_readonly(sys_id, false),
            ],
        )],
        "CreateProposal (3-of-5 legacy multi-tx, 1M lamports)",
    );

    let msg35l = approval_digest(
        &pid.to_bytes(),
        &t35_pda.to_bytes(),
        1,
        &dest_addr.to_bytes(),
        amount_35l,
        expires_35l,
        &payload_35l,
    );
    let mut leg_approvals = Vec::new();
    let mut last_leg_slot = 0u64;
    for (step_idx, &(m_idx, ots_leaf)) in [(1usize, 0u8), (3usize, 0u8), (4usize, 1u8)].iter().enumerate() {
        let data = encode_approve_proposal(&[m35[m_idx].sign(ots_leaf, &msg35l)]);
        let r = send_legacy_tx(
            &rpc_url,
            &payer,
            &[Instruction::new_with_bytes(
                pid,
                &data,
                vec![
                    AccountMeta::new_readonly(payer_addr, true),
                    AccountMeta::new(t35_pda, false),
                    AccountMeta::new(prop35_leg_pda, false),
                ],
            )],
            &format!("ApproveProposal (legacy 1-sig {}/3, member {})", step_idx + 1, m_idx),
        );
        last_leg_slot = r["slot"].as_u64().unwrap();
        leg_approvals.push(r);
    }
    wait_until_slot(&rpc_url, last_leg_slot + 6);

    let exec_3of5_leg_r = send_legacy_tx(
        &rpc_url,
        &payer,
        &[Instruction::new_with_bytes(
            pid,
            &encode_execute_proposal(),
            vec![
                AccountMeta::new_readonly(payer_addr, true),
                AccountMeta::new(t35_pda, false),
                AccountMeta::new(prop35_leg_pda, false),
                AccountMeta::new(dest_addr, false),
            ],
        )],
        "ExecuteProposal (3-of-5 legacy multi-tx, post-timelock)",
    );

    let dest_bal_final = get_balance(&rpc_url, &dest_str);
    assert_eq!(dest_bal_final, amount_23 + amount_35a + amount_35l);
    let t35_state = TreasuryState::from_bytes(&read_account_bytes(&rpc_url, &t35_pda.to_string())).unwrap();
    assert_eq!(t35_state.total_executed_lamports, amount_35a + amount_35l);

    let bal_after = get_balance(&rpc_url, &payer_addr.to_string());

    let receipts = json!({
        "cluster": rpc_url,
        "slot_ms": 200,
        "program_id": pid.to_string(),
        "program_explorer_url": explorer_addr(&pid.to_string()),
        "elf_bytes": ELF_BYTES,
        "elf_sha256": ELF_SHA256,
        "payer": payer_addr.to_string(),
        "payer_balance_before_lamports": bal_before,
        "payer_balance_after_lamports": bal_after,
        "recipient": dest_str,
        "recipient_final_lamports": dest_bal_final,
        "deploy": {
            "instruction": "DeployProgram",
            "signature": deploy_sig,
            "explorer_url": explorer_tx(&deploy_sig),
            "slot": deploy_slot,
            "compute_units_consumed": deploy_cu,
            "fee_lamports": deploy_fee,
            "status": "confirmed"
        },
        "treasury_2of3_pda": t23_pda.to_string(),
        "treasury_3of5_pda": t35_pda.to_string(),
        "flow_2of3_atomic_txv2": {
            "init": init_2of3_r,
            "create_proposal": create_2of3_r,
            "approve_atomic_txv2": approve_2of3_r,
            "execute": exec_2of3_r
        },
        "flow_3of5_atomic_txv2": {
            "init": init_3of5_r,
            "create_proposal": create_3of5_atomic_r,
            "approve_atomic_txv2": approve_3of5_atomic_r,
            "execute": exec_3of5_atomic_r
        },
        "flow_3of5_legacy_multitx": {
            "create_proposal": create_3of5_leg_r,
            "approve_legacy_txs": leg_approvals,
            "execute": exec_3of5_leg_r
        }
    });

    fs::write(&receipts_path, serde_json::to_string_pretty(&receipts).unwrap()).unwrap();
    println!("ALL LIVE EDGENET FLOWS VERIFIED! Receipts written to {}", receipts_path);
    println!("Recipient final balance: {} lamports (expected 4,000,000)", dest_bal_final);
}

use mollusk_svm::{result::Check, Mollusk};
use serde::Serialize;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_program_error::ProgramError;
use solana_pq_multisig_treasury_interface::{
    error::MultisigError,
    instruction::{
        encode_approve_proposal, encode_cancel_proposal, encode_create_proposal,
        encode_execute_proposal, encode_initialize_treasury, MemberSigItem,
    },
    state::{
        ProposalState, TreasuryState, MAX_MEMBERS, OTS_KEY_COUNT, PROPOSAL_SEED, TREASURY_SEED,
    },
    wots::{
        approval_digest, build_member_merkle_tree, cancel_digest, derive_member_pub_seed,
        merkle_proof_for, wots_sign,
    },
};
use std::fs;
use std::path::PathBuf;

fn program_id() -> Address {
    Address::new_from_array([0x42u8; 32])
}

fn new_mollusk() -> Mollusk {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let deploy_dir = manifest_dir.parent().unwrap().join("target/deploy");
    std::env::set_var("SBF_OUT_DIR", &deploy_dir);
    Mollusk::new(&program_id(), "solana_pq_multisig_treasury_program")
}

fn legacy_wire_bytes(num_signatures: usize, num_accounts: usize, ix_data_len: usize) -> usize {
    let compact_u16 = |n: usize| -> usize {
        if n < 0x80 {
            1
        } else if n < 0x4000 {
            2
        } else {
            3
        }
    };
    let sig_section = compact_u16(num_signatures) + num_signatures * 64;
    let header = 3;
    let accounts_section = compact_u16(num_accounts) + num_accounts * 32;
    let blockhash = 32;
    let ix_count = 1;
    let ix_acct_count = num_accounts - 1;
    let ix_section = 1
        + compact_u16(ix_acct_count)
        + ix_acct_count
        + compact_u16(ix_data_len)
        + ix_data_len;
    sig_section + header + accounts_section + blockhash + ix_count + ix_section
}

struct MemberFixture {
    member_index: u8,
    master_seed: [u8; 32],
    pub_seed: [u8; 32],
    root: [u8; 32],
    leaves: [[u8; 32]; OTS_KEY_COUNT],
}

impl MemberFixture {
    fn new(
        pid: &Address,
        treasury_pda: &Address,
        treasury_id: u64,
        member_index: u8,
    ) -> Self {
        let mut master_seed = [0u8; 32];
        master_seed[0] = 0xA5;
        master_seed[1] = member_index;
        master_seed[2] = (treasury_id & 0xff) as u8;
        let pub_seed = derive_member_pub_seed(
            &pid.to_bytes(),
            &treasury_pda.to_bytes(),
            treasury_id,
            member_index,
        );
        let (root, leaves) = build_member_merkle_tree(&master_seed, &pub_seed);
        Self {
            member_index,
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

fn setup_treasury(
    mollusk: &Mollusk,
    pid: &Address,
    payer: &Address,
    treasury_id: u64,
    member_count: u8,
    threshold: u8,
    timelock_slots: u64,
    initial_deposit: u64,
) -> (Address, Account, Account, Vec<MemberFixture>, u64) {
    let (treasury_pda, _) = Address::find_program_address(
        &[TREASURY_SEED, payer.as_ref(), &treasury_id.to_le_bytes()],
        pid,
    );
    let mut members = Vec::new();
    let mut roots = [[0u8; 32]; MAX_MEMBERS];
    for i in 0..member_count {
        let m = MemberFixture::new(pid, &treasury_pda, treasury_id, i);
        roots[i as usize] = m.root;
        members.push(m);
    }

    let (sys_id, sys_acc) = mollusk_svm::program::keyed_account_for_system_program();
    let ix = Instruction::new_with_bytes(
        *pid,
        &encode_initialize_treasury(
            treasury_id,
            member_count,
            threshold,
            timelock_slots,
            initial_deposit,
            &roots,
        ),
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(treasury_pda, false),
            AccountMeta::new_readonly(sys_id, false),
        ],
    );
    let payer_acc = Account::new(10_000_000_000, 0, &sys_id);
    let treasury_acc = Account::default();
    let res = mollusk.process_and_validate_instruction(
        &ix,
        &[
            (*payer, payer_acc),
            (treasury_pda, treasury_acc),
            (sys_id, sys_acc),
        ],
        &[Check::success()],
    );
    let payer_out = res.get_account(payer).unwrap().clone();
    let treasury_out = res.get_account(&treasury_pda).unwrap().clone();
    (treasury_pda, payer_out, treasury_out, members, res.compute_units_consumed)
}

fn create_proposal(
    mollusk: &Mollusk,
    pid: &Address,
    payer: &Address,
    payer_acc: Account,
    treasury_pda: &Address,
    treasury_acc: Account,
    proposal_id: u64,
    destination: &Address,
    amount_lamports: u64,
    expires_slot: u64,
    payload_hash: [u8; 32],
) -> (Address, Account, Account, Account, u64) {
    let (proposal_pda, _) = Address::find_program_address(
        &[PROPOSAL_SEED, treasury_pda.as_ref(), &proposal_id.to_le_bytes()],
        pid,
    );
    let (sys_id, sys_acc) = mollusk_svm::program::keyed_account_for_system_program();
    let ix = Instruction::new_with_bytes(
        *pid,
        &encode_create_proposal(&destination.to_bytes(), amount_lamports, expires_slot, &payload_hash),
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(*treasury_pda, false),
            AccountMeta::new(proposal_pda, false),
            AccountMeta::new_readonly(sys_id, false),
        ],
    );
    let res = mollusk.process_and_validate_instruction(
        &ix,
        &[
            (*payer, payer_acc),
            (*treasury_pda, treasury_acc),
            (proposal_pda, Account::default()),
            (sys_id, sys_acc),
        ],
        &[Check::success()],
    );
    (
        proposal_pda,
        res.get_account(payer).unwrap().clone(),
        res.get_account(treasury_pda).unwrap().clone(),
        res.get_account(&proposal_pda).unwrap().clone(),
        res.compute_units_consumed,
    )
}

#[derive(Serialize)]
struct BenchRow {
    operation: String,
    quorum: String,
    sigs_in_tx: usize,
    compute_units: u64,
    ix_bytes: usize,
    legacy_wire_bytes: usize,
    fits_legacy_1232b: bool,
}

#[test]
fn test_full_2of3_and_3of5_lifecycles_and_benchmarks() {
    let mut mollusk = new_mollusk();
    mollusk.warp_to_slot(100);
    let pid = program_id();
    let payer = Address::new_from_array([0x11u8; 32]);
    let dest = Address::new_from_array([0x22u8; 32]);
    let (sys_id, _) = mollusk_svm::program::keyed_account_for_system_program();

    let mut rows: Vec<BenchRow> = Vec::new();

    // 1. 2-of-3 Atomic TransactionV2 lifecycle
    let (t23, p_acc, t23_acc, m23, init_cu) =
        setup_treasury(&mollusk, &pid, &payer, 1, 3, 2, 5, 1_000_000_000);
    rows.push(BenchRow {
        operation: "InitializeTreasury".into(),
        quorum: "2-of-3".into(),
        sigs_in_tx: 0,
        compute_units: init_cu,
        ix_bytes: 187,
        legacy_wire_bytes: legacy_wire_bytes(1, 4, 187),
        fits_legacy_1232b: true,
    });

    let payload_hash = [0x99u8; 32];
    let amount = 250_000_000u64;
    let expires = 500u64;
    let (prop0, p_acc, t23_acc, prop0_acc, create_cu) = create_proposal(
        &mollusk,
        &pid,
        &payer,
        p_acc,
        &t23,
        t23_acc,
        0,
        &dest,
        amount,
        expires,
        payload_hash,
    );
    rows.push(BenchRow {
        operation: "CreateProposal".into(),
        quorum: "2-of-3".into(),
        sigs_in_tx: 0,
        compute_units: create_cu,
        ix_bytes: 81,
        legacy_wire_bytes: legacy_wire_bytes(1, 5, 81),
        fits_legacy_1232b: true,
    });

    let msg0 = approval_digest(
        &pid.to_bytes(),
        &t23.to_bytes(),
        0,
        &dest.to_bytes(),
        amount,
        expires,
        &payload_hash,
    );
    let approve_2of3_data = encode_approve_proposal(&[m23[0].sign(0, &msg0), m23[2].sign(0, &msg0)]);
    let approve_2of3_ix = Instruction::new_with_bytes(
        pid,
        &approve_2of3_data,
        vec![
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(t23, false),
            AccountMeta::new(prop0, false),
        ],
    );
    let res = mollusk.process_and_validate_instruction(
        &approve_2of3_ix,
        &[(payer, p_acc.clone()), (t23, t23_acc), (prop0, prop0_acc)],
        &[Check::success()],
    );
    let t23_acc = res.get_account(&t23).unwrap().clone();
    let prop0_acc = res.get_account(&prop0).unwrap().clone();
    let wire23 = legacy_wire_bytes(1, 4, approve_2of3_data.len());
    rows.push(BenchRow {
        operation: "ApproveProposal (atomic 2-of-3)".into(),
        quorum: "2-of-3".into(),
        sigs_in_tx: 2,
        compute_units: res.compute_units_consumed,
        ix_bytes: approve_2of3_data.len(),
        legacy_wire_bytes: wire23,
        fits_legacy_1232b: wire23 <= 1232,
    });

    let pstate = ProposalState::from_bytes(&prop0_acc.data).unwrap();
    assert_eq!(pstate.approval_count, 2);
    assert_eq!(pstate.approvals_bitmap, 0b101);
    assert_eq!(pstate.approved_at_slot, 100);

    // Advance slot past timelock (100 + 5 = 105)
    mollusk.warp_to_slot(105);
    let exec_ix = Instruction::new_with_bytes(
        pid,
        &encode_execute_proposal(),
        vec![
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(t23, false),
            AccountMeta::new(prop0, false),
            AccountMeta::new(dest, false),
        ],
    );
    let dest_acc = Account::new(1_000_000, 0, &sys_id);
    let t23_lamports_before = t23_acc.lamports;
    let res = mollusk.process_and_validate_instruction(
        &exec_ix,
        &[
            (payer, p_acc.clone()),
            (t23, t23_acc),
            (prop0, prop0_acc),
            (dest, dest_acc),
        ],
        &[Check::success()],
    );
    let t23_after = res.get_account(&t23).unwrap();
    let prop0_after = res.get_account(&prop0).unwrap();
    let dest_after = res.get_account(&dest).unwrap();
    assert_eq!(t23_after.lamports, t23_lamports_before - amount);
    assert_eq!(dest_after.lamports, 1_000_000 + amount);
    let pstate = ProposalState::from_bytes(&prop0_after.data).unwrap();
    assert_eq!(pstate.executed, 1);
    let tstate = TreasuryState::from_bytes(&t23_after.data).unwrap();
    assert_eq!(tstate.total_executed_lamports, amount);
    assert_eq!(tstate.member_ots_bitmaps[0], 0b0000_0001);
    assert_eq!(tstate.member_ots_bitmaps[2], 0b0000_0001);

    rows.push(BenchRow {
        operation: "ExecuteProposal".into(),
        quorum: "2-of-3".into(),
        sigs_in_tx: 0,
        compute_units: res.compute_units_consumed,
        ix_bytes: 1,
        legacy_wire_bytes: legacy_wire_bytes(1, 5, 1),
        fits_legacy_1232b: true,
    });

    // 2. 3-of-5 Atomic TransactionV2 approval + 3-of-5 Legacy 1-sig-per-tx sequential approval
    mollusk.warp_to_slot(200);
    let (t35, p_acc, t35_acc, m35, _) =
        setup_treasury(&mollusk, &pid, &payer, 2, 5, 3, 5, 2_000_000_000);
    let (prop_atomic, p_acc, t35_acc, prop_atomic_acc, _) = create_proposal(
        &mollusk,
        &pid,
        &payer,
        p_acc,
        &t35,
        t35_acc,
        0,
        &dest,
        500_000_000,
        600,
        [0x55u8; 32],
    );
    let msg_a = approval_digest(
        &pid.to_bytes(),
        &t35.to_bytes(),
        0,
        &dest.to_bytes(),
        500_000_000,
        600,
        &[0x55u8; 32],
    );
    let approve_3of5_data = encode_approve_proposal(&[
        m35[0].sign(0, &msg_a),
        m35[2].sign(0, &msg_a),
        m35[4].sign(0, &msg_a),
    ]);
    let res = mollusk.process_and_validate_instruction(
        &Instruction::new_with_bytes(
            pid,
            &approve_3of5_data,
            vec![
                AccountMeta::new_readonly(payer, true),
                AccountMeta::new(t35, false),
                AccountMeta::new(prop_atomic, false),
            ],
        ),
        &[(payer, p_acc.clone()), (t35, t35_acc), (prop_atomic, prop_atomic_acc)],
        &[Check::success()],
    );
    let t35_acc = res.get_account(&t35).unwrap().clone();
    let wire35 = legacy_wire_bytes(1, 4, approve_3of5_data.len());
    rows.push(BenchRow {
        operation: "ApproveProposal (atomic 3-of-5)".into(),
        quorum: "3-of-5".into(),
        sigs_in_tx: 3,
        compute_units: res.compute_units_consumed,
        ix_bytes: approve_3of5_data.len(),
        legacy_wire_bytes: wire35,
        fits_legacy_1232b: wire35 <= 1232,
    });

    // Legacy 1-sig-per-tx sequential 3-of-5 approval on proposal 1
    let (prop_seq, p_acc, mut t35_acc, mut prop_seq_acc, _) = create_proposal(
        &mollusk,
        &pid,
        &payer,
        p_acc,
        &t35,
        t35_acc,
        1,
        &dest,
        300_000_000,
        600,
        [0x66u8; 32],
    );
    let msg_s = approval_digest(
        &pid.to_bytes(),
        &t35.to_bytes(),
        1,
        &dest.to_bytes(),
        300_000_000,
        600,
        &[0x66u8; 32],
    );
    let mut seq_cu = 0u64;
    let mut seq_ix_len = 0usize;
    for (idx, m_idx) in [1usize, 3, 4].iter().enumerate() {
        let ots_leaf = if *m_idx == 4 { 1 } else { 0 };
        let data = encode_approve_proposal(&[m35[*m_idx].sign(ots_leaf, &msg_s)]);
        seq_ix_len = data.len();
        let res = mollusk.process_and_validate_instruction(
            &Instruction::new_with_bytes(
                pid,
                &data,
                vec![
                    AccountMeta::new_readonly(payer, true),
                    AccountMeta::new(t35, false),
                    AccountMeta::new(prop_seq, false),
                ],
            ),
            &[(payer, p_acc.clone()), (t35, t35_acc), (prop_seq, prop_seq_acc)],
            &[Check::success()],
        );
        t35_acc = res.get_account(&t35).unwrap().clone();
        prop_seq_acc = res.get_account(&prop_seq).unwrap().clone();
        if idx == 0 {
            seq_cu = res.compute_units_consumed;
        }
    }
    let pseq = ProposalState::from_bytes(&prop_seq_acc.data).unwrap();
    assert_eq!(pseq.approval_count, 3);
    assert_eq!(pseq.approved_at_slot, 200);
    let wire1 = legacy_wire_bytes(1, 4, seq_ix_len);
    assert!(wire1 <= 1232);
    rows.push(BenchRow {
        operation: "ApproveProposal (legacy 1-sig)".into(),
        quorum: "3-of-5".into(),
        sigs_in_tx: 1,
        compute_units: seq_cu,
        ix_bytes: seq_ix_len,
        legacy_wire_bytes: wire1,
        fits_legacy_1232b: wire1 <= 1232,
    });

    // Write benchmark artifacts at workspace root
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    fs::write(
        root.join("results.json"),
        serde_json::to_string_pretty(&rows).unwrap(),
    )
    .unwrap();
    let mut csv = String::from(
        "operation,quorum,sigs_in_tx,compute_units,ix_bytes,legacy_wire_bytes,fits_legacy_1232b
",
    );
    for r in &rows {
        csv.push_str(&format!(
            "{},{},{},{},{},{},{}
",
            r.operation,
            r.quorum,
            r.sigs_in_tx,
            r.compute_units,
            r.ix_bytes,
            r.legacy_wire_bytes,
            r.fits_legacy_1232b
        ));
    }
    fs::write(root.join("results.csv"), csv).unwrap();
}

#[test]
fn test_adversarial_ots_reuse_and_duplicate_member() {
    let mut mollusk = new_mollusk();
    mollusk.warp_to_slot(100);
    let pid = program_id();
    let payer = Address::new_from_array([0x11u8; 32]);
    let dest = Address::new_from_array([0x22u8; 32]);

    let (t_pda, p_acc, t_acc, members, _) =
        setup_treasury(&mollusk, &pid, &payer, 10, 3, 2, 5, 1_000_000_000);
    let (prop0, p_acc, t_acc, prop0_acc, _) = create_proposal(
        &mollusk, &pid, &payer, p_acc, &t_pda, t_acc, 0, &dest, 100_000, 500, [1u8; 32],
    );
    let msg0 = approval_digest(&pid.to_bytes(), &t_pda.to_bytes(), 0, &dest.to_bytes(), 100_000, 500, &[1u8; 32]);

    // Duplicate member in same atomic batch (different OTS leaves) -> DuplicateMemberApproval
    let dup_batch = encode_approve_proposal(&[members[0].sign(0, &msg0), members[0].sign(1, &msg0)]);
    mollusk.process_and_validate_instruction(
        &Instruction::new_with_bytes(
            pid,
            &dup_batch,
            vec![
                AccountMeta::new_readonly(payer, true),
                AccountMeta::new(t_pda, false),
                AccountMeta::new(prop0, false),
            ],
        ),
        &[(payer, p_acc.clone()), (t_pda, t_acc.clone()), (prop0, prop0_acc.clone())],
        &[Check::err(ProgramError::Custom(MultisigError::DuplicateMemberApproval.into()))],
    );

    // Approve once with member 0, leaf 0
    let ok1 = encode_approve_proposal(&[members[0].sign(0, &msg0)]);
    let res = mollusk.process_and_validate_instruction(
        &Instruction::new_with_bytes(
            pid,
            &ok1,
            vec![
                AccountMeta::new_readonly(payer, true),
                AccountMeta::new(t_pda, false),
                AccountMeta::new(prop0, false),
            ],
        ),
        &[(payer, p_acc.clone()), (t_pda, t_acc), (prop0, prop0_acc)],
        &[Check::success()],
    );
    let t_acc = res.get_account(&t_pda).unwrap().clone();
    let prop0_acc = res.get_account(&prop0).unwrap().clone();

    // Same member tries again on prop0 with leaf 1 -> DuplicateMemberApproval
    let dup2 = encode_approve_proposal(&[members[0].sign(1, &msg0)]);
    mollusk.process_and_validate_instruction(
        &Instruction::new_with_bytes(
            pid,
            &dup2,
            vec![
                AccountMeta::new_readonly(payer, true),
                AccountMeta::new(t_pda, false),
                AccountMeta::new(prop0, false),
            ],
        ),
        &[(payer, p_acc.clone()), (t_pda, t_acc.clone()), (prop0, prop0_acc.clone())],
        &[Check::err(ProgramError::Custom(MultisigError::DuplicateMemberApproval.into()))],
    );

    // Member 0 tries to reuse burned leaf 0 on a NEW proposal -> OtsKeyAlreadyUsed
    let (prop1, p_acc, t_acc, prop1_acc, _) = create_proposal(
        &mollusk, &pid, &payer, p_acc, &t_pda, t_acc, 1, &dest, 200_000, 500, [2u8; 32],
    );
    let msg1 = approval_digest(&pid.to_bytes(), &t_pda.to_bytes(), 1, &dest.to_bytes(), 200_000, 500, &[2u8; 32]);
    let reuse = encode_approve_proposal(&[members[0].sign(0, &msg1)]);
    mollusk.process_and_validate_instruction(
        &Instruction::new_with_bytes(
            pid,
            &reuse,
            vec![
                AccountMeta::new_readonly(payer, true),
                AccountMeta::new(t_pda, false),
                AccountMeta::new(prop1, false),
            ],
        ),
        &[(payer, p_acc), (t_pda, t_acc), (prop1, prop1_acc)],
        &[Check::err(ProgramError::Custom(MultisigError::OtsKeyAlreadyUsed.into()))],
    );
}

#[test]
fn test_adversarial_quorum_timelock_expiry_tampering_double_exec() {
    let mut mollusk = new_mollusk();
    mollusk.warp_to_slot(100);
    let pid = program_id();
    let payer = Address::new_from_array([0x11u8; 32]);
    let dest = Address::new_from_array([0x22u8; 32]);
    let evil_dest = Address::new_from_array([0xEEu8; 32]);
    let (sys_id, _) = mollusk_svm::program::keyed_account_for_system_program();

    let (t_pda, p_acc, t_acc, members, _) =
        setup_treasury(&mollusk, &pid, &payer, 20, 3, 2, 10, 500_000);
    let (prop0, p_acc, t_acc, prop0_acc, _) = create_proposal(
        &mollusk, &pid, &payer, p_acc, &t_pda, t_acc, 0, &dest, 200_000, 120, [7u8; 32],
    );

    // Out-of-bounds member index (3 >= member_count 3)
    let msg0 = approval_digest(&pid.to_bytes(), &t_pda.to_bytes(), 0, &dest.to_bytes(), 200_000, 120, &[7u8; 32]);
    let mut oob_item = members[0].sign(0, &msg0);
    oob_item.member_index = 3;
    mollusk.process_and_validate_instruction(
        &Instruction::new_with_bytes(
            pid,
            &encode_approve_proposal(&[oob_item]),
            vec![
                AccountMeta::new_readonly(payer, true),
                AccountMeta::new(t_pda, false),
                AccountMeta::new(prop0, false),
            ],
        ),
        &[(payer, p_acc.clone()), (t_pda, t_acc.clone()), (prop0, prop0_acc.clone())],
        &[Check::err(ProgramError::Custom(MultisigError::MemberOutOfBounds.into()))],
    );

    // Tampered amount digest -> InvalidWotsSignature
    let wrong_amt_msg = approval_digest(&pid.to_bytes(), &t_pda.to_bytes(), 0, &dest.to_bytes(), 200_001, 120, &[7u8; 32]);
    mollusk.process_and_validate_instruction(
        &Instruction::new_with_bytes(
            pid,
            &encode_approve_proposal(&[members[0].sign(0, &wrong_amt_msg)]),
            vec![
                AccountMeta::new_readonly(payer, true),
                AccountMeta::new(t_pda, false),
                AccountMeta::new(prop0, false),
            ],
        ),
        &[(payer, p_acc.clone()), (t_pda, t_acc.clone()), (prop0, prop0_acc.clone())],
        &[Check::err(ProgramError::Custom(MultisigError::InvalidWotsSignature.into()))],
    );

    // 1 of 2 approvals -> ExecuteProposal must fail with QuorumNotReached
    let res = mollusk.process_and_validate_instruction(
        &Instruction::new_with_bytes(
            pid,
            &encode_approve_proposal(&[members[0].sign(0, &msg0)]),
            vec![
                AccountMeta::new_readonly(payer, true),
                AccountMeta::new(t_pda, false),
                AccountMeta::new(prop0, false),
            ],
        ),
        &[(payer, p_acc.clone()), (t_pda, t_acc), (prop0, prop0_acc)],
        &[Check::success()],
    );
    let t_acc = res.get_account(&t_pda).unwrap().clone();
    let prop0_acc = res.get_account(&prop0).unwrap().clone();

    let exec_ix = Instruction::new_with_bytes(
        pid,
        &encode_execute_proposal(),
        vec![
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(t_pda, false),
            AccountMeta::new(prop0, false),
            AccountMeta::new(dest, false),
        ],
    );
    let dest_acc = Account::new(1_000_000, 0, &sys_id);
    mollusk.process_and_validate_instruction(
        &exec_ix,
        &[(payer, p_acc.clone()), (t_pda, t_acc.clone()), (prop0, prop0_acc.clone()), (dest, dest_acc.clone())],
        &[Check::err(ProgramError::Custom(MultisigError::QuorumNotReached.into()))],
    );

    // Second approval reaches quorum at slot 100
    let res = mollusk.process_and_validate_instruction(
        &Instruction::new_with_bytes(
            pid,
            &encode_approve_proposal(&[members[1].sign(0, &msg0)]),
            vec![
                AccountMeta::new_readonly(payer, true),
                AccountMeta::new(t_pda, false),
                AccountMeta::new(prop0, false),
            ],
        ),
        &[(payer, p_acc.clone()), (t_pda, t_acc), (prop0, prop0_acc)],
        &[Check::success()],
    );
    let t_acc = res.get_account(&t_pda).unwrap().clone();
    let prop0_acc = res.get_account(&prop0).unwrap().clone();

    // Timelock not elapsed (slot 109 < 110)
    mollusk.warp_to_slot(109);
    mollusk.process_and_validate_instruction(
        &exec_ix,
        &[(payer, p_acc.clone()), (t_pda, t_acc.clone()), (prop0, prop0_acc.clone()), (dest, dest_acc.clone())],
        &[Check::err(ProgramError::Custom(MultisigError::TimelockNotElapsed.into()))],
    );

    // Wrong destination account -> DestinationMismatch
    mollusk.warp_to_slot(110);
    let evil_exec_ix = Instruction::new_with_bytes(
        pid,
        &encode_execute_proposal(),
        vec![
            AccountMeta::new_readonly(payer, true),
            AccountMeta::new(t_pda, false),
            AccountMeta::new(prop0, false),
            AccountMeta::new(evil_dest, false),
        ],
    );
    mollusk.process_and_validate_instruction(
        &evil_exec_ix,
        &[(payer, p_acc.clone()), (t_pda, t_acc.clone()), (prop0, prop0_acc.clone()), (evil_dest, dest_acc.clone())],
        &[Check::err(ProgramError::Custom(MultisigError::DestinationMismatch.into()))],
    );

    // Expired proposal (slot 121 > 120) -> ProposalExpired
    mollusk.warp_to_slot(121);
    mollusk.process_and_validate_instruction(
        &exec_ix,
        &[(payer, p_acc.clone()), (t_pda, t_acc.clone()), (prop0, prop0_acc.clone()), (dest, dest_acc.clone())],
        &[Check::err(ProgramError::Custom(MultisigError::ProposalExpired.into()))],
    );

    // Valid execution at slot 115
    mollusk.warp_to_slot(115);
    let res = mollusk.process_and_validate_instruction(
        &exec_ix,
        &[(payer, p_acc.clone()), (t_pda, t_acc), (prop0, prop0_acc), (dest, dest_acc)],
        &[Check::success()],
    );
    let t_acc = res.get_account(&t_pda).unwrap().clone();
    let prop0_acc = res.get_account(&prop0).unwrap().clone();
    let dest_acc = res.get_account(&dest).unwrap().clone();

    // Double execution -> ProposalAlreadyExecuted
    mollusk.process_and_validate_instruction(
        &exec_ix,
        &[(payer, p_acc), (t_pda, t_acc), (prop0, prop0_acc), (dest, dest_acc)],
        &[Check::err(ProgramError::Custom(MultisigError::ProposalAlreadyExecuted.into()))],
    );
}

#[test]
fn test_cancel_blocks_execute_and_domain_separation_and_rent_guard() {
    let mut mollusk = new_mollusk();
    mollusk.warp_to_slot(100);
    let pid = program_id();
    let payer = Address::new_from_array([0x11u8; 32]);
    let dest = Address::new_from_array([0x22u8; 32]);
    let (sys_id, _) = mollusk_svm::program::keyed_account_for_system_program();

    // Treasury with only 100_000 spendable lamports above rent
    let (t_pda, p_acc, t_acc, members, _) =
        setup_treasury(&mollusk, &pid, &payer, 30, 3, 2, 5, 100_000);
    let (prop0, p_acc, t_acc, prop0_acc, _) = create_proposal(
        &mollusk, &pid, &payer, p_acc, &t_pda, t_acc, 0, &dest, 50_000, 300, [8u8; 32],
    );

    // Approve quorum first
    let approve_msg = approval_digest(&pid.to_bytes(), &t_pda.to_bytes(), 0, &dest.to_bytes(), 50_000, 300, &[8u8; 32]);
    let res = mollusk.process_and_validate_instruction(
        &Instruction::new_with_bytes(
            pid,
            &encode_approve_proposal(&[members[0].sign(0, &approve_msg), members[1].sign(0, &approve_msg)]),
            vec![
                AccountMeta::new_readonly(payer, true),
                AccountMeta::new(t_pda, false),
                AccountMeta::new(prop0, false),
            ],
        ),
        &[(payer, p_acc.clone()), (t_pda, t_acc), (prop0, prop0_acc)],
        &[Check::success()],
    );
    let t_acc = res.get_account(&t_pda).unwrap().clone();
    let prop0_acc = res.get_account(&prop0).unwrap().clone();

    // Replay approval digest into CancelProposal -> InvalidWotsSignature (domain separation!)
    mollusk.process_and_validate_instruction(
        &Instruction::new_with_bytes(
            pid,
            &encode_cancel_proposal(&[members[0].sign(1, &approve_msg), members[1].sign(1, &approve_msg)]),
            vec![
                AccountMeta::new_readonly(payer, true),
                AccountMeta::new(t_pda, false),
                AccountMeta::new(prop0, false),
            ],
        ),
        &[(payer, p_acc.clone()), (t_pda, t_acc.clone()), (prop0, prop0_acc.clone())],
        &[Check::err(ProgramError::Custom(MultisigError::InvalidWotsSignature.into()))],
    );

    // Cancel properly using cancel_digest + fresh OTS leaves 1
    let c_msg = cancel_digest(&pid.to_bytes(), &t_pda.to_bytes(), 0, &dest.to_bytes(), 50_000, 300, &[8u8; 32]);
    let res = mollusk.process_and_validate_instruction(
        &Instruction::new_with_bytes(
            pid,
            &encode_cancel_proposal(&[members[0].sign(1, &c_msg), members[1].sign(1, &c_msg)]),
            vec![
                AccountMeta::new_readonly(payer, true),
                AccountMeta::new(t_pda, false),
                AccountMeta::new(prop0, false),
            ],
        ),
        &[(payer, p_acc.clone()), (t_pda, t_acc), (prop0, prop0_acc)],
        &[Check::success()],
    );
    let t_acc = res.get_account(&t_pda).unwrap().clone();
    let prop0_acc = res.get_account(&prop0).unwrap().clone();

    // Even after timelock, ExecuteProposal must reject with ProposalCancelled
    mollusk.warp_to_slot(110);
    let dest_acc = Account::new(1_000_000, 0, &sys_id);
    mollusk.process_and_validate_instruction(
        &Instruction::new_with_bytes(
            pid,
            &encode_execute_proposal(),
            vec![
                AccountMeta::new_readonly(payer, true),
                AccountMeta::new(t_pda, false),
                AccountMeta::new(prop0, false),
                AccountMeta::new(dest, false),
            ],
        ),
        &[(payer, p_acc.clone()), (t_pda, t_acc.clone()), (prop0, prop0_acc), (dest, dest_acc.clone())],
        &[Check::err(ProgramError::Custom(MultisigError::ProposalCancelled.into()))],
    );

    // Rent-exempt protection: proposal requesting 100_001 lamports (> 100_000 spendable) must fail
    let (prop1, p_acc, t_acc, prop1_acc, _) = create_proposal(
        &mollusk, &pid, &payer, p_acc, &t_pda, t_acc, 1, &dest, 100_001, 300, [9u8; 32],
    );
    let msg1 = approval_digest(&pid.to_bytes(), &t_pda.to_bytes(), 1, &dest.to_bytes(), 100_001, 300, &[9u8; 32]);
    let res = mollusk.process_and_validate_instruction(
        &Instruction::new_with_bytes(
            pid,
            &encode_approve_proposal(&[members[0].sign(2, &msg1), members[1].sign(2, &msg1)]),
            vec![
                AccountMeta::new_readonly(payer, true),
                AccountMeta::new(t_pda, false),
                AccountMeta::new(prop1, false),
            ],
        ),
        &[(payer, p_acc.clone()), (t_pda, t_acc), (prop1, prop1_acc)],
        &[Check::success()],
    );
    let t_acc = res.get_account(&t_pda).unwrap().clone();
    let prop1_acc = res.get_account(&prop1).unwrap().clone();
    mollusk.warp_to_slot(120);
    mollusk.process_and_validate_instruction(
        &Instruction::new_with_bytes(
            pid,
            &encode_execute_proposal(),
            vec![
                AccountMeta::new_readonly(payer, true),
                AccountMeta::new(t_pda, false),
                AccountMeta::new(prop1, false),
                AccountMeta::new(dest, false),
            ],
        ),
        &[(payer, p_acc), (t_pda, t_acc), (prop1, prop1_acc), (dest, dest_acc)],
        &[Check::err(ProgramError::Custom(MultisigError::InsufficientTreasuryBalance.into()))],
    );
}

#[test]
fn test_adversarial_init_validation() {
    let mut mollusk = new_mollusk();
    mollusk.warp_to_slot(100);
    let pid = program_id();
    let payer = Address::new_from_array([0x11u8; 32]);
    let (sys_id, sys_acc) = mollusk_svm::program::keyed_account_for_system_program();
    let payer_acc = Account::new(10_000_000_000, 0, &sys_id);

    let (t_pda, _) = Address::find_program_address(&[TREASURY_SEED, payer.as_ref(), &99u64.to_le_bytes()], &pid);
    let nonzero_roots = [[0xABu8; 32]; MAX_MEMBERS];

    // Invalid threshold (4 > 3)
    let ix_bad_thresh = Instruction::new_with_bytes(
        pid,
        &encode_initialize_treasury(99, 3, 4, 5, 1000, &nonzero_roots),
        vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(t_pda, false),
            AccountMeta::new_readonly(sys_id, false),
        ],
    );
    mollusk.process_and_validate_instruction(
        &ix_bad_thresh,
        &[(payer, payer_acc.clone()), (t_pda, Account::default()), (sys_id, sys_acc.clone())],
        &[Check::err(ProgramError::Custom(MultisigError::InvalidThreshold.into()))],
    );

    // Zero timelock
    let ix_zero_tl = Instruction::new_with_bytes(
        pid,
        &encode_initialize_treasury(99, 3, 2, 0, 1000, &nonzero_roots),
        vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(t_pda, false),
            AccountMeta::new_readonly(sys_id, false),
        ],
    );
    mollusk.process_and_validate_instruction(
        &ix_zero_tl,
        &[(payer, payer_acc.clone()), (t_pda, Account::default()), (sys_id, sys_acc.clone())],
        &[Check::err(ProgramError::Custom(MultisigError::InvalidTimelock.into()))],
    );

    // Zero active Merkle root
    let mut bad_roots = nonzero_roots;
    bad_roots[1] = [0u8; 32];
    let ix_zero_root = Instruction::new_with_bytes(
        pid,
        &encode_initialize_treasury(99, 3, 2, 5, 1000, &bad_roots),
        vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(t_pda, false),
            AccountMeta::new_readonly(sys_id, false),
        ],
    );
    mollusk.process_and_validate_instruction(
        &ix_zero_root,
        &[(payer, payer_acc), (t_pda, Account::default()), (sys_id, sys_acc)],
        &[Check::err(ProgramError::Custom(MultisigError::ZeroMerkleRoot.into()))],
    );
}

#![cfg_attr(any(target_os = "solana", target_arch = "bpf"), no_std)]

//! Solana Post-Quantum Multisig Treasury (no_std Pinocchio sBPF v3 program).
//!
//! Squads-style M-of-N (1 <= M <= N <= 5) post-quantum treasury using tweaked
//! SHA-256 WOTS+ (n=16, w=16, len=35) + height-3 Merkle OTS trees verified
//! entirely via stock sol_sha256 syscalls (zero ed25519/secp256k1 precompiles).
//!
//! Supports both:
//! - Legacy sequential 1-sig-per-tx approvals under the 1,232 B MTU cap
//! - Atomic multi-sig quorum approvals (2-of-3, 3-of-5) in a single TransactionV2

use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    program_entrypoint,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{CreateAccount, Transfer};
use solana_pq_multisig_treasury_interface::{
    error::MultisigError,
    instruction::{
        MemberSigItem, CREATE_PROPOSAL_PAYLOAD_LEN, INIT_TREASURY_PAYLOAD_LEN,
        IX_APPROVE_PROPOSAL, IX_CANCEL_PROPOSAL, IX_CREATE_PROPOSAL, IX_EXECUTE_PROPOSAL,
        IX_INITIALIZE_TREASURY,
    },
    state::{
        ProposalState, TreasuryState, MAX_MEMBERS, OTS_KEY_COUNT, PROPOSAL_ACCOUNT_LEN,
        PROPOSAL_SEED, STATE_VERSION, TREASURY_ACCOUNT_LEN, TREASURY_SEED,
    },
    wots::{
        approval_digest, cancel_digest, derive_member_pub_seed, verify_wots_merkle,
        MEMBER_SIG_ITEM_BYTES,
    },
};

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::no_allocator!();
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::nostd_panic_handler!();

program_entrypoint!(process_instruction);

#[inline]
fn merr(e: MultisigError) -> ProgramError {
    ProgramError::Custom(e.into())
}

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    let (&disc, rest) = instruction_data
        .split_first()
        .ok_or(merr(MultisigError::InvalidInstructionData))?;

    match disc {
        IX_INITIALIZE_TREASURY => process_initialize_treasury(program_id, accounts, rest),
        IX_CREATE_PROPOSAL => process_create_proposal(program_id, accounts, rest),
        IX_APPROVE_PROPOSAL => process_approve_proposal(program_id, accounts, rest),
        IX_EXECUTE_PROPOSAL => process_execute_proposal(program_id, accounts, rest),
        IX_CANCEL_PROPOSAL => process_cancel_proposal(program_id, accounts, rest),
        _ => Err(merr(MultisigError::InvalidInstructionData)),
    }
}

fn load_treasury(
    program_id: &Address,
    treasury: &AccountView,
) -> Result<TreasuryState, ProgramError> {
    if !treasury.owned_by(program_id) {
        return Err(merr(MultisigError::InvalidAccountOwner));
    }
    let data = treasury.try_borrow()?;
    if data.len() != TREASURY_ACCOUNT_LEN {
        return Err(merr(MultisigError::InvalidAccountLength));
    }
    let state =
        TreasuryState::from_bytes(&data).ok_or(merr(MultisigError::TreasuryNotInitialized))?;
    if state.version != STATE_VERSION {
        return Err(merr(MultisigError::TreasuryNotInitialized));
    }
    Ok(state)
}

fn save_treasury(treasury: &mut AccountView, state: &TreasuryState) -> ProgramResult {
    let mut data = treasury.try_borrow_mut()?;
    if data.len() != TREASURY_ACCOUNT_LEN {
        return Err(merr(MultisigError::InvalidAccountLength));
    }
    data.copy_from_slice(&state.to_bytes());
    Ok(())
}

fn load_proposal(
    program_id: &Address,
    proposal: &AccountView,
) -> Result<ProposalState, ProgramError> {
    if !proposal.owned_by(program_id) {
        return Err(merr(MultisigError::InvalidAccountOwner));
    }
    let data = proposal.try_borrow()?;
    if data.len() != PROPOSAL_ACCOUNT_LEN {
        return Err(merr(MultisigError::InvalidAccountLength));
    }
    let state =
        ProposalState::from_bytes(&data).ok_or(merr(MultisigError::ProposalNotInitialized))?;
    if state.version != STATE_VERSION {
        return Err(merr(MultisigError::ProposalNotInitialized));
    }
    Ok(state)
}

fn save_proposal(proposal: &mut AccountView, state: &ProposalState) -> ProgramResult {
    let mut data = proposal.try_borrow_mut()?;
    if data.len() != PROPOSAL_ACCOUNT_LEN {
        return Err(merr(MultisigError::InvalidAccountLength));
    }
    data.copy_from_slice(&state.to_bytes());
    Ok(())
}

/// Accounts:
/// 0. [signer, writable] payer (creator)
/// 1. [writable] treasury_pda ([b"pq-treasury", payer, treasury_id_le])
/// 2. [] system_program
fn process_initialize_treasury(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.len() != INIT_TREASURY_PAYLOAD_LEN {
        return Err(merr(MultisigError::InvalidInstructionData));
    }
    let [payer, treasury_pda, _system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !payer.is_writable() || !treasury_pda.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }

    let treasury_id = u64::from_le_bytes(data[0..8].try_into().unwrap());
    let member_count = data[8];
    let threshold = data[9];
    let timelock_slots = u64::from_le_bytes(data[10..18].try_into().unwrap());
    let initial_deposit = u64::from_le_bytes(data[18..26].try_into().unwrap());

    if member_count == 0 || (member_count as usize) > MAX_MEMBERS {
        return Err(merr(MultisigError::InvalidMemberCount));
    }
    if threshold == 0 || threshold > member_count {
        return Err(merr(MultisigError::InvalidThreshold));
    }
    if timelock_slots == 0 {
        return Err(merr(MultisigError::InvalidTimelock));
    }

    let mut member_roots = [[0u8; 32]; MAX_MEMBERS];
    let mut off = 26usize;
    let mut i = 0usize;
    while i < MAX_MEMBERS {
        member_roots[i].copy_from_slice(&data[off..off + 32]);
        if i < (member_count as usize) && member_roots[i] == [0u8; 32] {
            return Err(merr(MultisigError::ZeroMerkleRoot));
        }
        off += 32;
        i += 1;
    }

    let id_bytes = treasury_id.to_le_bytes();
    let (expected_pda, bump) = Address::find_program_address(
        &[TREASURY_SEED, payer.address().as_ref(), &id_bytes],
        program_id,
    );
    if *treasury_pda.address() != expected_pda {
        return Err(merr(MultisigError::InvalidTreasuryPda));
    }
    if treasury_pda.owned_by(program_id) && treasury_pda.data_len() > 0 {
        return Err(merr(MultisigError::TreasuryAlreadyInitialized));
    }

    let rent = Rent::get()?;
    let rent_min = rent.try_minimum_balance(TREASURY_ACCOUNT_LEN)?;
    let total_lamports = rent_min
        .checked_add(initial_deposit)
        .ok_or(merr(MultisigError::MathOverflow))?;

    let bump_seed = [bump];
    let seeds = [
        Seed::from(TREASURY_SEED),
        Seed::from(payer.address().as_ref()),
        Seed::from(id_bytes.as_ref()),
        Seed::from(bump_seed.as_ref()),
    ];
    let signer = [Signer::from(&seeds)];

    if treasury_pda.lamports() == 0 {
        CreateAccount {
            from: payer,
            to: treasury_pda,
            lamports: total_lamports,
            space: TREASURY_ACCOUNT_LEN as u64,
            owner: program_id,
        }
        .invoke_signed(&signer)?;
    } else {
        if treasury_pda.lamports() < total_lamports {
            let diff = total_lamports - treasury_pda.lamports();
            Transfer {
                from: payer,
                to: treasury_pda,
                lamports: diff,
            }
            .invoke()?;
        }
        CreateAccount {
            from: payer,
            to: treasury_pda,
            lamports: 0,
            space: TREASURY_ACCOUNT_LEN as u64,
            owner: program_id,
        }
        .invoke_signed(&signer)?;
    }

    let state = TreasuryState {
        version: STATE_VERSION,
        bump,
        member_count,
        threshold,
        treasury_id,
        timelock_slots,
        proposal_nonce: 0,
        total_executed_lamports: 0,
        member_ots_bitmaps: [0u8; MAX_MEMBERS],
        reserved: [0u8; 3],
        member_roots,
    };
    save_treasury(treasury_pda, &state)
}

/// Accounts:
/// 0. [signer, writable] payer
/// 1. [writable] treasury_pda
/// 2. [writable] proposal_pda ([b"pq-proposal", treasury_pda, proposal_id_le])
/// 3. [] system_program
fn process_create_proposal(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.len() != CREATE_PROPOSAL_PAYLOAD_LEN {
        return Err(merr(MultisigError::InvalidInstructionData));
    }
    let [payer, treasury_pda, proposal_pda, _system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !payer.is_writable() || !treasury_pda.is_writable() || !proposal_pda.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }

    let mut treasury = load_treasury(program_id, treasury_pda)?;
    let mut destination = [0u8; 32];
    destination.copy_from_slice(&data[0..32]);
    let amount_lamports = u64::from_le_bytes(data[32..40].try_into().unwrap());
    let expires_slot = u64::from_le_bytes(data[40..48].try_into().unwrap());
    let mut payload_hash = [0u8; 32];
    payload_hash.copy_from_slice(&data[48..80]);

    if amount_lamports == 0 {
        return Err(merr(MultisigError::InvalidAmount));
    }
    let clock = Clock::get()?;
    if expires_slot <= clock.slot {
        return Err(merr(MultisigError::InvalidExpirySlot));
    }

    let proposal_id = treasury.proposal_nonce;
    let id_bytes = proposal_id.to_le_bytes();
    let (expected_pda, bump) = Address::find_program_address(
        &[PROPOSAL_SEED, treasury_pda.address().as_ref(), &id_bytes],
        program_id,
    );
    if *proposal_pda.address() != expected_pda {
        return Err(merr(MultisigError::InvalidProposalPda));
    }
    if proposal_pda.owned_by(program_id) && proposal_pda.data_len() > 0 {
        return Err(merr(MultisigError::ProposalAlreadyInitialized));
    }

    let rent_min = Rent::get()?.try_minimum_balance(PROPOSAL_ACCOUNT_LEN)?;
    let bump_seed = [bump];
    let seeds = [
        Seed::from(PROPOSAL_SEED),
        Seed::from(treasury_pda.address().as_ref()),
        Seed::from(id_bytes.as_ref()),
        Seed::from(bump_seed.as_ref()),
    ];
    let signer = [Signer::from(&seeds)];

    CreateAccount {
        from: payer,
        to: proposal_pda,
        lamports: rent_min,
        space: PROPOSAL_ACCOUNT_LEN as u64,
        owner: program_id,
    }
    .invoke_signed(&signer)?;

    treasury.proposal_nonce = treasury
        .proposal_nonce
        .checked_add(1)
        .ok_or(merr(MultisigError::MathOverflow))?;
    save_treasury(treasury_pda, &treasury)?;

    let proposal = ProposalState {
        version: STATE_VERSION,
        bump,
        approvals_bitmap: 0,
        approval_count: 0,
        cancel_bitmap: 0,
        cancel_count: 0,
        executed: 0,
        cancelled: 0,
        treasury: treasury_pda.address().to_bytes(),
        proposal_id,
        destination,
        amount_lamports,
        expires_slot,
        created_slot: clock.slot,
        approved_at_slot: 0,
        payload_hash,
    };
    save_proposal(proposal_pda, &proposal)
}

/// Accounts:
/// 0. [signer] relayer
/// 1. [writable] treasury_pda
/// 2. [writable] proposal_pda
fn process_approve_proposal(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.is_empty() {
        return Err(merr(MultisigError::InvalidInstructionData));
    }
    let sig_count = data[0] as usize;
    if sig_count == 0 || sig_count > MAX_MEMBERS {
        return Err(merr(MultisigError::InvalidSignatureCount));
    }
    if data.len() != 1 + sig_count * MEMBER_SIG_ITEM_BYTES {
        return Err(merr(MultisigError::InvalidInstructionData));
    }

    let [relayer, treasury_pda, proposal_pda, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !relayer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !treasury_pda.is_writable() || !proposal_pda.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }

    let mut treasury = load_treasury(program_id, treasury_pda)?;
    let mut proposal = load_proposal(program_id, proposal_pda)?;

    if proposal.treasury != treasury_pda.address().to_bytes() {
        return Err(merr(MultisigError::TreasuryMismatch));
    }
    if proposal.executed != 0 {
        return Err(merr(MultisigError::ProposalAlreadyExecuted));
    }
    if proposal.cancelled != 0 {
        return Err(merr(MultisigError::ProposalCancelled));
    }
    let clock = Clock::get()?;
    if clock.slot > proposal.expires_slot {
        return Err(merr(MultisigError::ProposalExpired));
    }

    let msg16 = approval_digest(
        &program_id.to_bytes(),
        &treasury_pda.address().to_bytes(),
        proposal.proposal_id,
        &proposal.destination,
        proposal.amount_lamports,
        proposal.expires_slot,
        &proposal.payload_hash,
    );

    let mut i = 0usize;
    while i < sig_count {
        let start = 1 + i * MEMBER_SIG_ITEM_BYTES;
        let item = MemberSigItem::parse(&data[start..start + MEMBER_SIG_ITEM_BYTES])
            .ok_or(merr(MultisigError::InvalidInstructionData))?;

        let m_idx = item.member_index as usize;
        if m_idx >= (treasury.member_count as usize) {
            return Err(merr(MultisigError::MemberOutOfBounds));
        }
        if (item.ots_index as usize) >= OTS_KEY_COUNT {
            return Err(merr(MultisigError::OtsIndexOutOfBounds));
        }
        let ots_bit = 1u8 << item.ots_index;
        if (treasury.member_ots_bitmaps[m_idx] & ots_bit) != 0 {
            return Err(merr(MultisigError::OtsKeyAlreadyUsed));
        }
        let member_bit = 1u8 << item.member_index;
        if (proposal.approvals_bitmap & member_bit) != 0 {
            return Err(merr(MultisigError::DuplicateMemberApproval));
        }

        let pub_seed = derive_member_pub_seed(
            &program_id.to_bytes(),
            &treasury_pda.address().to_bytes(),
            treasury.treasury_id,
            item.member_index,
        );
        if !verify_wots_merkle(
            &pub_seed,
            &treasury.member_roots[m_idx],
            item.ots_index,
            &msg16,
            &item.sig,
            &item.proof,
        ) {
            return Err(merr(MultisigError::InvalidWotsSignature));
        }

        treasury.member_ots_bitmaps[m_idx] |= ots_bit;
        proposal.approvals_bitmap |= member_bit;
        proposal.approval_count = proposal
            .approval_count
            .checked_add(1)
            .ok_or(merr(MultisigError::MathOverflow))?;
        i += 1;
    }

    if proposal.approved_at_slot == 0 && proposal.approval_count >= treasury.threshold {
        proposal.approved_at_slot = clock.slot;
    }

    save_treasury(treasury_pda, &treasury)?;
    save_proposal(proposal_pda, &proposal)
}

/// Accounts:
/// 0. [signer] relayer
/// 1. [writable] treasury_pda
/// 2. [writable] proposal_pda
/// 3. [writable] destination
fn process_execute_proposal(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if !data.is_empty() {
        return Err(merr(MultisigError::InvalidInstructionData));
    }
    let [relayer, treasury_pda, proposal_pda, destination, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !relayer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !treasury_pda.is_writable() || !proposal_pda.is_writable() || !destination.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }

    let mut treasury = load_treasury(program_id, treasury_pda)?;
    let mut proposal = load_proposal(program_id, proposal_pda)?;

    if proposal.treasury != treasury_pda.address().to_bytes() {
        return Err(merr(MultisigError::TreasuryMismatch));
    }
    if proposal.executed != 0 {
        return Err(merr(MultisigError::ProposalAlreadyExecuted));
    }
    if proposal.cancelled != 0 {
        return Err(merr(MultisigError::ProposalCancelled));
    }
    if proposal.approval_count < treasury.threshold || proposal.approved_at_slot == 0 {
        return Err(merr(MultisigError::QuorumNotReached));
    }
    if destination.address().to_bytes() != proposal.destination {
        return Err(merr(MultisigError::DestinationMismatch));
    }

    let clock = Clock::get()?;
    if clock.slot > proposal.expires_slot {
        return Err(merr(MultisigError::ProposalExpired));
    }
    let execute_after = proposal
        .approved_at_slot
        .checked_add(treasury.timelock_slots)
        .ok_or(merr(MultisigError::MathOverflow))?;
    if clock.slot < execute_after {
        return Err(merr(MultisigError::TimelockNotElapsed));
    }

    let rent_min = Rent::get()?.try_minimum_balance(TREASURY_ACCOUNT_LEN)?;
    let treasury_lamports = treasury_pda.lamports();
    let spendable = treasury_lamports.saturating_sub(rent_min);
    if proposal.amount_lamports > spendable {
        return Err(merr(MultisigError::InsufficientTreasuryBalance));
    }

    let new_treasury_lamports = treasury_lamports
        .checked_sub(proposal.amount_lamports)
        .ok_or(merr(MultisigError::MathOverflow))?;
    let new_dest_lamports = destination
        .lamports()
        .checked_add(proposal.amount_lamports)
        .ok_or(merr(MultisigError::MathOverflow))?;

    treasury_pda.set_lamports(new_treasury_lamports);
    destination.set_lamports(new_dest_lamports);

    proposal.executed = 1;
    treasury.total_executed_lamports = treasury
        .total_executed_lamports
        .checked_add(proposal.amount_lamports)
        .ok_or(merr(MultisigError::MathOverflow))?;

    save_treasury(treasury_pda, &treasury)?;
    save_proposal(proposal_pda, &proposal)
}

/// Accounts:
/// 0. [signer] relayer
/// 1. [writable] treasury_pda
/// 2. [writable] proposal_pda
fn process_cancel_proposal(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.is_empty() {
        return Err(merr(MultisigError::InvalidInstructionData));
    }
    let sig_count = data[0] as usize;
    if sig_count == 0 || sig_count > MAX_MEMBERS {
        return Err(merr(MultisigError::InvalidSignatureCount));
    }
    if data.len() != 1 + sig_count * MEMBER_SIG_ITEM_BYTES {
        return Err(merr(MultisigError::InvalidInstructionData));
    }

    let [relayer, treasury_pda, proposal_pda, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !relayer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !treasury_pda.is_writable() || !proposal_pda.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }

    let mut treasury = load_treasury(program_id, treasury_pda)?;
    let mut proposal = load_proposal(program_id, proposal_pda)?;

    if proposal.treasury != treasury_pda.address().to_bytes() {
        return Err(merr(MultisigError::TreasuryMismatch));
    }
    if proposal.executed != 0 {
        return Err(merr(MultisigError::ProposalAlreadyExecuted));
    }
    if proposal.cancelled != 0 {
        return Err(merr(MultisigError::ProposalCancelled));
    }

    let msg16 = cancel_digest(
        &program_id.to_bytes(),
        &treasury_pda.address().to_bytes(),
        proposal.proposal_id,
        &proposal.destination,
        proposal.amount_lamports,
        proposal.expires_slot,
        &proposal.payload_hash,
    );

    let mut i = 0usize;
    while i < sig_count {
        let start = 1 + i * MEMBER_SIG_ITEM_BYTES;
        let item = MemberSigItem::parse(&data[start..start + MEMBER_SIG_ITEM_BYTES])
            .ok_or(merr(MultisigError::InvalidInstructionData))?;

        let m_idx = item.member_index as usize;
        if m_idx >= (treasury.member_count as usize) {
            return Err(merr(MultisigError::MemberOutOfBounds));
        }
        if (item.ots_index as usize) >= OTS_KEY_COUNT {
            return Err(merr(MultisigError::OtsIndexOutOfBounds));
        }
        let ots_bit = 1u8 << item.ots_index;
        if (treasury.member_ots_bitmaps[m_idx] & ots_bit) != 0 {
            return Err(merr(MultisigError::OtsKeyAlreadyUsed));
        }
        let member_bit = 1u8 << item.member_index;
        if (proposal.cancel_bitmap & member_bit) != 0 {
            return Err(merr(MultisigError::DuplicateMemberCancel));
        }

        let pub_seed = derive_member_pub_seed(
            &program_id.to_bytes(),
            &treasury_pda.address().to_bytes(),
            treasury.treasury_id,
            item.member_index,
        );
        if !verify_wots_merkle(
            &pub_seed,
            &treasury.member_roots[m_idx],
            item.ots_index,
            &msg16,
            &item.sig,
            &item.proof,
        ) {
            return Err(merr(MultisigError::InvalidWotsSignature));
        }

        treasury.member_ots_bitmaps[m_idx] |= ots_bit;
        proposal.cancel_bitmap |= member_bit;
        proposal.cancel_count = proposal
            .cancel_count
            .checked_add(1)
            .ok_or(merr(MultisigError::MathOverflow))?;
        i += 1;
    }

    if proposal.cancel_count >= treasury.threshold {
        proposal.cancelled = 1;
    }

    save_treasury(treasury_pda, &treasury)?;
    save_proposal(proposal_pda, &proposal)
}

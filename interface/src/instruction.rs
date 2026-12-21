use crate::state::{MAX_MEMBERS, OTS_TREE_HEIGHT};
use crate::wots::{MEMBER_SIG_ITEM_BYTES, MERKLE_PROOF_BYTES, WOTS_SIG_BYTES};

pub const IX_INITIALIZE_TREASURY: u8 = 0;
pub const IX_CREATE_PROPOSAL: u8 = 1;
pub const IX_APPROVE_PROPOSAL: u8 = 2;
pub const IX_EXECUTE_PROPOSAL: u8 = 3;
pub const IX_CANCEL_PROPOSAL: u8 = 4;

/// treasury_id(8) + member_count(1) + threshold(1) + timelock_slots(8) + initial_deposit(8) + member_roots(5*32)
pub const INIT_TREASURY_PAYLOAD_LEN: usize = 8 + 1 + 1 + 8 + 8 + (MAX_MEMBERS * 32); // 186

/// destination(32) + amount_lamports(8) + expires_slot(8) + payload_hash(32)
pub const CREATE_PROPOSAL_PAYLOAD_LEN: usize = 32 + 8 + 8 + 32; // 80

#[derive(Clone, Debug)]
pub struct MemberSigItem {
    pub member_index: u8,
    pub ots_index: u8,
    pub sig: [u8; WOTS_SIG_BYTES],
    pub proof: [[u8; 32]; OTS_TREE_HEIGHT],
}

impl MemberSigItem {
    pub fn write_to(&self, out: &mut [u8]) {
        out[0] = self.member_index;
        out[1] = self.ots_index;
        out[2..2 + WOTS_SIG_BYTES].copy_from_slice(&self.sig);
        let mut off = 2 + WOTS_SIG_BYTES;
        for node in &self.proof {
            out[off..off + 32].copy_from_slice(node);
            off += 32;
        }
    }

    pub fn parse(slice: &[u8]) -> Option<Self> {
        if slice.len() != MEMBER_SIG_ITEM_BYTES {
            return None;
        }
        let mut sig = [0u8; WOTS_SIG_BYTES];
        sig.copy_from_slice(&slice[2..2 + WOTS_SIG_BYTES]);
        let mut proof = [[0u8; 32]; OTS_TREE_HEIGHT];
        let mut off = 2 + WOTS_SIG_BYTES;
        let mut i = 0;
        while i < OTS_TREE_HEIGHT {
            proof[i].copy_from_slice(&slice[off..off + 32]);
            off += 32;
            i += 1;
        }
        debug_assert_eq!(off - (2 + WOTS_SIG_BYTES), MERKLE_PROOF_BYTES);
        Some(Self {
            member_index: slice[0],
            ots_index: slice[1],
            sig,
            proof,
        })
    }
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
pub fn encode_initialize_treasury(
    treasury_id: u64,
    member_count: u8,
    threshold: u8,
    timelock_slots: u64,
    initial_deposit: u64,
    member_roots: &[[u8; 32]; MAX_MEMBERS],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + INIT_TREASURY_PAYLOAD_LEN);
    out.push(IX_INITIALIZE_TREASURY);
    out.extend_from_slice(&treasury_id.to_le_bytes());
    out.push(member_count);
    out.push(threshold);
    out.extend_from_slice(&timelock_slots.to_le_bytes());
    out.extend_from_slice(&initial_deposit.to_le_bytes());
    for root in member_roots {
        out.extend_from_slice(root);
    }
    out
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
pub fn encode_create_proposal(
    destination: &[u8; 32],
    amount_lamports: u64,
    expires_slot: u64,
    payload_hash: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + CREATE_PROPOSAL_PAYLOAD_LEN);
    out.push(IX_CREATE_PROPOSAL);
    out.extend_from_slice(destination);
    out.extend_from_slice(&amount_lamports.to_le_bytes());
    out.extend_from_slice(&expires_slot.to_le_bytes());
    out.extend_from_slice(payload_hash);
    out
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
pub fn encode_approve_proposal(items: &[MemberSigItem]) -> Vec<u8> {
    let mut out = vec![0u8; 2 + items.len() * MEMBER_SIG_ITEM_BYTES];
    out[0] = IX_APPROVE_PROPOSAL;
    out[1] = items.len() as u8;
    for (i, item) in items.iter().enumerate() {
        let start = 2 + i * MEMBER_SIG_ITEM_BYTES;
        item.write_to(&mut out[start..start + MEMBER_SIG_ITEM_BYTES]);
    }
    out
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
pub fn encode_execute_proposal() -> Vec<u8> {
    vec![IX_EXECUTE_PROPOSAL]
}

#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
pub fn encode_cancel_proposal(items: &[MemberSigItem]) -> Vec<u8> {
    let mut out = vec![0u8; 2 + items.len() * MEMBER_SIG_ITEM_BYTES];
    out[0] = IX_CANCEL_PROPOSAL;
    out[1] = items.len() as u8;
    for (i, item) in items.iter().enumerate() {
        let start = 2 + i * MEMBER_SIG_ITEM_BYTES;
        item.write_to(&mut out[start..start + MEMBER_SIG_ITEM_BYTES]);
    }
    out
}

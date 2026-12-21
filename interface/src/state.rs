pub const TREASURY_SEED: &[u8] = b"pq-treasury";
pub const PROPOSAL_SEED: &[u8] = b"pq-proposal";

pub const TREASURY_MAGIC: [u8; 4] = *b"PQMT";
pub const PROPOSAL_MAGIC: [u8; 4] = *b"PQPR";
pub const STATE_VERSION: u8 = 1;

pub const MAX_MEMBERS: usize = 5;
pub const OTS_TREE_HEIGHT: usize = 3;
pub const OTS_KEY_COUNT: usize = 1 << OTS_TREE_HEIGHT; // 8

pub const TREASURY_ACCOUNT_LEN: usize = 208;
pub const PROPOSAL_ACCOUNT_LEN: usize = 148;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TreasuryState {
    pub version: u8,
    pub bump: u8,
    pub member_count: u8,
    pub threshold: u8,
    pub treasury_id: u64,
    pub timelock_slots: u64,
    pub proposal_nonce: u64,
    pub total_executed_lamports: u64,
    pub member_ots_bitmaps: [u8; MAX_MEMBERS],
    pub reserved: [u8; 3],
    pub member_roots: [[u8; 32]; MAX_MEMBERS],
}

impl TreasuryState {
    pub fn to_bytes(&self) -> [u8; TREASURY_ACCOUNT_LEN] {
        let mut out = [0u8; TREASURY_ACCOUNT_LEN];
        out[0..4].copy_from_slice(&TREASURY_MAGIC);
        out[4] = self.version;
        out[5] = self.bump;
        out[6] = self.member_count;
        out[7] = self.threshold;
        out[8..16].copy_from_slice(&self.treasury_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.timelock_slots.to_le_bytes());
        out[24..32].copy_from_slice(&self.proposal_nonce.to_le_bytes());
        out[32..40].copy_from_slice(&self.total_executed_lamports.to_le_bytes());
        out[40..45].copy_from_slice(&self.member_ots_bitmaps);
        out[45..48].copy_from_slice(&self.reserved);
        let mut off = 48;
        let mut i = 0;
        while i < MAX_MEMBERS {
            out[off..off + 32].copy_from_slice(&self.member_roots[i]);
            off += 32;
            i += 1;
        }
        out
    }

    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() != TREASURY_ACCOUNT_LEN || data[0..4] != TREASURY_MAGIC {
            return None;
        }
        let mut member_ots_bitmaps = [0u8; MAX_MEMBERS];
        member_ots_bitmaps.copy_from_slice(&data[40..45]);
        let mut reserved = [0u8; 3];
        reserved.copy_from_slice(&data[45..48]);
        let mut member_roots = [[0u8; 32]; MAX_MEMBERS];
        let mut off = 48;
        let mut i = 0;
        while i < MAX_MEMBERS {
            member_roots[i].copy_from_slice(&data[off..off + 32]);
            off += 32;
            i += 1;
        }
        Some(Self {
            version: data[4],
            bump: data[5],
            member_count: data[6],
            threshold: data[7],
            treasury_id: u64::from_le_bytes(data[8..16].try_into().ok()?),
            timelock_slots: u64::from_le_bytes(data[16..24].try_into().ok()?),
            proposal_nonce: u64::from_le_bytes(data[24..32].try_into().ok()?),
            total_executed_lamports: u64::from_le_bytes(data[32..40].try_into().ok()?),
            member_ots_bitmaps,
            reserved,
            member_roots,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalState {
    pub version: u8,
    pub bump: u8,
    pub approvals_bitmap: u8,
    pub approval_count: u8,
    pub cancel_bitmap: u8,
    pub cancel_count: u8,
    pub executed: u8,
    pub cancelled: u8,
    pub treasury: [u8; 32],
    pub proposal_id: u64,
    pub destination: [u8; 32],
    pub amount_lamports: u64,
    pub expires_slot: u64,
    pub created_slot: u64,
    pub approved_at_slot: u64,
    pub payload_hash: [u8; 32],
}

impl ProposalState {
    pub fn to_bytes(&self) -> [u8; PROPOSAL_ACCOUNT_LEN] {
        let mut out = [0u8; PROPOSAL_ACCOUNT_LEN];
        out[0..4].copy_from_slice(&PROPOSAL_MAGIC);
        out[4] = self.version;
        out[5] = self.bump;
        out[6] = self.approvals_bitmap;
        out[7] = self.approval_count;
        out[8] = self.cancel_bitmap;
        out[9] = self.cancel_count;
        out[10] = self.executed;
        out[11] = self.cancelled;
        out[12..44].copy_from_slice(&self.treasury);
        out[44..52].copy_from_slice(&self.proposal_id.to_le_bytes());
        out[52..84].copy_from_slice(&self.destination);
        out[84..92].copy_from_slice(&self.amount_lamports.to_le_bytes());
        out[92..100].copy_from_slice(&self.expires_slot.to_le_bytes());
        out[100..108].copy_from_slice(&self.created_slot.to_le_bytes());
        out[108..116].copy_from_slice(&self.approved_at_slot.to_le_bytes());
        out[116..148].copy_from_slice(&self.payload_hash);
        out
    }

    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() != PROPOSAL_ACCOUNT_LEN || data[0..4] != PROPOSAL_MAGIC {
            return None;
        }
        let mut treasury = [0u8; 32];
        treasury.copy_from_slice(&data[12..44]);
        let mut destination = [0u8; 32];
        destination.copy_from_slice(&data[52..84]);
        let mut payload_hash = [0u8; 32];
        payload_hash.copy_from_slice(&data[116..148]);
        Some(Self {
            version: data[4],
            bump: data[5],
            approvals_bitmap: data[6],
            approval_count: data[7],
            cancel_bitmap: data[8],
            cancel_count: data[9],
            executed: data[10],
            cancelled: data[11],
            treasury,
            proposal_id: u64::from_le_bytes(data[44..52].try_into().ok()?),
            destination,
            amount_lamports: u64::from_le_bytes(data[84..92].try_into().ok()?),
            expires_slot: u64::from_le_bytes(data[92..100].try_into().ok()?),
            created_slot: u64::from_le_bytes(data[100..108].try_into().ok()?),
            approved_at_slot: u64::from_le_bytes(data[108..116].try_into().ok()?),
            payload_hash,
        })
    }
}

//! Tweaked SHA-256 WOTS+ (n=16, w=16, len=35) + Height-3 Merkle OTS
//! for Solana Post-Quantum Multisig Treasury.
//!
//! Parameters match NIST FIPS 205 (SLH-DSA-128s) WOTS+ chain width:
//! - n = 16 bytes (128-bit domain-tweaked hash chains, multi-target hardened)
//! - w = 16 (4 bits per digit, max 15 steps per chain)
//! - len1 = 32 message chains, len2 = 3 checksum chains, len = 35 total chains
//! - WOTS+ signature size = 35 * 16 = 560 bytes
//! - Height-3 Merkle proof (8 one-time keys per member) = 3 * 32 = 96 bytes
//! - Per-member signature item = 1 + 1 + 560 + 96 = 658 bytes
//! - Uses stock Solana sol_sha256 syscall via solana_sha256_hasher::hashv
//!   (zero custom syscalls, zero ed25519/secp256k1 precompiles).

use crate::state::{OTS_KEY_COUNT, OTS_TREE_HEIGHT};
use solana_sha256_hasher::hashv;

pub const WOTS_N: usize = 16;
pub const WOTS_W: usize = 16;
pub const WOTS_LEN1: usize = 32;
pub const WOTS_LEN2: usize = 3;
pub const WOTS_LEN: usize = WOTS_LEN1 + WOTS_LEN2; // 35
pub const WOTS_SIG_BYTES: usize = WOTS_LEN * WOTS_N; // 560
pub const MERKLE_PROOF_BYTES: usize = OTS_TREE_HEIGHT * 32; // 96
pub const MEMBER_SIG_ITEM_BYTES: usize = 1 + 1 + WOTS_SIG_BYTES + MERKLE_PROOF_BYTES; // 658

pub const TAG_PUB_SEED: &[u8] = b"solana-pq-multisig/v1/pub-seed";
pub const TAG_CHAIN: &[u8] = b"solana-pq-multisig/v1/wots-chain";
pub const TAG_PK: &[u8] = b"solana-pq-multisig/v1/wots-pk";
pub const TAG_LEAF: &[u8] = b"solana-pq-multisig/v1/merkle-leaf";
pub const TAG_NODE: &[u8] = b"solana-pq-multisig/v1/merkle-node";
pub const TAG_APPROVE: &[u8] = b"solana-pq-multisig/v1/approve";
pub const TAG_CANCEL: &[u8] = b"solana-pq-multisig/v1/cancel";
pub const TAG_SK: &[u8] = b"solana-pq-multisig/v1/wots-sk";

/// Derive a 32-byte per-member public seed binding WOTS+ chains to
/// (program_id, treasury_pda, treasury_id, member_index).
pub fn derive_member_pub_seed(
    program_id: &[u8; 32],
    treasury_pda: &[u8; 32],
    treasury_id: u64,
    member_index: u8,
) -> [u8; 32] {
    *hashv(&[
        TAG_PUB_SEED,
        program_id,
        treasury_pda,
        &treasury_id.to_le_bytes(),
        &[member_index],
    ])
    .as_bytes()
}

/// Domain-separated tweaked chain step: F(pub_seed, ots_index, chain_idx, step_idx, x) -> [u8; 16].
#[inline]
pub fn wots_chain_step(
    pub_seed: &[u8; 32],
    ots_index: u8,
    chain_idx: u8,
    step_idx: u8,
    input: &[u8; WOTS_N],
) -> [u8; WOTS_N] {
    let adrs = [ots_index, chain_idx, step_idx];
    let h = hashv(&[TAG_CHAIN, pub_seed, &adrs, input]);
    let mut out = [0u8; WOTS_N];
    out.copy_from_slice(&h.as_bytes()[..WOTS_N]);
    out
}

/// Advance a WOTS+ chain from start_step for steps iterations.
pub fn wots_chain(
    pub_seed: &[u8; 32],
    ots_index: u8,
    chain_idx: u8,
    start_step: u8,
    steps: u8,
    input: &[u8; WOTS_N],
) -> [u8; WOTS_N] {
    let mut cur = *input;
    let mut i = 0u8;
    while i < steps {
        cur = wots_chain_step(pub_seed, ots_index, chain_idx, start_step + i, &cur);
        i += 1;
    }
    cur
}

/// Expand a 16-byte message digest into 35 base-16 digits (32 msg + 3 checksum).
pub fn message_to_digits(msg16: &[u8; WOTS_N]) -> [u8; WOTS_LEN] {
    let mut digits = [0u8; WOTS_LEN];
    let mut csum: u16 = 0;
    let mut i = 0usize;
    while i < WOTS_N {
        let hi = msg16[i] >> 4;
        let lo = msg16[i] & 0x0f;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (15 - hi as u16) + (15 - lo as u16);
        i += 1;
    }
    digits[32] = ((csum >> 8) & 0x0f) as u8;
    digits[33] = ((csum >> 4) & 0x0f) as u8;
    digits[34] = (csum & 0x0f) as u8;
    digits
}

/// Compress 35 WOTS+ chain endpoints into a 32-byte Merkle leaf.
pub fn hash_wots_pk_to_leaf(
    pub_seed: &[u8; 32],
    ots_index: u8,
    endpoints: &[[u8; WOTS_N]; WOTS_LEN],
) -> [u8; 32] {
    let mut buf = [0u8; WOTS_SIG_BYTES];
    let mut i = 0usize;
    while i < WOTS_LEN {
        buf[i * WOTS_N..(i + 1) * WOTS_N].copy_from_slice(&endpoints[i]);
        i += 1;
    }
    let pk_hash = hashv(&[TAG_PK, pub_seed, &[ots_index], &buf]);
    *hashv(&[TAG_LEAF, pub_seed, &[ots_index], pk_hash.as_bytes()]).as_bytes()
}

/// Hash two Merkle siblings at a given level and node index.
#[inline]
pub fn hash_merkle_node(
    pub_seed: &[u8; 32],
    level: u8,
    node_idx: u8,
    left: &[u8; 32],
    right: &[u8; 32],
) -> [u8; 32] {
    *hashv(&[TAG_NODE, pub_seed, &[level, node_idx], left, right]).as_bytes()
}

/// Verify a WOTS+ signature and height-3 Merkle authentication path against an expected root.
pub fn verify_wots_merkle(
    pub_seed: &[u8; 32],
    expected_root: &[u8; 32],
    ots_index: u8,
    msg16: &[u8; WOTS_N],
    sig: &[u8; WOTS_SIG_BYTES],
    proof: &[[u8; 32]; OTS_TREE_HEIGHT],
) -> bool {
    if (ots_index as usize) >= OTS_KEY_COUNT {
        return false;
    }
    let digits = message_to_digits(msg16);
    let mut endpoints = [[0u8; WOTS_N]; WOTS_LEN];
    let mut i = 0usize;
    while i < WOTS_LEN {
        let mut chunk = [0u8; WOTS_N];
        chunk.copy_from_slice(&sig[i * WOTS_N..(i + 1) * WOTS_N]);
        let d = digits[i];
        let remaining = (WOTS_W as u8 - 1) - d;
        endpoints[i] = wots_chain(pub_seed, ots_index, i as u8, d, remaining, &chunk);
        i += 1;
    }
    let mut cur = hash_wots_pk_to_leaf(pub_seed, ots_index, &endpoints);
    let mut idx = ots_index;
    let mut level = 0usize;
    while level < OTS_TREE_HEIGHT {
        let sib = &proof[level];
        let parent_idx = idx >> 1;
        cur = if (idx & 1) == 0 {
            hash_merkle_node(pub_seed, level as u8, parent_idx, &cur, sib)
        } else {
            hash_merkle_node(pub_seed, level as u8, parent_idx, sib, &cur)
        };
        idx = parent_idx;
        level += 1;
    }
    cur == *expected_root
}

/// Domain-separated 16-byte proposal approval digest.
#[allow(clippy::too_many_arguments)]
pub fn approval_digest(
    program_id: &[u8; 32],
    treasury_pda: &[u8; 32],
    proposal_id: u64,
    destination: &[u8; 32],
    amount_lamports: u64,
    expires_slot: u64,
    payload_hash: &[u8; 32],
) -> [u8; WOTS_N] {
    let h = hashv(&[
        TAG_APPROVE,
        program_id,
        treasury_pda,
        &proposal_id.to_le_bytes(),
        destination,
        &amount_lamports.to_le_bytes(),
        &expires_slot.to_le_bytes(),
        payload_hash,
    ]);
    let mut out = [0u8; WOTS_N];
    out.copy_from_slice(&h.as_bytes()[..WOTS_N]);
    out
}

/// Domain-separated 16-byte proposal cancellation digest (distinct domain tag from approve).
#[allow(clippy::too_many_arguments)]
pub fn cancel_digest(
    program_id: &[u8; 32],
    treasury_pda: &[u8; 32],
    proposal_id: u64,
    destination: &[u8; 32],
    amount_lamports: u64,
    expires_slot: u64,
    payload_hash: &[u8; 32],
) -> [u8; WOTS_N] {
    let h = hashv(&[
        TAG_CANCEL,
        program_id,
        treasury_pda,
        &proposal_id.to_le_bytes(),
        destination,
        &amount_lamports.to_le_bytes(),
        &expires_slot.to_le_bytes(),
        payload_hash,
    ]);
    let mut out = [0u8; WOTS_N];
    out.copy_from_slice(&h.as_bytes()[..WOTS_N]);
    out
}

/// Off-chain helper: derive deterministic WOTS+ secret chain seed for (master_seed, ots_index, chain_idx).
pub fn derive_sk_element(
    master_seed: &[u8; 32],
    ots_index: u8,
    chain_idx: u8,
) -> [u8; WOTS_N] {
    let h = hashv(&[TAG_SK, master_seed, &[ots_index, chain_idx]]);
    let mut out = [0u8; WOTS_N];
    out.copy_from_slice(&h.as_bytes()[..WOTS_N]);
    out
}

/// Off-chain helper: compute Merkle leaf for one OTS keypair.
pub fn compute_ots_leaf(
    master_seed: &[u8; 32],
    pub_seed: &[u8; 32],
    ots_index: u8,
) -> [u8; 32] {
    let mut endpoints = [[0u8; WOTS_N]; WOTS_LEN];
    let mut i = 0usize;
    while i < WOTS_LEN {
        let sk = derive_sk_element(master_seed, ots_index, i as u8);
        endpoints[i] = wots_chain(pub_seed, ots_index, i as u8, 0, (WOTS_W - 1) as u8, &sk);
        i += 1;
    }
    hash_wots_pk_to_leaf(pub_seed, ots_index, &endpoints)
}

/// Off-chain helper: build full height-3 Merkle tree (8 leaves -> root).
pub fn build_member_merkle_tree(
    master_seed: &[u8; 32],
    pub_seed: &[u8; 32],
) -> ([u8; 32], [[u8; 32]; OTS_KEY_COUNT]) {
    let mut leaves = [[0u8; 32]; OTS_KEY_COUNT];
    let mut i = 0usize;
    while i < OTS_KEY_COUNT {
        leaves[i] = compute_ots_leaf(master_seed, pub_seed, i as u8);
        i += 1;
    }
    let mut l1 = [[0u8; 32]; 4];
    for j in 0..4 {
        l1[j] = hash_merkle_node(pub_seed, 0, j as u8, &leaves[2 * j], &leaves[2 * j + 1]);
    }
    let mut l2 = [[0u8; 32]; 2];
    for j in 0..2 {
        l2[j] = hash_merkle_node(pub_seed, 1, j as u8, &l1[2 * j], &l1[2 * j + 1]);
    }
    let root = hash_merkle_node(pub_seed, 2, 0, &l2[0], &l2[1]);
    (root, leaves)
}

/// Off-chain helper: compute height-3 Merkle authentication path for ots_index.
pub fn merkle_proof_for(
    pub_seed: &[u8; 32],
    leaves: &[[u8; 32]; OTS_KEY_COUNT],
    ots_index: u8,
) -> [[u8; 32]; OTS_TREE_HEIGHT] {
    let mut l1 = [[0u8; 32]; 4];
    for j in 0..4 {
        l1[j] = hash_merkle_node(pub_seed, 0, j as u8, &leaves[2 * j], &leaves[2 * j + 1]);
    }
    let mut l2 = [[0u8; 32]; 2];
    for j in 0..2 {
        l2[j] = hash_merkle_node(pub_seed, 1, j as u8, &l1[2 * j], &l1[2 * j + 1]);
    }
    let idx = ots_index as usize;
    [leaves[idx ^ 1], l1[(idx >> 1) ^ 1], l2[(idx >> 2) ^ 1]]
}

/// Off-chain helper: sign a 16-byte digest with member's OTS keypair.
pub fn wots_sign(
    master_seed: &[u8; 32],
    pub_seed: &[u8; 32],
    ots_index: u8,
    msg16: &[u8; WOTS_N],
) -> [u8; WOTS_SIG_BYTES] {
    let digits = message_to_digits(msg16);
    let mut sig = [0u8; WOTS_SIG_BYTES];
    let mut i = 0usize;
    while i < WOTS_LEN {
        let sk = derive_sk_element(master_seed, ots_index, i as u8);
        let val = wots_chain(pub_seed, ots_index, i as u8, 0, digits[i], &sk);
        sig[i * WOTS_N..(i + 1) * WOTS_N].copy_from_slice(&val);
        i += 1;
    }
    sig
}

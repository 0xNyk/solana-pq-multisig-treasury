# Solana PQ Multisig Treasury

A Squads-style M-of-N (1 <= M <= N <= 5) post-quantum multisig treasury written in Pinocchio `no_std` sBPF v3, formally verified in Lean 4.36.0, and deployed live on Solana Edgenet (`https://edgenet.solana.com`, 200 ms slots).

Every member holds a height-3 Merkle tree of 8 one-time tweaked SHA-256 WOTS+ keys (`n=16, w=16, len=35`, matching NIST FIPS 205 SLH-DSA-128s chain width). Verification uses only Solana's stock `sol_sha256` syscall with zero `ed25519` or `secp256k1` precompiles (5/5 PQC-NATIVE).

## Architecture

- **Treasury PDA** (`["pq-treasury", creator, treasury_id]`, 208 bytes): stores `member_count`, `threshold`, `timelock_slots`, `proposal_nonce`, `total_executed_lamports`, per-member `member_ots_bitmaps: [u8; 5]` for permanent on-chain OTS leaf burn, and `member_roots: [[u8; 32]; 5]`.
- **Proposal PDA** (`["pq-proposal", treasury, proposal_id]`, 148 bytes): binds `destination`, `amount_lamports`, `expires_slot`, `payload_hash`, `approvals_bitmap`, `approval_count`, `cancel_bitmap`, `cancel_count`, `approved_at_slot`, `executed`, and `cancelled`.
- **Dual transport support:**
  - **Atomic quorum in one `TransactionV2`:** `ApproveProposal` verifies 2-of-3 (1,568 B wire) or 3-of-5 (2,226 B wire) WOTS+ Merkle signatures in a single transaction.
  - **Legacy 1,232 B MTU compatibility:** `ApproveProposal` also accepts 1 signature per transaction (897 B wire) across sequential legacy transactions.
- **Domain separation:** Approval digests use `solana-pq-multisig/v1/approve` and cancellation digests use `solana-pq-multisig/v1/cancel`, binding `(program_id, treasury_pda, proposal_id, destination, amount_lamports, expires_slot, payload_hash)`.

## Live Solana Edgenet Receipts

- **Cluster:** `https://edgenet.solana.com` (200 ms slots, 5 slots/sec)
- **Program ID:** [`BqtcDdRuXQ9cGxqEZL9YTSwMXLqRELHostV7rvbnf8y5`](https://explorer.solana.com/address/BqtcDdRuXQ9cGxqEZL9YTSwMXLqRELHostV7rvbnf8y5?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com)
- **Deploy Slot:** `1699620` ([Deploy Tx](https://explorer.solana.com/tx/2PfVDaeUdzc9oiPbJmfRLE1eFUM6kSEVmD1NRhhfmYpyYxxMSbvJBLhTotKSuiem45FzZU1PvGGk5YNZSXQnouQg?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com))
- **sBPF v3 Binary:** `32,048 B` (`31.3 KiB`), SHA-256 `aca52aebc631794db0c462b114b7a4af599dff091ab4a031fdd1cc4b5c8eeb4f`

| Live Edgenet Operation | Tx Format | WOTS+ Sigs | Wire Size | Live CU | Slot | Explorer |
| --- | --- | --- | --- | --- | --- | --- |
| InitializeTreasury (2-of-3) | Legacy | 0 | 424 B | 6,175 CU | 1,700,380 | [Tx](https://explorer.solana.com/tx/2zK6Nx6yNNZe39Ph9A2Mwx5kY8ahAUv1MKNu3Tph8ZZh1mkUNxFFV15chdxzJjPMLNJiBPJWEiAgCJG78ejSLCcC?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |
| CreateProposal (2-of-3, 2M lamports) | Legacy | 0 | 350 B | 3,524 CU | 1,700,390 | [Tx](https://explorer.solana.com/tx/XpZzr5T5Aw81gHB6G18EkFwSSCYSLB6CDd9yo1a4axovq3UtpWv7MiK3X8pN4d3uNoTXCCsVixL1yUiX5HAh4pf?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |
| ApproveProposal (atomic 2-of-3) | TransactionV2 | 2 | 1,568 B | 73,882 CU | 1,700,401 | [Tx](https://explorer.solana.com/tx/3e1eac12e8ede196ee57e8474580d0ef77d889265633706696e29254573eca22?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |
| ExecuteProposal (2-of-3, post-timelock) | Legacy | 0 | 270 B | 1,001 CU | 1,700,416 | [Tx](https://explorer.solana.com/tx/5XLXbZ6Um8gDJKbYVHcxjbdASn86tHPA5LiLV6D6i6NrqPWDpmbi6C4NidFoSSsSY6MpKkdNvwCy2fEkUsdhPE4?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |
| InitializeTreasury (3-of-5) | Legacy | 0 | 424 B | 3,178 CU | 1,700,429 | [Tx](https://explorer.solana.com/tx/R7kHdhLzLw7wb92afAQFuccqriJJ2LUTJbk1evGsdrACQcZhaeiveLnbxdRTFCyTSXpCWy8U4VrKx1ucC2GKWne?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |
| ApproveProposal (atomic 3-of-5) | TransactionV2 | 3 | 2,226 B | 179,533 CU | 1,700,450 | [Tx](https://explorer.solana.com/tx/55f1c32a987690a5440f60988c3112a5e7b4d974591db3f2b475505007d8d5fd?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |
| ExecuteProposal (3-of-5 atomic) | Legacy | 0 | 270 B | 1,001 CU | 1,700,463 | [Tx](https://explorer.solana.com/tx/2CojvfzX2p3e8vKXNTy8z1p1ajPwtMfmCaWQJbmheAnPGeXLkKf7ivMgXgGALeDRMjzaHebZ7K7AuCW6GsGuup3v?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |
| ApproveProposal (legacy 3-of-5, 1/3) | Legacy | 1 | 897 B | 55,473 CU | 1,700,616 | [Tx](https://explorer.solana.com/tx/36hs34Lxg2WYSs7cfYneBZAVMrpy3KMN4Cr9Eh1J7UyHjXdZjdHpEuy6EyG3FxeJHPFm4EhuHQnn2rzfwdnC7ysP?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |
| ApproveProposal (legacy 3-of-5, 2/3) | Legacy | 1 | 897 B | 55,473 CU | 1,700,671 | [Tx](https://explorer.solana.com/tx/4YBj2JvJ3zxer7yrhbdUxyM6tqVzz5FXfoDG3S38MqgTtJHe28CuYDXSUP1iVT7ZJTSw5aAWTgoGEuYxBZ7S3hX1?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |
| ApproveProposal (legacy 3-of-5, 3/3) | Legacy | 1 | 897 B | 55,475 CU | 1,700,679 | [Tx](https://explorer.solana.com/tx/3jADX2QP6EYXYsRswkgWN4jdZ6tQ411uesNwKBffLNAVYh6XbuzbAHVyKfPqDhkCnimHrAW7hzCyJWjBwjpHj6br?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |
| ExecuteProposal (3-of-5 legacy) | Legacy | 0 | 270 B | 1,001 CU | 1,700,737 | [Tx](https://explorer.solana.com/tx/2dVXyL1jURJKf5AyXYgmG23k9MnYW8inoKVftuCHHWnhjkdecDQFyEcuoWpwMB5Cns1jgG4KYBE7kfkVQ9szeGuJ?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com) |

Full JSON receipts are in `edgenet_receipts.json`.

## Verification

### Mollusk-SVM Test Suite (5/5 passing)

`program/tests/multisig_mollusk.rs` tests full 2-of-3 atomic, 3-of-5 atomic, and 3-of-5 legacy lifecycles plus adversarial rejections: OTS leaf reuse, duplicate member approvals (intra-batch and cross-tx), out-of-bounds members, tampered amount/destination digests, under-quorum execution, timelock not elapsed, expired proposals, destination mismatch, double execution, cancel blocking execute, approve-to-cancel domain replay, rent-exempt floor breach, and invalid initialization parameters.

### Lean 4.36.0 Formal Proofs (12/12 theorems, 0 sorry, 0 custom axioms)

`formal/MultisigInvariants.lean` proves:
1. `threshold_soundness`
2. `timelock_enforced`
3. `expiry_enforced`
4. `no_double_execution`
5. `cancel_blocks_execute`
6. `destination_bound`
7. `lamport_conservation`
8. `rent_floor_preserved`
9. `ots_burn_monotonic`
10. `ots_no_reuse`
11. `no_duplicate_member_approval`
12. `executed_cannot_cancel`

## Build and Reproduce

```bash
# 1. Verify Lean 4 formal proofs
lean formal/MultisigInvariants.lean

# 2. Build stripped sBPF v3 program
cargo-build-sbf --arch v3 --manifest-path program/Cargo.toml --sbf-out-dir target/deploy

# 3. Run Mollusk-SVM unit and adversarial tests
cargo test --package solana-pq-multisig-treasury-program --test multisig_mollusk
```

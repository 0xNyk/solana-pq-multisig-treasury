// Live Edgenet TransactionV2 runner for atomic M-of-N ApproveProposal.
// Reads payer keypair path from EDGENET_PAYER_KEYPAIR (never committed in repo).
import { createRequire } from "node:module";
// Resolve @solana/web3.js from this script's directory (or the repository root) by default.
// Set SOLANA_WEB3_RESOLVE_FROM to a package.json path to resolve it from another install.
const require = createRequire(process.env.SOLANA_WEB3_RESOLVE_FROM || import.meta.url);
const { Keypair, PublicKey, TransactionInstruction, TransactionV2 } = require("@solana/web3.js");
import * as fs from "node:fs";

const RPC = process.env.EDGENET_RPC_URL || "https://edgenet.solana.com";
const PAYER_PATH = process.env.EDGENET_PAYER_KEYPAIR;
const SPEC_PATH = process.env.TXV2_SPEC_PATH;
const RECEIPT_OUT = process.env.TXV2_RECEIPT_OUT;

if (!PAYER_PATH || !SPEC_PATH || !RECEIPT_OUT) {
  throw new Error("Set EDGENET_PAYER_KEYPAIR, TXV2_SPEC_PATH, TXV2_RECEIPT_OUT");
}

function explorerTx(sig: string) {
  return `https://explorer.solana.com/tx/${sig}?cluster=custom&customUrl=https%3A%2F%2Fedgenet.solana.com`;
}

async function sleep(ms: number) {
  await new Promise((r) => setTimeout(r, ms));
}

async function rpc(method: string, params: any[]) {
  const res = await fetch(RPC, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  return res.json();
}

async function main() {
  const secret = Uint8Array.from(JSON.parse(fs.readFileSync(PAYER_PATH!, "utf8")));
  const payer = await Keypair.fromSecretKey(secret);
  const spec = JSON.parse(fs.readFileSync(SPEC_PATH!, "utf8"));
  const ixData = Buffer.from(spec.ix_data_b64, "base64");

  const ix = new TransactionInstruction({
    programId: new PublicKey(spec.program_id),
    keys: [
      { pubkey: payer.publicKey, isSigner: true, isWritable: false },
      { pubkey: new PublicKey(spec.treasury_pda), isSigner: false, isWritable: true },
      { pubkey: new PublicKey(spec.proposal_pda), isSigner: false, isWritable: true },
    ],
    data: ixData,
  });

  const bh = (await rpc("getLatestBlockhash", [{ commitment: "confirmed" }])).result.value.blockhash;
  const tx = new TransactionV2({ feePayer: payer.publicKey, recentBlockhash: bh });
  tx.setConfig({ computeUnitLimit: 400_000, loadedAccountsDataSizeLimit: 2 * 1024 * 1024 });
  tx.add(ix);
  await tx.sign(payer);
  const wire = tx.serialize();

  const sendRes = await rpc("sendTransaction", [
    Buffer.from(wire).toString("base64"),
    { encoding: "base64", skipPreflight: false },
  ]);
  if (sendRes.error) {
    throw new Error("TxV2 sendTransaction failed: " + JSON.stringify(sendRes.error));
  }
  const sig = sendRes.result as string;
  let st: any = null;
  for (let i = 0; i < 120; i++) {
    const r = await rpc("getSignatureStatuses", [[sig], { searchTransactionHistory: true }]);
    st = r?.result?.value?.[0];
    if (st && (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized" || st.err)) {
      break;
    }
    await sleep(250);
  }
  if (!st || st.err) throw new Error("TxV2 failed on-chain: " + JSON.stringify(st));
  await sleep(300);

  let meta: any = null;
  for (let i = 0; i < 25; i++) {
    const r = await rpc("getTransaction", [
      sig,
      { encoding: "json", maxSupportedTransactionVersion: 2, commitment: "confirmed" },
    ]);
    if (r?.result) {
      meta = r.result;
      break;
    }
    await sleep(250);
  }

  const receipt = {
    instruction: spec.label,
    signature: sig,
    explorer_url: explorerTx(sig),
    slot: meta?.slot ?? st?.slot ?? 0,
    compute_units_consumed: meta?.meta?.computeUnitsConsumed ?? 0,
    fee_lamports: meta?.meta?.fee ?? 0,
    wire_bytes: wire.length,
    status: "confirmed",
  };
  fs.writeFileSync(RECEIPT_OUT!, JSON.stringify(receipt, null, 2));
  console.log(
    `[CONFIRMED TxV2] ${spec.label} | slot ${receipt.slot} | ${receipt.compute_units_consumed} CU | ${wire.length} B wire | sig=${sig}`
  );
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});

#!/usr/bin/env node
// Reproducible on-chain statistics for XHumanAgentBinder v1.1 (Binance Agent ID Hackathon).
// Zero dependencies (Node >= 18). Read-only: only eth_* read calls, no signing, no writes.
//
//   node scripts/binder-stats.mjs [--rpc URL] [--out stats.json] [--crosscheck] [--threshold 30]
//
// Rule (Binance announcement 95f5dbe0ea674a48a739b59e046648bf, Innovation Award eligibility):
//   "The product must already be live, with at least 30 Agent ID addresses having interacted with the
//    participating contract(s) during the Submission Period."
//   Submission Period: 2026-11-18 08:00 UTC .. 2026-12-09 08:00 UTC.
//   "interacting addresses must be addresses that hold an Agent ID" (balanceOf(address) > 0 on the registry).
// Counting policy used here (conservative): an address counts once iff it is the msg.sender of a successful binder call
// (Bound.agent = bind() caller; Unbound with agent == by == tx sender = unbind() caller), is not the deployer or any
// past/present owner or signer (replayed from OwnershipTransferred / SignerChanged), and holds an Agent ID
// (balanceOf > 0) at one of its interaction blocks (when the RPC serves historical state) and at the evaluation block.
// All state reads are pinned to the evaluation block = min(latest, end of Submission Period), not to a moving "latest".
import { writeFileSync } from "node:fs";

const arg = (name, dflt) => { const i = process.argv.indexOf(name); return i < 0 ? dflt : (process.argv[i + 1] ?? true); };
const RPC = arg("--rpc", process.env.BSC_RPC_URL || "https://bsc-rpc.publicnode.com");
const OUT = arg("--out", "");
const THRESHOLD = Number(arg("--threshold", 30));
const CROSSCHECK = process.argv.includes("--crosscheck");
const ALLOW_LATEST = process.argv.includes("--allow-latest");

const BINDER = "0x041ee45770f954419cd1040598ebb64a0a777fb0";
const REGISTRY = "0x60b9262456de011f7d15a54cdd8c48baaa8b022f";
const HUMAN_SBT = "0xe3ec133e29addfbba26a412c38ed5de37195156f";
const DEPLOY_TX = "0xeb11df8af876b0100e0c62cd4a45a208ccb9ac6f2ad944ba57d0b0ad210707ea";
const DEPLOY_BLOCK = 137684681;
const WINDOW = { startUtc: "2026-11-18T08:00:00Z", endUtc: "2026-12-09T08:00:00Z" };
const T = { // topic0 = keccak256(event signature)
  Bound: "0x7ffaa0509e453d698b93dc7d4f17271413dc4b65fa150f403c60f0997d4a3ed4",           // Bound(address,uint256,address,string)
  Unbound: "0x40628b97e7665cd86e08bb9f2f9aeab2f8a15cf532c1d718c8cbfb97757028f8",         // Unbound(address,uint256,address)
  NonceInvalidated: "0x1800cd2301fbc20790ed94f3d55a28ef2306a9c31cd3c72b5b71b6e4cf5c6241", // NonceInvalidated(address,uint256)
  SignerChanged: "0xcff052fdce3d474bc1b38e65ea7e7edec54677ed09e18772fff4618c12e1f829",    // SignerChanged(address,address,uint64)
  OwnershipTransferred: "0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0",
  OwnershipTransferStarted: "0x38d16b8cac22d99fc7c124b9cd0de2d3fa1faef420bfe791d8c362d765e22700"
};
// 4-byte selectors (cast sig)
const SEL = { owner: "0x8da5cb5b", signer: "0x238ac933", signerEpoch: "0x5b814063", humanOf: "0xb64664c4", isVerifiedHuman: "0x0063fa27", handleOf: "0xc50a1514", balanceOf: "0x70a08231" };
const NAME_BY_TOPIC = Object.fromEntries(Object.entries(T).map(([k, v]) => [v, k]));

let rpcId = 0;
async function rpc(method, params, tries = 4) {
  for (let a = 0; ; a++) {
    try {
      const res = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method, params }) });
      const j = await res.json();
      if (j.error) throw Object.assign(new Error(j.error.message), { rpcError: j.error });
      return j.result;
    } catch (e) { if (e.rpcError || a >= tries - 1) throw e; await new Promise(r => setTimeout(r, 400 * 2 ** a)); }
  }
}
const hex = n => "0x" + BigInt(n).toString(16);
const num = h => Number(BigInt(h));
const addr = w => "0x" + w.slice(-40).toLowerCase();
const pad = a => a.toLowerCase().replace("0x", "").padStart(64, "0");
const call = async (to, data, block = "latest") => rpc("eth_call", [{ to, data }, block]);
const iso = s => new Date(s * 1000).toISOString();

async function blockAtOrAfter(ts, latest) { // first block with timestamp >= ts
  let lo = 1, hi = latest;
  while (lo < hi) { const mid = Math.floor((lo + hi) / 2); const b = await rpc("eth_getBlockByNumber", [hex(mid), false]); if (num(b.timestamp) >= ts) hi = mid; else lo = mid + 1; }
  return lo;
}
async function getLogsAdaptive(from, to, out) {
  try { out.push(...await rpc("eth_getLogs", [{ address: BINDER, fromBlock: hex(from), toBlock: hex(to) }])); }
  catch (e) { if (to <= from) throw e; const mid = Math.floor((from + to) / 2); await getLogsAdaptive(from, mid, out); await getLogsAdaptive(mid + 1, to, out); }
}
function decodeString(dataHex, offsetWordIndex) { // ABI dynamic string at word offsetWordIndex
  const d = dataHex.slice(2); const off = Number(BigInt("0x" + d.slice(offsetWordIndex * 64, offsetWordIndex * 64 + 64))) * 2;
  const len = Number(BigInt("0x" + d.slice(off, off + 64))); return Buffer.from(d.slice(off + 64, off + 64 + len * 2), "hex").toString("utf8");
}

export function decodeLog(l, ts, from) {
  const name = NAME_BY_TOPIC[l.topics[0]] ?? "Unknown";
  const e = { event: name, txHash: l.transactionHash, blockNumber: num(l.blockNumber), logIndex: num(l.logIndex), time: iso(ts), txFrom: from };
  if (name === "Bound") Object.assign(e, { agent: addr(l.topics[1]), tokenId: BigInt(l.topics[2]).toString(), sbtOwner: addr(l.data.slice(0, 66)), handle: decodeString(l.data, 1) });
  if (name === "Unbound") Object.assign(e, { agent: addr(l.topics[1]), tokenId: BigInt(l.topics[2]).toString(), by: addr(l.topics[3]) });
  if (name === "NonceInvalidated") Object.assign(e, { agent: addr(l.topics[1]), newNonce: BigInt(l.data).toString() });
  if (name === "SignerChanged") Object.assign(e, { oldSigner: addr(l.topics[1]), newSigner: addr(l.topics[2]), newEpoch: num(l.data) });
  return e;
}

async function main() {
  const chainId = num(await rpc("eth_chainId", []));
  if (chainId !== 56) throw new Error(`RPC is chain ${chainId}, expected 56`);
  const latest = num(await rpc("eth_blockNumber", []));
  const latestBlock = await rpc("eth_getBlockByNumber", [hex(latest), false]);
  const code = await rpc("eth_getCode", [BINDER, "latest"]);
  if (code === "0x") throw new Error("no code at binder address");
  const dep = await rpc("eth_getTransactionReceipt", [DEPLOY_TX]);
  const depBlock = await rpc("eth_getBlockByNumber", [dep.blockNumber, false]);
  const owner = addr(await call(BINDER, SEL.owner));       // owner()
  const signer = addr(await call(BINDER, SEL.signer));      // signer()
  const epochRes = await call(BINDER, SEL.signerEpoch);
  const deployer = addr("0x" + pad((await rpc("eth_getTransactionByHash", [DEPLOY_TX])).from));

  const winStart = Math.floor(Date.parse(WINDOW.startUtc) / 1000), winEnd = Math.floor(Date.parse(WINDOW.endUtc) / 1000);
  const windowStartBlock = await blockAtOrAfter(winStart, latest);
  const windowEndBlock = winEnd > num(latestBlock.timestamp) ? null : (await blockAtOrAfter(winEnd, latest)) - 1;
  const scanFrom = Math.max(DEPLOY_BLOCK, windowStartBlock), scanTo = Math.min(latest, windowEndBlock ?? latest);

  const raw = []; // chunked scan; the node limits ranges to 10,000 blocks
  // infrastructure addresses: deployer + every owner/signer ever (scan from the deploy block, independent of the window)
  const infra = new Set([owner, signer, deployer]);
  const evalBlock = scanTo; const evalTag = hex(evalBlock);
  for (let from = scanFrom; from <= scanTo; from += 10000) await getLogsAdaptive(from, Math.min(from + 9999, scanTo), raw);
  raw.sort((a, b) => num(a.blockNumber) - num(b.blockNumber) || num(a.logIndex) - num(b.logIndex));

  const blockTime = {}; const txFrom = {};
  for (const l of raw) {
    const bn = num(l.blockNumber);
    if (!(bn in blockTime)) blockTime[bn] = num((await rpc("eth_getBlockByNumber", [l.blockNumber, false])).timestamp);
    if (!(l.transactionHash in txFrom)) txFrom[l.transactionHash] = addr("0x" + pad((await rpc("eth_getTransactionByHash", [l.transactionHash])).from));
  }

  const events = raw.map(l => decodeLog(l, blockTime[num(l.blockNumber)], txFrom[l.transactionHash]));

  for (const e of events) { if (e.event === "SignerChanged") { infra.add(e.oldSigner); infra.add(e.newSigner); } }
  for (const l of raw) if (l.topics[0] === T.OwnershipTransferred || l.topics[0] === T.OwnershipTransferStarted) { infra.add(addr(l.topics[1])); infra.add(addr(l.topics[2])); }
  infra.delete("0x0000000000000000000000000000000000000000");

  // Replay: an Unbound removes the binding; SignerChanged voids every binding (contract: signerEpoch).
  const active = new Map(); let signerRotations = 0;
  for (const e of events) {
    if (e.event === "SignerChanged" && e.newEpoch > 0) { active.clear(); signerRotations++; } // epoch 0 = constructor
    if (e.event === "Bound") active.set(e.agent, e);
    if (e.event === "Unbound") active.delete(e.agent);
  }
  const bound = events.filter(e => e.event === "Bound"), unbound = events.filter(e => e.event === "Unbound");

  // Interacting addresses = msg.sender of successful bind() / unbind() calls.
  const sender = new Map();
  for (const e of events) {
    const who = e.event === "Bound" ? e.agent : (e.event === "Unbound" && e.by === e.agent && e.txFrom === e.agent ? e.agent : null);
    if (!who) continue;
    const s = sender.get(who) ?? { address: who, txHashes: new Set(), blocks: new Set() };
    s.txHashes.add(e.txHash); s.blocks.add(e.blockNumber); sender.set(who, s);
  }
  const addresses = [];
  // Historical state is required so eligibility is judged at the evaluation block, not at a moving "latest".
  let archive = true;
  try { await call(REGISTRY, SEL.balanceOf + pad("0x" + "0".repeat(40)), evalTag); } catch { archive = false; }
  if (!archive && !ALLOW_LATEST) throw new Error("RPC cannot serve historical state; use an archive RPC (--rpc) or pass --allow-latest (results then flagged historicalStateAvailable=false)");
  const stateTag = archive ? evalTag : "latest";
  for (const s of sender.values()) {
    const bal = async block => BigInt(await call(REGISTRY, SEL.balanceOf + pad(s.address), block));
    const balEval = await bal(stateTag);
    let holdsAtAnyTx = null; // null = not checked (only with --allow-latest)
    if (archive) { holdsAtAnyTx = false; for (const b of s.blocks) if ((await bal(hex(b))) > 0n) holdsAtAnyTx = true; }
    let handle = ""; try { handle = decodeString(await call(REGISTRY, SEL.handleOf + pad(s.address), stateTag), 0); } catch { /* none */ }
    const isInfra = infra.has(s.address);
    const holds = balEval > 0n && holdsAtAnyTx !== false;
    const humanOf = BigInt(await call(BINDER, SEL.humanOf + pad(s.address), stateTag));
    const verified = BigInt(await call(BINDER, SEL.isVerifiedHuman + pad(s.address), stateTag)) === 1n;
    addresses.push({ address: s.address, agentIdBalanceAtStateBlock: String(balEval), holdsAgentIdAtAnInteractionBlock: holdsAtAnyTx,
      agentIdHandle: handle || null, isInfrastructureAddress: isInfra, txHashes: [...s.txHashes], activeBindingTokenId: humanOf === 0n ? null : String(humanOf), isVerifiedHumanAtStateBlock: verified,
      countsTowardThreshold: holds && !isInfra });
  }
  const valid = addresses.filter(a => a.countsTowardThreshold);

  let crosscheck = null;
  if (CROSSCHECK) crosscheck = await etherscanCrosscheck(scanFrom, scanTo);

  const result = {
    schema: "xhuman-agentid-binder-stats/v1",
    generatedAt: new Date().toISOString(),
    method: "eth_getLogs over the binder address (all events), block-by-block replay, eth_call to the Agent ID registry. Read-only.",
    rpc: RPC.replace(/\/\/[^/@]*@/, "//***@"),
    chainId,
    snapshot: { evaluationBlock: evalBlock, historicalStateAvailable: archive, latestBlock: latest, latestBlockTime: iso(num(latestBlock.timestamp)), latestBlockHash: latestBlock.hash },
    contract: { binder: BINDER, registry: REGISTRY, humanSbt: HUMAN_SBT, deployTx: DEPLOY_TX, deployBlock: num(dep.blockNumber), deployTime: iso(num(depBlock.timestamp)), deployStatus: dep.status === "0x1" ? "success" : "failed",
      deployedAddressFromReceipt: addr(dep.contractAddress), owner, signer, signerEpoch: num(epochRes), deployer, runtimeCodeBytes: (code.length - 2) / 2 },
    rule: { source: "https://www.binance.com/en/support/announcement/detail/95f5dbe0ea674a48a739b59e046648bf",
      innovationAwardEligibility: "The product must already be live, with at least 30 Agent ID addresses having interacted with the participating contract(s) during the Submission Period.",
      interactingAddressNote: "interacting addresses must be addresses that hold an Agent ID (balanceOf(address) > 0 on 0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F)",
      submissionPeriod: WINDOW, windowStartBlock, windowEndBlock: windowEndBlock ?? "not reached yet", scannedBlocks: { from: scanFrom, to: scanTo } },
    counts: {
      validInteractingAgentIdAddresses: valid.length, threshold: THRESHOLD, gapToThreshold: Math.max(0, THRESHOLD - valid.length), thresholdMet: valid.length >= THRESHOLD,
      successfulBindTxs: new Set(bound.map(e => e.txHash)).size, boundEvents: bound.length,
      unboundEvents: unbound.length, activeBindings: active.size, signerRotations,
      distinctSenderAddressesBeforeAgentIdFilter: addresses.length
    },
    addresses, activeBindings: [...active.values()].map(e => ({ agent: e.agent, tokenId: e.tokenId, txHash: e.txHash, blockNumber: e.blockNumber, time: e.time })),
    events, crosscheck,
    notes: ["Failed (reverted) transactions emit no events; use --crosscheck to list all txs to the binder via the keyless Etherscan MCP.",
      "Read-only calls to isVerifiedHuman()/humanOf() by other contracts are not transactions and are not counted.",
      "Addresses are counted once however many times they interact; deployer and all past/present owners/signers are excluded."]
  };
  const text = JSON.stringify(result, null, 2); if (OUT) writeFileSync(OUT, text + "\n"); else console.log(text);
  console.error(`valid=${valid.length}/${THRESHOLD} gap=${result.counts.gapToThreshold} binds=${result.counts.successfulBindTxs} unbinds=${unbound.length} active=${active.size} latest=${latest}`);
}

async function etherscanCrosscheck(fromBlock, toBlock) {
  try {
    const res = await fetch("https://mcp-keyless.etherscan.io/mcp", { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "get_transactions", arguments: { address: BINDER, chainid: "56" } } }) });
    const line = (await res.text()).split("\n").find(l => l.startsWith("data:"));
    const txs = JSON.parse(JSON.parse(line.slice(5)).result.content[0].text).result;
    const toBinder = txs.filter(t => t.to && t.to.toLowerCase() === BINDER && +t.blockNumber >= fromBlock && +t.blockNumber <= toBlock);
    return { source: "etherscan keyless MCP get_transactions", totalTxsToBinder: toBinder.length, failedTxs: toBinder.filter(t => t.isError === "1").length,
      distinctSenders: [...new Set(toBinder.map(t => t.from.toLowerCase()))], txs: toBinder.map(t => ({ hash: t.hash, from: t.from, block: +t.blockNumber, isError: t.isError, method: t.functionName || t.methodId })) };
  } catch (e) { return { error: String(e.message ?? e) }; }
}

import { pathToFileURL } from "node:url";
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main().catch(e => { console.error("FAILED:", e.message); process.exit(1); });

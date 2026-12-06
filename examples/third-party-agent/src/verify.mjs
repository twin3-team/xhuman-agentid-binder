// verifyAgent(): the trust verdict. xHuman JSON is a hint; the BNB Chain is the authority.
import { DEFAULTS } from "./config.mjs";
import { createRpc, RpcUnavailable } from "./rpc.mjs";
import { createChainReader, parseAgentRef } from "./chain.mjs";
import { compareCardWithChain, fetchCard } from "./xhuman.mjs";

export const VERDICT_SCHEMA = "xhuman.third-party-verdict/1";

/** Every possible `status`, so callers can switch exhaustively. */
export const STATUSES = Object.freeze([
  "verified",            // valid binding, confirmed on chain (and, if reachable, by xHuman's JSON)
  "not_bound",           // Agent ID exists but was never bound to a verified human
  "revoked",             // was bound, then unbound/revoked (binding no longer exists)
  "stale",               // a binding existed but no longer counts (signer rotated, Agent ID lost, SBT moved/burned)
  "agent_id_not_found",  // no such Agent ID / the wallet holds none
  "mismatch",            // xHuman JSON contradicts the chain -> fail closed
  "unavailable",         // chain could not be read -> cannot verify -> fail closed
  "invalid_input"
]);

function chainStatus(r) {
  if (!r.found) return { status: "agent_id_not_found", reason: "No Agent ID is registered under this name." };
  if (!r.bound) {
    if (!r.detail.agentIdHeld) return { status: "agent_id_not_found", reason: "This wallet holds no Binance Agent ID." };
    if (!r.history) return { status: "not_bound", reason: "No live binding to an xHuman-verified human (event history unavailable, so \"never bound\", \"ended\" and \"voided by signer rotation\" cannot be told apart)." };
    if (r.history.endedAfterLastBind) {
      const by = r.history.lastUnbound.by;
      const who = by.toLowerCase() === r.address.toLowerCase() ? "the agent itself" : "the SBT holder or the xHuman signer";
      return { status: "revoked", reason: `The binding was ended by ${who} (Unbound event at block ${r.history.lastUnbound.blockNumber}).` };
    }
    if (r.history.bindCount > 0) {
      return { status: "stale", reason: `A Bound event exists (block ${r.history.lastBound.blockNumber}) but the binding is no longer live: it was voided by an xHuman signer rotation (signerEpoch advanced).` };
    }
    return { status: "not_bound", reason: "This Agent ID has never been bound to an xHuman-verified human." };
  }
  // bound in the current signer epoch: every cross-check must agree before we say "verified"
  const d = r.detail;
  const consistent = r.verified && d.agentIdHeld && d.reverseMatches === true && d.sbtHolderMatches === true;
  if (consistent) return { status: "verified", reason: "Binding is live: Agent ID held, Human SBT held by the bound owner, signer epoch current." };
  if (r.verified) return { status: "unavailable", reason: "Contradictory chain reads (isVerifiedHuman=true but registry/SBT/reverse-lookup checks disagree). Failing closed; retry." };
  let why;
  if (!d.agentIdHeld) why = "the wallet no longer holds the Agent ID";
  else why = "the Human SBT is no longer held by the owner it was bound to (or was burned)";
  return { status: "stale", reason: `A binding record exists but isVerifiedHuman is false: ${why}.` };
}

/**
 * @param {string} input   "alice", "alice.ai" or a 0x address
 * @param {object} [opts]  rpcUrls, xhumanUrl, binder, registry, humanSbt, deployBlock, fetchImpl, now,
 *                         useXhuman (default true), withHistory (default true), timeoutMs
 */
export async function verifyAgent(input, opts = {}) {
  const cfg = { ...DEFAULTS, ...opts };
  const fetchImpl = cfg.fetchImpl ?? globalThis.fetch;
  const now = cfg.now ?? (() => new Date());
  const ref = parseAgentRef(input);
  const base = {
    schema: VERDICT_SCHEMA, input: String(input), valid: false, status: "invalid_input", chainStatus: null, trust: "none",
    agent: null, reasons: [], checks: [],
    chain: { chainId: cfg.chainId, binder: cfg.binder, registry: cfg.registry, blockNumber: null },
    xhuman: { consulted: false, available: null, state: null, url: null },
    checkedAt: now().toISOString()
  };
  if (!ref) return { ...base, reasons: ["Not a valid Agent ID name (a-z, 0-9, -) or 0x address."] };

  const rpc = createRpc({ urls: cfg.rpcUrls, fetchImpl, timeoutMs: cfg.timeoutMs });
  const reader = createChainReader({ rpc, binder: cfg.binder, registry: cfg.registry, humanSbt: cfg.humanSbt, deployBlock: cfg.deployBlock, logChunk: cfg.logChunk });

  // Chain first and in parallel with the xHuman fetch; the JSON can never rescue an unreadable chain.
  const cardRef = ref.kind === "handle" ? `${ref.handle}.ai` : ref.address.toLowerCase();
  const cardPromise = cfg.useXhuman === false ? Promise.resolve(null)
    : fetchCard({ baseUrl: cfg.xhumanUrl, ref: cardRef, fetchImpl, timeoutMs: cfg.timeoutMs });
  const [chainResult, card] = await Promise.all([
    reader.read(ref, { withHistory: cfg.withHistory !== false }).then(value => ({ value }), error => ({ error })),
    cardPromise
  ]);

  const xhuman = card
    ? { consulted: true, available: card.available, state: card.body?.state ?? null, url: card.url, ...(card.error ? { error: card.error } : {}) }
    : { consulted: false, available: null, state: null, url: null };

  if (chainResult.error) {
    const detail = chainResult.error instanceof RpcUnavailable ? chainResult.error.message : `chain read failed: ${chainResult.error.message}`;
    return { ...base, status: "unavailable", reasons: [`Cannot verify on chain (${detail}). Failing closed; xHuman JSON alone is never trusted.`],
      checks: [{ id: "chain_read", ok: false, detail }], xhuman };
  }

  const r = chainResult.value;
  const { status: onChain, reason } = chainStatus(r);
  const checks = [
    { id: "chain_read", ok: true, detail: `BNB Chain head block ${r.head}` },
    { id: "agent_id_registry", ok: r.found && (r.detail?.agentIdHeld ?? false), detail: r.found ? "Agent ID owner resolved on the registry" : "name not registered" }
  ];
  if (r.found) {
    checks.push({ id: "binder_binding", ok: r.bound, detail: r.bound ? "binder.humanOf(agent) != 0" : "no live binding record" });
    checks.push({ id: "binder_live_verification", ok: r.verified, detail: `binder.isVerifiedHuman(agent) = ${r.verified}` });
    if (r.bound) {
      checks.push({ id: "binder_reverse_lookup", ok: r.detail.reverseMatches === true, detail: "binder.agentOf(token) points back at the agent" });
      checks.push({ id: "sbt_holder_unchanged", ok: r.detail.sbtHolderMatches === true, detail: "Human SBT ownerOf(token) equals the owner recorded at bind time" });
    }
  }
  if (r.historyError) checks.push({ id: "binder_history", ok: null, detail: `event history unavailable (${r.historyError}); "revoked" cannot be told apart from "never bound"` });
  else if (r.history) checks.push({ id: "binder_history", ok: true, detail: `${r.history.bindCount} Bound / ${r.history.unbindCount} Unbound event(s) for this agent` });

  const agent = { handle: r.handle, name: r.handle ? `${r.handle}.ai` : null, address: r.address };
  const chainInfo = { ...base.chain, blockNumber: r.head };
  let status = onChain;
  const reasons = [`Chain says: ${reason}`];
  let trust = onChain === "verified" ? "chain_only" : "none";
  if (onChain === "unavailable") status = "unavailable";

  if (card?.available && onChain !== "unavailable") {
    const problems = compareCardWithChain({
      card, chainStatus: onChain, chainAddress: r.address, binder: cfg.binder, bindingBlock: r.history?.lastBound?.blockNumber ?? null
    });
    if (problems.length) {
      status = "mismatch";
      reasons.unshift(...problems);
      reasons.push("Chain is authoritative; failing closed. (xHuman caches cards for ~30 s - retry once if a bind/unbind just happened.)");
      checks.push({ id: "xhuman_matches_chain", ok: false, detail: problems.join("; ") });
      trust = "none";
    } else {
      checks.push({ id: "xhuman_matches_chain", ok: true, detail: `xHuman JSON state "${card.body.state}" agrees with the chain` });
      if (onChain === "verified") trust = "full";
    }
  } else if (card && !card.available) {
    checks.push({ id: "xhuman_matches_chain", ok: null, detail: `xHuman service unavailable (${card.error}); using chain-only verification` });
    if (onChain === "verified") reasons.push("xHuman public JSON was unreachable; verdict rests on direct chain reads only.");
  }

  return { ...base, valid: status === "verified", status, chainStatus: onChain, trust, agent, reasons, checks, chain: chainInfo, xhuman };
}

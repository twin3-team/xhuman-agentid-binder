// Client for xHuman's public, read-only card JSON (type "xhuman.agent-binding").
// It is a convenience projection of on-chain state, never trusted on its own.
export const CARD_TYPE = "xhuman.agent-binding";

/** @returns {{available:boolean, httpStatus?:number, body?:object, url:string, error?:string}} never throws */
export async function fetchCard({ baseUrl, ref, fetchImpl = globalThis.fetch, timeoutMs = 8000 }) {
  const url = `${baseUrl.replace(/\/+$/, "")}/agent/${encodeURIComponent(ref)}.json`;
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, { headers: { accept: "application/json" }, signal: ctl.signal });
    let body = null;
    try { body = await res.json(); } catch { /* not JSON */ }
    if (body && body.type === CARD_TYPE && (res.status === 200 || res.status === 404)) {
      return { available: true, httpStatus: res.status, body, url };
    }
    return { available: false, httpStatus: res.status, url, error: `unexpected response (HTTP ${res.status})` };
  } catch (err) {
    return { available: false, url, error: err.name === "AbortError" ? "timeout" : err.message };
  } finally {
    clearTimeout(timer);
  }
}

const EXPECTED_CARD_STATE = Object.freeze({
  verified: ["verified"],
  not_bound: ["unbound"],
  revoked: ["unbound"],
  stale: ["not_verified", "unbound"], // signer rotation reads as unbound on chain; Agent ID/SBT loss as not_verified
  agent_id_not_found: ["not_found"]
});

/**
 * Compare the xHuman JSON with what the chain says. Returns a list of human-readable disagreements
 * (empty = consistent). The chain is authoritative: any disagreement fails closed.
 */
export function compareCardWithChain({ card, chainStatus, chainAddress, binder, bindingBlock }) {
  const body = card.body;
  const problems = [];
  const want = EXPECTED_CARD_STATE[chainStatus];
  const got = body.state;
  if (want && !want.includes(got)) problems.push(`xHuman JSON state "${got}" but chain says "${chainStatus}" (expected ${want.map(w => `"${w}"`).join(" or ")})`);
  if (body.verifiedHuman === true && chainStatus !== "verified") problems.push("xHuman JSON claims verifiedHuman=true but the chain does not confirm it");
  if (body.verifiedHuman === false && chainStatus === "verified") problems.push("xHuman JSON says verifiedHuman=false but the chain confirms a valid binding");
  const jsonAddress = body.agent?.address;
  if (jsonAddress && chainAddress && jsonAddress.toLowerCase() !== chainAddress.toLowerCase()) {
    problems.push("xHuman JSON agent address differs from the Agent ID owner on chain");
  }
  const jsonBinder = body.contract?.address;
  if (jsonBinder && binder && jsonBinder.toLowerCase() !== binder.toLowerCase()) {
    problems.push("xHuman JSON points at a different binder contract than the one this verifier trusts");
  }
  if (body.contract?.chainId !== undefined && body.contract.chainId !== 56) problems.push("xHuman JSON is not for BNB Chain (chainId 56)");
  const jsonBlock = body.binding?.blockNumber;
  if (chainStatus === "verified" && jsonBlock != null && bindingBlock != null && Number(jsonBlock) !== bindingBlock) {
    problems.push(`xHuman JSON bind block ${jsonBlock} differs from the Bound event block ${bindingBlock}`);
  }
  return problems;
}

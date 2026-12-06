// Permission-management demo: a service that serves protected content only to Agent IDs backed by a verified human.
// IMPORTANT: this demo authenticates a *claimed* Agent ID. Production gates must also make the caller prove it
// controls the Agent ID wallet (e.g. an EIP-191 signature over a server nonce) - see README "Known limitations".
import http from "node:http";
import { verifyAgent } from "./verify.mjs";

export const DEFAULT_POLICY = Object.freeze({
  allowChainOnly: true // accept a verdict backed by chain reads alone when xHuman's JSON is down
});

/** Decide access from a verdict. Pure function: easy to test, easy to audit. */
export function decide(verdict, policy = DEFAULT_POLICY) {
  if (verdict.status === "unavailable") return { granted: false, httpStatus: 503, reason: "verification service unavailable - try again" };
  if (!verdict.valid) return { granted: false, httpStatus: 403, reason: `not a verified-human agent (${verdict.status})` };
  if (verdict.trust === "chain_only" && !policy.allowChainOnly) return { granted: false, httpStatus: 503, reason: "xHuman cross-check required by policy but unavailable" };
  return { granted: true, httpStatus: 200, reason: `verified human behind ${verdict.agent.name ?? verdict.agent.address} (${verdict.trust})` };
}

export function createGate({ verify = verifyAgent, verifyOptions = {}, policy = DEFAULT_POLICY } = {}) {
  async function authorize(agentRef) {
    const verdict = await verify(agentRef, verifyOptions);
    return { ...decide(verdict, policy), verdict };
  }
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://localhost");
    const send = (code, body) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(body)); };
    if (req.method !== "GET" || url.pathname !== "/premium-data") return send(404, { error: "not_found" });
    const agent = req.headers["x-agent-id"] ?? url.searchParams.get("agent");
    if (!agent) return send(400, { error: "missing X-Agent-Id header or ?agent=" });
    try {
      const out = await authorize(agent);
      if (!out.granted) return send(out.httpStatus, { access: "denied", reason: out.reason, status: out.verdict.status });
      return send(200, { access: "granted", reason: out.reason, data: "premium market data for verified-human agents (demo payload)" });
    } catch { return send(500, { error: "internal_error" }); }
  });
  return { authorize, server };
}

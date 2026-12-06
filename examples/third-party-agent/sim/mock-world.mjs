// SIMULATION ONLY. An in-memory fake of the Agent ID registry, the binder and xHuman's card JSON, exposed as a
// fetch() replacement. Used by the unit tests and by `npm run demo -- --simulate`. It is NOT chain data and is
// never presented as production evidence.
import { SEL, TOPIC, ZERO_ADDRESS } from "../src/abi.mjs";
import { DEFAULTS } from "../src/config.mjs";

const w = hex => hex.replace(/^0x/, "").padStart(64, "0");
const addr = a => w(a.toLowerCase());
const uint = n => w(BigInt(n).toString(16));
const str = s => { const b = Buffer.from(s).toString("hex"); return "0x" + w("20") + w(Buffer.from(s).length.toString(16)) + b.padEnd(Math.ceil(b.length / 64) * 64, "0"); };
const hexOf = n => "0x" + n.toString(16);

export const SIM_ALICE = "0x1111111111111111111111111111111111111111";
export const SIM_BOB = "0x2222222222222222222222222222222222222222";
export const SIM_HOLDER = "0x3333333333333333333333333333333333333333";

/** world: { head, agents: { handle -> { address, holdsId, token, verified, sbtOwner, boundAt } }, logs: [], rpcDown, card: fn|null } */
export function createWorld(overrides = {}) {
  return { head: 137_800_000, agents: {}, logs: [], rpcDown: false, rpcFlaky: 0, logsDown: false, xhumanDown: false, card: null, calls: [], ...overrides };
}

export function addAgent(world, handle, address, patch = {}) {
  world.agents[handle] = { address, holdsId: true, token: 0n, verified: false, sbtOwner: SIM_HOLDER, boundAt: 0, ...patch };
  return world;
}
export function addLog(world, kind, address, { block, by = address, token = 1, tx = "0x" + "ab".repeat(32) } = {}) {
  const topics = kind === "Bound"
    ? [TOPIC.Bound, "0x" + addr(address), "0x" + uint(token)]
    : [TOPIC.Unbound, "0x" + addr(address), "0x" + uint(token), "0x" + addr(by)];
  world.logs.push({ topics, blockNumber: hexOf(block), logIndex: "0x0", transactionHash: tx });
  return world;
}

const byAddress = (world, a) => Object.entries(world.agents).find(([, v]) => v.address.toLowerCase() === a.toLowerCase());

function ethCall(world, { to, data }) {
  const sel = data.slice(0, 10);
  const arg0 = "0x" + data.slice(34, 74);
  const is = (target, wanted) => to.toLowerCase() === target.toLowerCase() && sel === wanted;
  if (is(DEFAULTS.registry, SEL.ownerOfHandle)) {
    const len = parseInt(data.slice(10 + 64 + 0, 10 + 128), 16);
    const handle = Buffer.from(data.slice(10 + 128, 10 + 128 + len * 2), "hex").toString();
    return "0x" + addr(world.agents[handle]?.address ?? ZERO_ADDRESS);
  }
  if (is(DEFAULTS.registry, SEL.balanceOf)) { const e = byAddress(world, arg0); return "0x" + uint(e && e[1].holdsId ? 1 : 0); }
  if (is(DEFAULTS.registry, SEL.handleOf)) { const e = byAddress(world, arg0); if (!e) throw Object.assign(new Error("execution reverted"), { code: 3 }); return str(e[0]); }
  if (is(DEFAULTS.binder, SEL.humanOf)) { const e = byAddress(world, arg0); return "0x" + uint(e?.[1].token ?? 0); }
  if (is(DEFAULTS.binder, SEL.isVerifiedHuman)) { const e = byAddress(world, arg0); return "0x" + uint(e?.[1].verified ? 1 : 0); }
  if (is(DEFAULTS.binder, SEL.agentOf)) { const t = BigInt(arg0); const e = Object.values(world.agents).find(v => v.token === t && t !== 0n); return "0x" + addr(e?.address ?? ZERO_ADDRESS); }
  if (is(DEFAULTS.binder, SEL.bindingOf)) { const e = byAddress(world, arg0)?.[1]; return "0x" + uint(e?.token ?? 0) + addr(e?.sbtOwner ?? ZERO_ADDRESS) + uint(e?.boundAt ?? 0); }
  if (is(DEFAULTS.humanSbt, SEL.ownerOf)) { const t = BigInt(arg0); const e = Object.values(world.agents).find(v => v.token === t && t !== 0n); return "0x" + addr(e ? (e.sbtNow ?? e.sbtOwner) : ZERO_ADDRESS); }
  throw Object.assign(new Error("execution reverted"), { code: 3 });
}

function cardFor(world, ref, origin) {
  if (world.card) return world.card(ref);
  const handle = ref.replace(/\.ai$/, "");
  const e = world.agents[handle] ?? byAddress(world, ref)?.[1];
  const entry = world.agents[handle] ? world.agents[handle] : e;
  const common = { ok: true, type: "xhuman.agent-binding", issuer: "xHuman ID",
    contract: { address: DEFAULTS.binder, url: `https://bscscan.com/address/${DEFAULTS.binder}#code`, chainId: 56, chain: "BNB Chain" }, updatedAt: new Date(0).toISOString() };
  if (!entry) return { status: 404, body: { ok: false, type: "xhuman.agent-binding", state: "not_found", error: "not_found" } };
  const state = entry.token === 0n ? "unbound" : entry.verified ? "verified" : "not_verified";
  const name = world.agents[handle] ? `${handle}.ai` : null;
  return { status: 200, body: { ...common, state, verifiedHuman: state === "verified",
    agent: { address: state === "verified" || ref.startsWith("0x") ? entry.address : null, handle: name?.replace(/\.ai$/, "") ?? null, name },
    binding: state === "verified" ? { since: null, blockNumber: null, transactionHash: null, transactionUrl: null } : null,
    cardUrl: `https://xhuman.id/agent/${name ?? entry.address}` } };
}

export function createMockFetch(world) {
  return async (url, init = {}) => {
    world.calls.push(String(url));
    const u = new URL(url);
    const reply = (status, body) => ({ ok: status >= 200 && status < 300, status, json: async () => body });
    if (u.pathname.startsWith("/agent/")) {
      if (world.xhumanDown) throw new Error("connect ECONNREFUSED (simulated)");
      const ref = decodeURIComponent(u.pathname.slice("/agent/".length)).replace(/\.json$/, "");
      const out = cardFor(world, ref, u.origin);
      return reply(out.status, out.body);
    }
    // anything else is treated as a JSON-RPC endpoint
    if (world.rpcDown) throw new Error("fetch failed (simulated RPC outage)");
    const req = JSON.parse(init.body);
    const ok = result => reply(200, { jsonrpc: "2.0", id: req.id, result });
    const fail = (code, message) => reply(200, { jsonrpc: "2.0", id: req.id, error: { code, message } });
    if (world.rpcFlaky > 0) { world.rpcFlaky -= 1; return reply(429, {}); }
    switch (req.method) {
      case "eth_blockNumber": return ok(hexOf(world.head));
      case "eth_call":
        try { return ok(ethCall(world, req.params[0])); } catch (e) { return fail(e.code ?? -32000, e.message); }
      case "eth_getLogs": {
        if (world.logsDown) return fail(-32005, "limit exceeded");
        const [f] = req.params;
        const from = parseInt(f.fromBlock, 16), to = parseInt(f.toBlock, 16);
        const cap = world.logCap ?? 50000;
        if (to - from + 1 > cap) return fail(-32602, `query exceeds max block range ${cap}`);
        return ok(world.logs.filter(l => l.topics[0] === f.topics[0] && (!f.topics[1] || l.topics[1] === f.topics[1]) && parseInt(l.blockNumber, 16) >= from && parseInt(l.blockNumber, 16) <= to));
      }
      default: return fail(-32601, "method not found");
    }
  };
}

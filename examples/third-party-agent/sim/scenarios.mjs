// SIMULATED scenarios (mock chain + mock xHuman). The bound/revoked/mismatch paths are exercised here because no
// real binding exists on mainnet yet. These are test fixtures, not production data.
import { addAgent, addLog, createWorld, SIM_ALICE, SIM_BOB, SIM_HOLDER } from "./mock-world.mjs";

const bound = (world, handle, address, block = 137_700_000) => {
  addAgent(world, handle, address, { token: 7n, verified: true, boundAt: 1_790_000_000 });
  addLog(world, "Bound", address, { block, token: 7 });
  return world;
};

export const SCENARIOS = [
  { id: "verified", title: "Bound agent, chain and xHuman JSON agree", input: "alice",
    build: () => bound(createWorld(), "alice", SIM_ALICE),
    expect: { status: "verified", valid: true, trust: "full" } },
  { id: "verified-by-address", title: "Same agent looked up by wallet address", input: SIM_ALICE,
    build: () => bound(createWorld(), "alice", SIM_ALICE),
    expect: { status: "verified", valid: true, trust: "full" } },
  { id: "not-bound", title: "Real Agent ID that never bound to a human", input: "bob",
    build: () => addAgent(createWorld(), "bob", SIM_BOB),
    expect: { status: "not_bound", valid: false, trust: "none" } },
  { id: "revoked-by-human", title: "Binding ended by the SBT holder (unbindByHuman)", input: "alice",
    build: () => { const w = bound(createWorld(), "alice", SIM_ALICE, 137_700_000); w.agents.alice.token = 0n; w.agents.alice.verified = false;
      addLog(w, "Unbound", SIM_ALICE, { block: 137_750_000, by: SIM_HOLDER }); return w; },
    expect: { status: "revoked", valid: false, trust: "none" } },
  { id: "revoked-by-agent", title: "Binding ended by the agent itself (unbind)", input: "alice",
    build: () => { const w = bound(createWorld(), "alice", SIM_ALICE, 137_700_000); w.agents.alice.token = 0n; w.agents.alice.verified = false;
      addLog(w, "Unbound", SIM_ALICE, { block: 137_750_000, by: SIM_ALICE }); return w; },
    expect: { status: "revoked", valid: false, trust: "none" } },
  { id: "stale-signer-rotated", title: "Signer rotated: Bound event exists, but humanOf/bindingOf now read zero (v1.1 epoch void)", input: "alice",
    build: () => { const w = bound(createWorld(), "alice", SIM_ALICE); w.agents.alice.token = 0n; w.agents.alice.verified = false; return w; },
    expect: { status: "stale", valid: false, trust: "none" } },
  { id: "stale-agent-id-lost", title: "Agent ID transferred away: binding record live but isVerifiedHuman = false", input: SIM_ALICE,
    build: () => { const w = bound(createWorld(), "alice", SIM_ALICE); Object.assign(w.agents.alice, { verified: false, holdsId: false }); return w; },
    expect: { status: "stale", valid: false, trust: "none" } },
  { id: "stale-sbt-moved", title: "Human SBT no longer held by the bound owner", input: "alice",
    build: () => { const w = bound(createWorld(), "alice", SIM_ALICE); Object.assign(w.agents.alice, { verified: false, sbtNow: SIM_BOB }); return w; },
    expect: { status: "stale", valid: false, trust: "none" } },
  { id: "inconsistent-chain-reads", title: "Contradictory chain reads (isVerifiedHuman=true but SBT owner differs) fail closed", input: "alice",
    build: () => { const w = bound(createWorld(), "alice", SIM_ALICE); w.agents.alice.sbtNow = SIM_BOB; return w; },
    expect: { status: "unavailable", valid: false, trust: "none" } },
  { id: "unknown-agent-id", title: "Name not registered as an Agent ID", input: "nobody",
    build: () => createWorld(),
    expect: { status: "agent_id_not_found", valid: false, trust: "none" } },
  { id: "mismatch-json-says-verified", title: "xHuman JSON claims verified but the chain says not bound", input: "bob",
    build: () => { const w = addAgent(createWorld(), "bob", SIM_BOB);
      w.card = () => ({ status: 200, body: { ok: true, type: "xhuman.agent-binding", state: "verified", verifiedHuman: true, agent: { address: SIM_BOB, handle: "bob", name: "bob.ai" }, contract: { address: "0x041EE45770F954419cd1040598ebb64A0a777fb0", chainId: 56 } } }); return w; },
    expect: { status: "mismatch", valid: false, trust: "none" } },
  { id: "mismatch-json-denies", title: "Chain says verified but xHuman JSON says unbound", input: "alice",
    build: () => { const w = bound(createWorld(), "alice", SIM_ALICE);
      w.card = () => ({ status: 200, body: { ok: true, type: "xhuman.agent-binding", state: "unbound", verifiedHuman: false, agent: { address: null, handle: "alice", name: "alice.ai" } } }); return w; },
    expect: { status: "mismatch", valid: false, trust: "none" } },
  { id: "xhuman-down-chain-only", title: "xHuman service down: falls back to chain-only", input: "alice",
    build: () => { const w = bound(createWorld(), "alice", SIM_ALICE); w.xhumanDown = true; return w; },
    expect: { status: "verified", valid: true, trust: "chain_only" } },
  { id: "xhuman-503-chain-only", title: "xHuman answers 503: falls back to chain-only", input: "alice",
    build: () => { const w = bound(createWorld(), "alice", SIM_ALICE); w.card = () => ({ status: 503, body: { ok: false, error: "card_unavailable" } }); return w; },
    expect: { status: "verified", valid: true, trust: "chain_only" } },
  { id: "rpc-down", title: "BNB Chain RPC unreachable: fail closed even if xHuman says verified", input: "alice",
    build: () => { const w = bound(createWorld(), "alice", SIM_ALICE); w.rpcDown = true; return w; },
    expect: { status: "unavailable", valid: false, trust: "none" } },
  { id: "invalid-input", title: "Garbage input", input: "not a name!",
    build: () => createWorld(),
    expect: { status: "invalid_input", valid: false, trust: "none" } }
];

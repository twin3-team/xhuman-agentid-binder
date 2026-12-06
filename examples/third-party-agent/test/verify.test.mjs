import test from "node:test";
import assert from "node:assert/strict";
import { verifyAgent } from "../src/verify.mjs";
import { SCENARIOS } from "../sim/scenarios.mjs";
import { fastOptions } from "./helpers.mjs";

for (const sc of SCENARIOS) {
  test(`scenario: ${sc.id} - ${sc.title}`, async () => {
    const world = sc.build();
    const v = await verifyAgent(sc.input, fastOptions(world));
    assert.equal(v.status, sc.expect.status, JSON.stringify(v.reasons));
    assert.equal(v.valid, sc.expect.valid);
    assert.equal(v.trust, sc.expect.trust);
    assert.equal(v.schema, "xhuman.third-party-verdict/1");
    assert.ok(Array.isArray(v.checks) && v.reasons.length > 0);
    assert.ok(!("tokenId" in v) && !JSON.stringify(v).includes("sbtOwner"), "verdict must not leak token id / SBT owner");
  });
}

test("valid is true only for status verified", async () => {
  for (const sc of SCENARIOS) {
    const v = await verifyAgent(sc.input, fastOptions(sc.build()));
    assert.equal(v.valid, v.status === "verified");
  }
});

test("revoked is distinguished from never-bound only with history; without it falls back to not_bound", async () => {
  const sc = SCENARIOS.find(s => s.id === "revoked-by-human");
  const v = await verifyAgent(sc.input, fastOptions(sc.build(), { withHistory: false }));
  assert.equal(v.status, "not_bound");
  const world = sc.build(); world.logsDown = true;
  const v2 = await verifyAgent(sc.input, fastOptions(world));
  assert.equal(v2.status, "not_bound");
  assert.equal(v2.checks.find(c => c.id === "binder_history").ok, null);
});

test("revoked-by-agent vs by-human reasons name the actor", async () => {
  const a = await verifyAgent("alice", fastOptions(SCENARIOS.find(s => s.id === "revoked-by-agent").build()));
  const h = await verifyAgent("alice", fastOptions(SCENARIOS.find(s => s.id === "revoked-by-human").build()));
  assert.match(a.reasons[0], /the agent itself/);
  assert.match(h.reasons[0], /SBT holder or the xHuman signer/);
});

test("re-bind after revoke counts as verified", async () => {
  const world = SCENARIOS.find(s => s.id === "revoked-by-human").build();
  Object.assign(world.agents.alice, { token: 9n, verified: true });
  world.logs.push({ ...world.logs[0], blockNumber: "0x" + (137_780_000).toString(16) });
  const v = await verifyAgent("alice", fastOptions(world));
  assert.equal(v.status, "verified");
});

test("RPC fallback: first endpoint failing, second answers", async () => {
  const world = SCENARIOS[0].build();
  world.rpcFlaky = 1; // first call gets HTTP 429, the next endpoint answers
  const v = await verifyAgent("alice", fastOptions(world));
  assert.equal(v.status, "verified");
});

test("xHuman JSON with a different binder address is a mismatch", async () => {
  const world = SCENARIOS[0].build();
  world.card = () => ({ status: 200, body: { ok: true, type: "xhuman.agent-binding", state: "verified", verifiedHuman: true,
    agent: { address: "0x1111111111111111111111111111111111111111" }, contract: { address: "0x0000000000000000000000000000000000000bad", chainId: 56 } } });
  const v = await verifyAgent("alice", fastOptions(world));
  assert.equal(v.status, "mismatch");
  assert.match(v.reasons.join(" "), /different binder/);
});

test("xHuman JSON with a different bind block is a mismatch", async () => {
  const world = SCENARIOS[0].build();
  world.card = () => ({ status: 200, body: { ok: true, type: "xhuman.agent-binding", state: "verified", verifiedHuman: true,
    agent: { address: "0x1111111111111111111111111111111111111111" }, binding: { blockNumber: 5 } } });
  const v = await verifyAgent("alice", fastOptions(world));
  assert.equal(v.status, "mismatch");
});

test("a non-xHuman 404 (e.g. old deployment) is treated as service unavailable, not as a verdict", async () => {
  const world = SCENARIOS[0].build();
  world.card = () => ({ status: 404, body: { ok: false, error: "not_found" } });
  const v = await verifyAgent("alice", fastOptions(world));
  assert.equal(v.status, "verified");
  assert.equal(v.trust, "chain_only");
  assert.equal(v.xhuman.available, false);
});

test("useXhuman=false never touches xHuman", async () => {
  const world = SCENARIOS[0].build();
  const v = await verifyAgent("alice", fastOptions(world, { useXhuman: false }));
  assert.equal(v.trust, "chain_only");
  assert.equal(world.calls.filter(u => u.includes("xhuman.test")).length, 0);
});

test("history scan is chunked below the public RPC 50 000-block cap", async () => {
  const world = SCENARIOS[0].build();
  world.head = 137_684_681 + 130_000;
  const v = await verifyAgent("alice", fastOptions(world));
  assert.equal(v.status, "verified");
});

test("history scan adapts when the RPC reports a smaller eth_getLogs range cap", async () => {
  const world = SCENARIOS.find(s => s.id === "revoked-by-human").build();
  world.logCap = 10_000; // default chunk is 40 000, so the first request is rejected
  const v = await verifyAgent("alice", fastOptions(world));
  assert.equal(v.status, "revoked");
  assert.equal(v.checks.find(c => c.id === "binder_history").ok, true);
});

test("adaptive log scan never skips ranges: an event deep in a long history is found under a small range cap", async () => {
  const world = SCENARIOS.find(s => s.id === "revoked-by-human").build();
  world.logs = [];
  world.head = 137_684_681 + 250_000;
  world.logCap = 10_000;
  const w = world;
  w.logs.push({ topics: SCENARIOS[0].build().logs[0].topics, blockNumber: "0x" + (137_684_681 + 1_000).toString(16), logIndex: "0x0", transactionHash: "0x" + "cd".repeat(32) });
  const unbound = SCENARIOS.find(s => s.id === "revoked-by-human").build().logs.find(l => l.topics.length === 4);
  w.logs.push({ ...unbound, blockNumber: "0x" + (137_684_681 + 180_000).toString(16) });
  const v = await verifyAgent("alice", fastOptions(w));
  assert.equal(v.status, "revoked");
  assert.match(v.reasons[0], /Unbound event at block 137864681/);
});

test("pins every eth_call to the same block", async () => {
  const world = SCENARIOS[0].build();
  const seen = new Set();
  const base = (await import("../sim/mock-world.mjs")).createMockFetch(world);
  const v = await verifyAgent("alice", fastOptions(world, { fetchImpl: async (u, init) => {
    const req = init?.body ? JSON.parse(init.body) : null;
    if (req?.method === "eth_call") seen.add(req.params[1]);
    return base(u, init);
  } }));
  assert.equal(v.status, "verified");
  assert.equal(seen.size, 1);
  assert.notEqual([...seen][0], "latest");
  assert.equal(v.chain.blockNumber, parseInt([...seen][0], 16));
});

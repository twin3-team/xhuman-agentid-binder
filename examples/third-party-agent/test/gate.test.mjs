import test from "node:test";
import assert from "node:assert/strict";
import { createGate, decide } from "../src/gate.mjs";
import { SCENARIOS } from "../sim/scenarios.mjs";
import { fastOptions } from "./helpers.mjs";
import { parseArgs, optionsFrom } from "../src/cli.mjs";

const byId = id => SCENARIOS.find(s => s.id === id);

async function withServer(scenarioId, policy, fn) {
  const sc = byId(scenarioId);
  const gate = createGate({ verifyOptions: fastOptions(sc.build()), policy });
  await new Promise(r => gate.server.listen(0, "127.0.0.1", r));
  try { await fn(`http://127.0.0.1:${gate.server.address().port}`, sc); } finally { gate.server.close(); }
}

test("gate grants a verified human agent", async () => {
  await withServer("verified", undefined, async (url, sc) => {
    const res = await fetch(`${url}/premium-data`, { headers: { "x-agent-id": sc.input } });
    const body = await res.json();
    assert.equal(res.status, 200); assert.equal(body.access, "granted");
  });
});

for (const id of ["not-bound", "revoked-by-human", "stale-signer-rotated", "mismatch-json-says-verified", "unknown-agent-id"]) {
  test(`gate denies (403): ${id}`, async () => {
    await withServer(id, undefined, async (url, sc) => {
      const res = await fetch(`${url}/premium-data?agent=${encodeURIComponent(sc.input)}`);
      assert.equal(res.status, 403);
      assert.equal((await res.json()).access, "denied");
    });
  });
}

test("gate returns 503 (fail closed) when the chain is unreachable", async () => {
  await withServer("rpc-down", undefined, async (url, sc) => {
    const res = await fetch(`${url}/premium-data?agent=${sc.input}`);
    assert.equal(res.status, 503);
  });
});

test("policy allowChainOnly=false refuses a chain-only verdict", async () => {
  await withServer("xhuman-down-chain-only", { allowChainOnly: false }, async (url, sc) => {
    assert.equal((await fetch(`${url}/premium-data?agent=${sc.input}`)).status, 503);
  });
  await withServer("xhuman-down-chain-only", { allowChainOnly: true }, async (url, sc) => {
    assert.equal((await fetch(`${url}/premium-data?agent=${sc.input}`)).status, 200);
  });
});

test("missing agent / wrong path / wrong method", async () => {
  await withServer("verified", undefined, async (url) => {
    assert.equal((await fetch(`${url}/premium-data`)).status, 400);
    assert.equal((await fetch(`${url}/other`)).status, 404);
    assert.equal((await fetch(`${url}/premium-data?agent=alice`, { method: "POST" })).status, 404);
  });
});

test("decide() is a pure function of the verdict", () => {
  assert.equal(decide({ status: "verified", valid: true, trust: "full", agent: { name: "a.ai" } }).granted, true);
  assert.equal(decide({ status: "mismatch", valid: false, trust: "none" }).httpStatus, 403);
  assert.equal(decide({ status: "unavailable", valid: false, trust: "none" }).httpStatus, 503);
});

test("cli arg parsing", () => {
  const a = parseArgs(["verify", "alice", "--json", "--rpc", "https://a,https://b", "--no-xhuman"]);
  assert.deepEqual(a._, ["verify", "alice"]);
  assert.deepEqual(optionsFrom(a.flags), { rpcUrls: ["https://a", "https://b"], useXhuman: false });
});

test("gate fails closed (503) on contradictory chain reads and denies stale bindings", async () => {
  await withServer("inconsistent-chain-reads", undefined, async (url, sc) => {
    assert.equal((await fetch(`${url}/premium-data?agent=${sc.input}`)).status, 503);
  });
  for (const id of ["stale-agent-id-lost", "stale-sbt-moved"]) {
    await withServer(id, undefined, async (url, sc) => {
      assert.equal((await fetch(`${url}/premium-data?agent=${sc.input}`)).status, 403);
    });
  }
});

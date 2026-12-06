import test from "node:test";
import assert from "node:assert/strict";
import { decodeLog } from "../scripts/binder-stats.mjs";

const w = a => "0x" + a.replace("0x", "").padStart(64, "0");
test("decodes Bound", () => {
  const e = decodeLog({ transactionHash: "0xab", blockNumber: "0x10", logIndex: "0x2", data: "0x000000000000000000000000222222222222222222222222222222222222222200000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000008616c6963652e6169000000000000000000000000000000000000000000000000",
    topics: ["0x7ffaa0509e453d698b93dc7d4f17271413dc4b65fa150f403c60f0997d4a3ed4", w("0x1111111111111111111111111111111111111111"), w("0x7")] }, 1796524884, "0x1111111111111111111111111111111111111111");
  assert.equal(e.event, "Bound"); assert.equal(e.agent, "0x1111111111111111111111111111111111111111"); assert.equal(e.tokenId, "7");
  assert.equal(e.sbtOwner, "0x2222222222222222222222222222222222222222"); assert.equal(e.handle, "alice.ai"); assert.equal(e.blockNumber, 16);
});
test("decodes Unbound and SignerChanged", () => {
  const u = decodeLog({ transactionHash: "0xcd", blockNumber: "0x11", logIndex: "0x0", data: "0x",
    topics: ["0x40628b97e7665cd86e08bb9f2f9aeab2f8a15cf532c1d718c8cbfb97757028f8", w("0x1111111111111111111111111111111111111111"), w("0x7"), w("0x1111111111111111111111111111111111111111")] }, 1, "0x1111111111111111111111111111111111111111");
  assert.equal(u.event, "Unbound"); assert.equal(u.by, "0x1111111111111111111111111111111111111111");
  const s = decodeLog({ transactionHash: "0xef", blockNumber: "0x12", logIndex: "0x1", data: w("0x1"),
    topics: ["0xcff052fdce3d474bc1b38e65ea7e7edec54677ed09e18772fff4618c12e1f829", w("0x1111111111111111111111111111111111111111"), w("0x3333333333333333333333333333333333333333")] }, 1, "0x1111111111111111111111111111111111111111");
  assert.equal(s.event, "SignerChanged"); assert.equal(s.newEpoch, 1);
});

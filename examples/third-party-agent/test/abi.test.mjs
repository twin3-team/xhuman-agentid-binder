import test from "node:test";
import assert from "node:assert/strict";
import { SEL, TOPIC, decodeAddress, decodeString, decodeUint, encodeStringCall, encodeAddressCall } from "../src/abi.mjs";

test("selectors/topics are pinned (keccak256 of the Solidity signatures)", () => {
  assert.deepEqual(SEL, { balanceOf: "0x70a08231", handleOf: "0xc50a1514", ownerOfHandle: "0x1da94fb4", ownerOf: "0x6352211e",
    humanOf: "0xb64664c4", agentOf: "0x6cb75a1e", isVerifiedHuman: "0x0063fa27", bindingOf: "0x8cae3151", signer: "0x238ac933" });
  assert.equal(TOPIC.Bound, "0x7ffaa0509e453d698b93dc7d4f17271413dc4b65fa150f403c60f0997d4a3ed4");
  assert.equal(TOPIC.Unbound, "0x40628b97e7665cd86e08bb9f2f9aeab2f8a15cf532c1d718c8cbfb97757028f8");
});

test("string and address encoding", () => {
  const data = encodeStringCall(SEL.ownerOfHandle, "twin3");
  assert.equal(data.length, 10 + 64 * 3);
  assert.equal(data.slice(10, 74), "0".repeat(62) + "20");
  assert.equal(data.slice(74, 138), "0".repeat(63) + "5");
  assert.equal(encodeAddressCall(SEL.humanOf, "0xAbCdEf0000000000000000000000000000000001").toLowerCase(), "0xb64664c4" + "0".repeat(24) + "abcdef0000000000000000000000000000000001");
  assert.throws(() => encodeAddressCall(SEL.humanOf, "nope"));
});

test("decoders", () => {
  const ret = "0x" + "0".repeat(62) + "20" + "0".repeat(63) + "5" + Buffer.from("twin3").toString("hex").padEnd(64, "0");
  assert.equal(decodeString(ret), "twin3");
  assert.equal(decodeUint("0x" + "0".repeat(63) + "7"), 7n);
  assert.equal(decodeAddress("0x" + "0".repeat(24) + "ab".repeat(20)), "0x" + "ab".repeat(20));
  assert.throws(() => decodeUint("0x"));
});

// Minimal, dependency-free ABI helpers for the handful of read-only calls we need.
// Selectors are keccak256(signature)[0:4]; they are pinned by test/abi.test.mjs against known values.
export const SEL = Object.freeze({
  balanceOf: "0x70a08231",       // balanceOf(address)            registry
  handleOf: "0xc50a1514",        // handleOf(address)             registry
  ownerOfHandle: "0x1da94fb4",   // ownerOfHandle(string)         registry
  ownerOf: "0x6352211e",         // ownerOf(uint256)              Human SBT
  humanOf: "0xb64664c4",         // humanOf(address)              binder
  agentOf: "0x6cb75a1e",         // agentOf(uint256)              binder
  isVerifiedHuman: "0x0063fa27", // isVerifiedHuman(address)      binder
  bindingOf: "0x8cae3151",       // bindingOf(address)            binder
  signer: "0x238ac933"           // signer()                      binder
});

export const TOPIC = Object.freeze({
  Bound: "0x7ffaa0509e453d698b93dc7d4f17271413dc4b65fa150f403c60f0997d4a3ed4",
  Unbound: "0x40628b97e7665cd86e08bb9f2f9aeab2f8a15cf532c1d718c8cbfb97757028f8"
});

export const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const word = hex => hex.padStart(64, "0");
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

export const isAddress = v => typeof v === "string" && ADDRESS_RE.test(v);

export function encodeAddressCall(selector, address) {
  if (!isAddress(address)) throw new TypeError("invalid address");
  return selector + word(address.slice(2).toLowerCase());
}

export function encodeUintCall(selector, value) {
  return selector + word(BigInt(value).toString(16));
}

export function encodeStringCall(selector, text) {
  const data = Buffer.from(String(text), "utf8");
  const padded = data.toString("hex").padEnd(Math.ceil(data.length / 32) * 64, "0");
  return selector + word("20") + word(data.length.toString(16)) + padded;
}

function words(hex) {
  const body = String(hex).replace(/^0x/, "");
  if (!/^[0-9a-fA-F]*$/.test(body)) throw new Error("bad return data");
  return body;
}

export function decodeUint(hex, index = 0) {
  const body = words(hex);
  const chunk = body.slice(index * 64, index * 64 + 64);
  if (chunk.length !== 64) throw new Error("short return data");
  return BigInt("0x" + chunk);
}

export function decodeBool(hex) {
  return decodeUint(hex) !== 0n;
}

export function decodeAddress(hex, index = 0) {
  const body = words(hex);
  const chunk = body.slice(index * 64, index * 64 + 64);
  if (chunk.length !== 64) throw new Error("short return data");
  return "0x" + chunk.slice(24);
}

export function decodeString(hex) {
  const body = words(hex);
  const offset = Number(decodeUint(hex, 0)) * 2;
  const len = Number(BigInt("0x" + (body.slice(offset, offset + 64) || "0")));
  if (!Number.isSafeInteger(len) || len > 4096) throw new Error("bad string length");
  const data = body.slice(offset + 64, offset + 64 + len * 2);
  if (data.length !== len * 2) throw new Error("short return data");
  return Buffer.from(data, "hex").toString("utf8");
}

export const addrTopic = address => "0x" + word(address.slice(2).toLowerCase());
export const topicToAddress = topic => "0x" + String(topic).slice(-40);
export const sameAddress = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();

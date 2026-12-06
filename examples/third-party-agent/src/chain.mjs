// Independent on-chain reads: Agent ID registry + XHumanAgentBinder v1.1 view functions and events.
// Nothing here talks to xHuman. A third party needs only a BNB Chain RPC endpoint.
import {
  SEL, TOPIC, ZERO_ADDRESS, addrTopic, decodeAddress, decodeBool, decodeString, decodeUint,
  encodeAddressCall, encodeStringCall, encodeUintCall, sameAddress, topicToAddress
} from "./abi.mjs";
import { RpcRevert } from "./rpc.mjs";

export const HANDLE_RE = /^[a-z0-9-]{1,63}$/;
export const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

/** "Alice.ai" | "alice" | "0xabc…" -> { kind: "handle", handle } | { kind: "address", address } | null */
export function parseAgentRef(input) {
  const raw = String(input ?? "").trim();
  if (ADDRESS_RE.test(raw)) return { kind: "address", address: raw };
  const handle = raw.toLowerCase().replace(/\.ai$/, "");
  return HANDLE_RE.test(handle) ? { kind: "handle", handle } : null;
}

export function createChainReader({ rpc, binder, registry, humanSbt, deployBlock, logChunk = 40000 }) {
  // All reads of one verification are pinned to one block (set by read()) so they cannot contradict each other.
  let pin = "latest";
  const ethCall = async (to, data) => rpc.call("eth_call", [{ to, data }, pin]);
  // A reverting view is "no answer" (null), never a thrown failure; availability errors still propagate.
  const safe = async (fn) => {
    try { return await fn(); } catch (err) { if (err instanceof RpcRevert) return null; throw err; }
  };

  async function headBlock() {
    return Number(BigInt(await rpc.call("eth_blockNumber", [])));
  }

  async function resolveHandle(handle) {
    const out = await safe(async () => decodeAddress(await ethCall(registry, encodeStringCall(SEL.ownerOfHandle, handle))));
    return out && !sameAddress(out, ZERO_ADDRESS) ? out : null;
  }

  async function agentIdOf(address) {
    const balance = await safe(async () => decodeUint(await ethCall(registry, encodeAddressCall(SEL.balanceOf, address))));
    const handle = await safe(async () => decodeString(await ethCall(registry, encodeAddressCall(SEL.handleOf, address))));
    return { holds: balance !== null && balance > 0n, handle: handle || null };
  }

  // Public RPCs cap eth_getLogs ranges (and the cap differs per endpoint/query). Work through an explicit queue of
  // [from, to] intervals; when an endpoint rejects an interval as too large, split exactly that interval into smaller
  // ones (coverage is never skipped). Intervals run a few at a time.
  async function getLogsChunked(topics, from, to) {
    const queue = [];
    for (let start = from; start <= to; start += logChunk) queue.push([start, Math.min(start + logChunk - 1, to)]);
    const logs = [];
    const query = ([a, b]) => rpc.call("eth_getLogs", [{ address: binder, topics, fromBlock: "0x" + a.toString(16), toBlock: "0x" + b.toString(16) }]);
    while (queue.length) {
      const batch = queue.splice(0, 4);
      const results = await Promise.all(batch.map(async (interval) => {
        try { return { logs: await query(interval) }; }
        catch (err) {
          const size = interval[1] - interval[0] + 1;
          const m = /range[^0-9]*(\d+)/i.exec(err.message) ?? /(\d+)[^0-9]*block range/i.exec(err.message);
          if (!m || size <= 1000) throw err;
          const reported = Number(m[1]);
          const next = reported >= 1000 && reported < size ? reported : Math.floor(size / 2);
          if (next >= size) throw err;
          return { split: interval, next };
        }
      }));
      const retry = [];
      for (const r of results) {
        if (r.logs) { logs.push(...r.logs); continue; }
        for (let start = r.split[0]; start <= r.split[1]; start += r.next) retry.push([start, Math.min(start + r.next - 1, r.split[1])]);
      }
      queue.unshift(...retry);
    }
    return logs;
  }

  /** Latest Bound / Unbound event for this agent, to tell "never bound" from "was bound, then ended". */
  async function history(agent, head) {
    const topic = addrTopic(agent);
    const [bound, unbound] = await Promise.all([
      getLogsChunked([TOPIC.Bound, topic], deployBlock, head),
      getLogsChunked([TOPIC.Unbound, topic], deployBlock, head)
    ]);
    const order = (a, b) => (Number(BigInt(a.blockNumber)) - Number(BigInt(b.blockNumber))) || (Number(BigInt(a.logIndex)) - Number(BigInt(b.logIndex)));
    const lastBound = [...bound].sort(order).at(-1) ?? null;
    const lastUnbound = [...unbound].sort(order).at(-1) ?? null;
    const evt = log => log && { blockNumber: Number(BigInt(log.blockNumber)), transactionHash: log.transactionHash };
    return {
      bindCount: bound.length,
      unbindCount: unbound.length,
      lastBound: evt(lastBound),
      lastUnbound: lastUnbound && { ...evt(lastUnbound), by: topicToAddress(lastUnbound.topics[3]) },
      endedAfterLastBind: !!lastUnbound && (!lastBound || order(lastUnbound, lastBound) > 0)
    };
  }

  /**
   * Read everything the binder + registry say about one agent.
   * Throws RpcUnavailable if chain data cannot be read (caller must fail closed).
   */
  async function read(ref, { withHistory = true } = {}) {
    // Pin to head-1: lagging load-balanced nodes may not have the very latest block yet.
    const head = Math.max(deployBlock, (await headBlock()) - 1);
    pin = "0x" + head.toString(16);
    let address;
    let handle = null;
    if (ref.kind === "handle") {
      address = await resolveHandle(ref.handle);
      handle = ref.handle;
      if (!address) return { head, found: false, handle, address: null };
    } else {
      address = ref.address;
    }
    const id = await agentIdOf(address);
    if (ref.kind === "address") handle = id.handle && HANDLE_RE.test(id.handle.toLowerCase()) ? id.handle.toLowerCase() : null;

    const tokenRaw = await safe(async () => decodeUint(await ethCall(binder, encodeAddressCall(SEL.humanOf, address))));
    const verifiedRaw = await safe(async () => decodeBool(await ethCall(binder, encodeAddressCall(SEL.isVerifiedHuman, address))));
    if (tokenRaw === null || verifiedRaw === null) throw new Error("binder view reverted unexpectedly (wrong contract address?)");
    const bound = tokenRaw !== 0n;

    const detail = { agentIdHeld: id.holds, handleMatches: true, reverseMatches: null, sbtHolderMatches: null, boundAt: null };
    if (ref.kind === "handle" && id.handle && id.handle.toLowerCase() !== ref.handle) detail.handleMatches = false;
    if (bound) {
      const reverse = await safe(async () => decodeAddress(await ethCall(binder, encodeUintCall(SEL.agentOf, tokenRaw))));
      detail.reverseMatches = !!reverse && sameAddress(reverse, address);
      const binding = await safe(async () => await ethCall(binder, encodeAddressCall(SEL.bindingOf, address)));
      if (binding) {
        const sbtOwner = decodeAddress(binding, 1);
        detail.boundAt = Number(decodeUint(binding, 2));
        const sbt = await safe(async () => decodeAddress(await ethCall(humanSbt, encodeUintCall(SEL.ownerOf, tokenRaw))));
        detail.sbtHolderMatches = !!sbt && sameAddress(sbt, sbtOwner);
      }
    }

    let hist = null;
    let historyError = null;
    if (withHistory) {
      try { hist = await history(address, head); } catch (err) { historyError = err.message; }
    }
    return { head, found: true, address, handle, bound, verified: verifiedRaw, detail, history: hist, historyError };
  }

  return { read, headBlock, resolveHandle };
}

// Tiny JSON-RPC client with endpoint fallback. A contract revert is a normal answer (RpcRevert),
// anything else (network, timeout, rate limit, malformed reply) counts as "service unavailable".
export class RpcRevert extends Error {
  constructor(message) { super(message); this.name = "RpcRevert"; }
}
export class RpcUnavailable extends Error {
  constructor(message, causes = []) { super(message); this.name = "RpcUnavailable"; this.causes = causes; }
}

const isRevert = err => err && (err.code === 3 || /revert|execution reverted|invalid opcode/i.test(String(err.message)));

export function createRpc({ urls, fetchImpl = globalThis.fetch, timeoutMs = 8000 }) {
  if (!urls?.length) throw new TypeError("at least one RPC url is required");
  let id = 0;
  async function callOne(url, method, params) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs);
    try {
      const res = await fetchImpl(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
        signal: ctl.signal
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = await res.json();
      if (body?.error) {
        if (isRevert(body.error) && method === "eth_call") throw new RpcRevert(body.error.message);
        throw new Error(`RPC error ${body.error.code}: ${body.error.message}`);
      }
      if (body?.result === undefined) throw new Error("malformed JSON-RPC reply");
      return body.result;
    } finally {
      clearTimeout(timer);
    }
  }
  async function call(method, params) {
    const causes = [];
    for (const url of urls) {
      try { return await callOne(url, method, params); }
      catch (err) {
        if (err instanceof RpcRevert) throw err;
        causes.push(`${new URL(url).host}: ${err.name === "AbortError" ? "timeout" : err.message}`);
      }
    }
    throw new RpcUnavailable(`all RPC endpoints failed (${causes.join("; ")})`, causes);
  }
  return { call, urls };
}

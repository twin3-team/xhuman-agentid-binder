# Third-party agent example — verify "is a verified human behind this Agent ID?"

A small, dependency-free (Node ≥ 22, no `npm install`, **no secrets**) reference implementation of what a *third-party*
AI agent or dApp does before trusting another agent that presents a Binance Agent ID (`name.ai`):

1. **Resolve** the Agent ID (name → wallet via the Agent ID registry, or wallet → name).
2. **Fetch** xHuman's public card JSON (`https://xhuman.id/agent/<name>.ai.json`, type `xhuman.agent-binding`).
3. **Re-verify independently on BNB Chain** (all reads pinned to one block) with read-only calls to `XHumanAgentBinder` v1.1
   (`humanOf`, `isVerifiedHuman`, `agentOf`, `bindingOf`, SBT `ownerOf`, `Bound`/`Unbound` events) and the registry (`ownerOfHandle`, `handleOf`, `balanceOf`).
4. **Return a structured trust verdict.** The chain is authoritative; xHuman's JSON is only a cross-check.
5. *(Access control)* a tiny mock service that serves protected data **only** when the verdict is valid.

```
            ┌──────────────┐  public JSON (hint)   ┌────────────────────┐
 agent ───► │ verifyAgent()│ ────────────────────► │ xhuman.id/agent/…  │
 (name.ai)  │              │                       └────────────────────┘
            │              │  eth_call / eth_getLogs (authority, read-only)
            │              │ ────────────────────► BNB Chain: Agent ID registry + XHumanAgentBinder v1.1
            └──────┬───────┘
                   ▼ verdict {valid, status, trust, reasons, checks[]}
            gate.mjs  → 200 granted / 403 denied / 503 fail-closed
```

## Run it

```sh
cd examples/third-party-agent
npm test                                   # 44 unit tests, mocked RPC + HTTP, no network
node src/cli.mjs verify twin3.ai           # LIVE, read-only against BNB Chain mainnet (+ xHuman JSON)
node src/cli.mjs verify 0xWALLET --json    # machine-readable verdict
node src/cli.mjs gate twin3.ai             # one-shot access decision; exit 0 granted / 1 denied / 2 unavailable
node src/cli.mjs serve --port 8787         # mock gated service: curl -H 'X-Agent-Id: twin3.ai' localhost:8787/premium-data
node scripts/demo.mjs --pace=500           # scripted demo: LIVE part + clearly labelled SIMULATED part
```

Options: `--rpc URL[,URL…]` (default: publicnode + Binance dataseed, with fallback), `--xhuman-url`, `--no-xhuman`
(chain only), `--no-history` (skip event scan), `--require-xhuman` (gate refuses chain-only verdicts).

## Verdict

```jsonc
{
  "schema": "xhuman.third-party-verdict/1",
  "input": "alice.ai",
  "valid": true,                 // true  <=>  status === "verified"
  "status": "verified",          // verified | not_bound | revoked | stale | agent_id_not_found | mismatch | unavailable | invalid_input
  "chainStatus": "verified",     // what the chain alone says (differs from status only for "mismatch")
  "trust": "full",               // full = chain + xHuman JSON agree · chain_only = xHuman unreachable · none = not valid
  "agent": { "handle": "alice", "name": "alice.ai", "address": "0x…" },
  "reasons": ["Chain says: Binding is live: …"],
  "checks": [{ "id": "binder_live_verification", "ok": true, "detail": "binder.isVerifiedHuman(agent) = true" }],
  "chain": { "chainId": 56, "binder": "0x041E…7fb0", "registry": "0x60B9…022F", "blockNumber": 137776331 },
  "xhuman": { "consulted": true, "available": true, "state": "verified", "url": "https://xhuman.id/agent/alice.ai.json" },
  "checkedAt": "2026-12-07T00:00:00.000Z"
}
```

The verdict deliberately omits the Human SBT token id and SBT owner address.

### Cases handled

| Case | `status` | `valid` | Notes |
|---|---|---|---|
| Live binding, chain and xHuman JSON agree | `verified` | ✅ | `trust: full` |
| Live binding, xHuman down / non-conforming response / timeout | `verified` | ✅ | `trust: chain_only` — falls back to chain reads |
| Agent ID exists, never bound | `not_bound` | ❌ | |
| Was bound, then `unbind` / `unbindByHuman` / `revoke` | `revoked` | ❌ | needs `Unbound` event history (otherwise reported as `not_bound`, with the history check marked unavailable) |
| A binding existed but no longer counts: signer rotated (v1.1 epoch void — `humanOf` reads 0 but a `Bound` event exists), Agent ID transferred away, SBT moved/burned | `stale` | ❌ | signer rotation needs event history to be told apart from `not_bound` |
| Contradictory chain reads (e.g. `isVerifiedHuman` true but SBT-owner/registry checks disagree) | `unavailable` | ❌ | fail closed; retry |
| Name not registered / wallet holds no Agent ID | `agent_id_not_found` | ❌ | |
| xHuman JSON contradicts the chain (state, address, binder, chain id, bind block) | `mismatch` | ❌ | fails closed; chain wins. xHuman caches cards ~30 s, so retry once right after a bind/unbind |
| BNB Chain RPC unreachable | `unavailable` | ❌ | fails closed — xHuman JSON alone is **never** trusted |

## Access-control demo (`src/gate.mjs`)

`createGate()` wraps the verifier: `GET /premium-data` returns **200** only for a valid verdict, **403** for any invalid one,
and **503** when verification is unavailable (or when `--require-xhuman` is set and only chain data is available).
`decide(verdict, policy)` is a pure function so the policy is easy to audit and test.

## Evidence honesty

* `node src/cli.mjs verify …` and Part 1 of `scripts/demo.mjs` read **real BNB Chain mainnet** data.
* `sim/` is an in-memory fake of the registry, the binder and xHuman's JSON. It powers the unit tests and the
  **SIMULATED** part of the demo (bound / revoked / stale / mismatch / outage paths). It is **not** production data,
  and the demo labels every simulated line as such.
* Run it live on any Agent ID that has really bound to see the `verified` path against mainnet.

## Layout

```
src/abi.mjs      selectors, ABI encode/decode (pinned by test/abi.test.mjs)
src/rpc.mjs      JSON-RPC with endpoint fallback; revert ≠ outage
src/chain.mjs    registry + binder reads, adaptive chunked event scan
src/xhuman.mjs   card JSON client + JSON-vs-chain comparison
src/verify.mjs   verifyAgent() → verdict
src/gate.mjs     decide() + mock gated HTTP service
src/cli.mjs      verify | gate | serve
sim/             SIMULATION ONLY: mock world + scenarios
test/            node:test suites (mocked RPC/HTTP)
scripts/demo.mjs scripted, recordable demo
```

## Known limitations

* The gate authenticates a *claimed* Agent ID. A production service must also make the caller prove control of the Agent
  ID wallet (e.g. an EIP-191 signature over a server-issued nonce) — otherwise anyone can claim someone else's name.
* `isVerifiedHuman` means "linked, with the SBT holder's consent, to a Human SBT issued by xHuman's humanity
  verification" and relies on xHuman's attestation signer (see the repo README, *Security model*). It is a live view, not a guarantee of future status.
* Without event history (RPC refuses `eth_getLogs`), "revoked" and "voided by signer rotation" cannot be told apart from "never bound"; the verdict is still invalid.
* Addresses are echoed as returned by the node (lower-case), not EIP-55 checksummed.

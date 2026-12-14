# xhuman-agentid-binder

**Binance Agent ID (`name.ai`) ⇄ xHuman verified human, on BNB Chain.**

An Agent ID tells you *which wallet* is an agent. It does not tell you *whether a verified human stands behind it*.
`XHumanAgentBinder` links one Agent ID wallet to one [xHuman.ID](https://xhuman.id) / Twin3 Human SBT, so any
dApp can ask a single question on-chain:

```solidity
IXHumanAgentBinder(binder).isVerifiedHuman(agentWallet); // true = Agent ID holder backed by a verified human
```

**Live product:** <https://xhuman.id/agent-binder> · **Contract:** [`0x041EE457…7fb0`](https://bscscan.com/address/0x041EE45770F954419cd1040598ebb64A0a777fb0#code) (BNB Chain, verified) · **License:** MIT

Contents: [Product overview](#product-overview) · [System architecture](#system-architecture) · [Binance Agent ID integration](#binance-agent-id-integration) · [Verified smart contract](#verified-smart-contract) · [Contract addresses](#contracts-bnb-chain-mainnet-chain-56) · [Deployment transaction](#deployment-transaction) · [Security model](#security-model) · [Owner & signer permissions](#owner--privileged-roles) · [Revocation mechanism](#revocation-mechanism) · [Test results](#test-results) · [API / JSON schema](#api--json-schema) · [Third-party agent example](#third-party-agent-integration-example) · [Live product](#live-product) · [Draft reference: BusinessNetworkRegistry](#draft-reference-businessnetworkregistry) · [Known limitations](#known-limitations) · [License](#license)

## Product overview

1. The wallet holds a Binance Agent ID (`balanceOf > 0` on the SPACE ID registry).
2. The xHuman backend signer produces an EIP-712 `Bind(agent, tokenId, sbtOwner, nonce, deadline)` attestation after
   the human confirms consent in xHuman.
3. The **agent wallet itself** calls `bind(tokenId, deadline, signature)` – proving it controls the Agent ID.
4. The binding is one-to-one (one agent ↔ one SBT token). Any side can end it: the agent via `unbind()`, the human
   (current SBT holder) via `unbindByHuman(agent)`, or the signer via `revoke(agent)`. The human and signer paths also
   invalidate any unused attestation for that agent.
5. Every binding records the `signerEpoch` it was attested under. Rotating the signer (`setSigner`) advances the epoch,
   so every binding made under the old signer stops counting at once (`isVerifiedHuman` → false) and its slots can be
   re-bound with a fresh attestation.

`isVerifiedHuman` is a live check (returns false instead of reverting when the registry or SBT revert) and returns `false` if the Agent ID is gone, the SBT was burned, or the
SBT holder changed since binding.

## System architecture

```
 xHuman user ──log in──► xHuman.ID backend ──EIP-712 Bind attestation (signer key, 10-min TTL)──┐
 (Human SBT holder)        (custodial wallet,                                                   │
                            no wallet signature needed)                                         ▼
 Binance Agent ID wallet ───────────── bind(tokenId, deadline, signature) ──────────► XHumanAgentBinder v1.1
 (name.ai holder)                                                                      │  (BNB Chain, non-upgradeable)
                                                                                       │ reads (view only)
                                          Agent ID registry  ◄── balanceOf / handleOf ─┤
                                          Human SBT          ◄── ownerOf ──────────────┘
 any dApp / agent ── isVerifiedHuman(agent) ──► live yes/no (never reverts); humanOf / agentOf = lookups only
 any web client  ── https://xhuman.id/agent/<name>.ai[.json] ─────► public "verified human" card (derived from the chain)
```

* **On-chain:** `XHumanAgentBinder` (`src/XHumanAgentBinder.sol`). Holds no funds, no upgrade path, immutable registry/SBT addresses. (Note: `src/BusinessNetworkRegistry.sol` in this repo is a separate, undeployed draft reference contract; see [Draft reference: BusinessNetworkRegistry](#draft-reference-businessnetworkregistry).)
* **Off-chain (xHuman.ID):** signs the consent attestation after the human logs in; serves the web page `/agent-binder` and the public card + JSON twin. The card is a read-only projection of chain state; consumers that need current authorization must read the contract.
* **Consumers:** any contract or agent calls the views directly; see the [third-party example](#third-party-agent-integration-example).

## Binance Agent ID integration

* **Gate:** `bind()` requires `balanceOf(msg.sender) > 0` on the Binance Agent ID registry (SPACE ID `AI` collection `0x60B9…022F`), so only Agent ID holders can bind and the bind transaction is sent by the Agent ID wallet itself.
* **Name:** the Agent ID handle (`handleOf`, e.g. `alice` for `alice.ai`) is emitted in the `Bound` event and exposed by `agentHandle(agent)`.
* **Live link:** `isVerifiedHuman` re-reads the registry on every call: it turns `false` when the Agent ID leaves the wallet.
* **Name resolution for consumers:** the registry's `ownerOfHandle(name)` resolves `name.ai` → wallet; the [third-party example](examples/third-party-agent) uses it together with the binder views.

## Verified smart contract

`XHumanAgentBinder` v1.1 is source-verified on [BscScan](https://bscscan.com/address/0x041EE45770F954419cd1040598ebb64A0a777fb0#code) and on [Sourcify](https://repo.sourcify.dev/56/0x041EE45770F954419cd1040598ebb64A0a777fb0) (exact match). Solidity 0.8.26, OpenZeppelin `EIP712` + `Ownable2Step`; build settings are in [`foundry.toml`](foundry.toml). EIP-712 domain: name `XHumanAgentBinder`, version `1`, chain id 56, verifying contract = the binder address.

## Deployment transaction

[`0xeb11df8af876b0100e0c62cd4a45a208ccb9ac6f2ad944ba57d0b0ad210707ea`](https://bscscan.com/tx/0xeb11df8af876b0100e0c62cd4a45a208ccb9ac6f2ad944ba57d0b0ad210707ea) — block 137684681, BNB Chain mainnet, creating `0x041EE45770F954419cd1040598ebb64A0a777fb0` (v1.1). v1.0 (`0xa481…3a12`) is deprecated and was never used.

## Contracts (BNB Chain mainnet, chain 56)

| Name | Address |
|---|---|
| Binance Agent ID registry (SPACE ID, ERC-721 `AI`) | `0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F` |
| xHuman / Twin3 Human SBT (soulbound ERC-721) | `0xE3ec133e29adDfbBA26a412c38ed5De37195156f` |
| **XHumanAgentBinder v1.1** (live) | [`0x041EE45770F954419cd1040598ebb64A0a777fb0`](https://bscscan.com/address/0x041EE45770F954419cd1040598ebb64A0a777fb0#code) — deploy tx `0xeb11df8af876b0100e0c62cd4a45a208ccb9ac6f2ad944ba57d0b0ad210707ea` (block 137684681); verified on BscScan and [Sourcify](https://repo.sourcify.dev/56/0x041EE45770F954419cd1040598ebb64A0a777fb0) |
| XHumanAgentBinder v1.0 | `0xa48156a1d15eda478d692d428fe2b92cf3531a12` — **deprecated, never used** (0 bindings); superseded by v1.1 |

## Interface

| Function | Purpose |
|---|---|
| `bind(tokenId, deadline, signature)` | Agent wallet binds itself to an SBT |
| `unbind()` / `unbindByHuman(agent)` / `revoke(agent)` | Agent / SBT holder / signer ends a binding |
| `signerEpoch() → uint64` | Current signer epoch (bindings from older epochs are void) |
| `isVerifiedHuman(agent) → bool` | Access-control check for other dApps |
| `humanOf(agent) → tokenId` | Bound SBT id (0 = none) |
| `agentOf(tokenId) → agent` | Reverse lookup |
| `agentHandle(agent) → string` | `alice` for `alice.ai` |
| `bindDigest(...)` | EIP-712 digest the signer signs |

Trust model: non-upgradeable; `owner` (2-step, cannot be renounced) can only rotate the attestation `signer`. The signer
can attest bindings and revoke them; it cannot bind on behalf of a wallet (the agent must send the tx) nor move funds (the
contract holds none). See [Owner & privileged roles](#owner--privileged-roles).

## Owner & privileged roles

Read from chain; all contracts are source-verified on BscScan. The binder is non-upgradeable and holds no funds.

| Role | Address | Can | Cannot |
|---|---|---|---|
| `owner` (Ownable2Step) | `0x81714A558A9a53643e9D30154F0B54C61cb50123` | `setSigner(newSigner)` (also advances `signerEpoch`, voiding all existing bindings); `transferOwnership` (new owner must `acceptOwnership`) | Renounce ownership (reverts `RenounceDisabled`); bind/unbind anyone; upgrade; change the Agent ID registry or Human SBT addresses (immutable); move funds |
| `signer` | `0xe1580B21b5094A79be07ABf7d959C7DB8C679E0A` (xHuman backend attestation key) | Sign EIP-712 `Bind` attestations (10-minute TTL) only after the SBT holder signs in to xHuman and confirms; `revoke(agent)` | Bind by itself (the Agent ID wallet must send `bind()`); unbind after it has been rotated out |
| Human SBT holder | holder of the bound token | `unbindByHuman(agent)` at any time | Bind without the agent wallet's own transaction |
| Agent ID wallet | any Binance Agent ID holder | `bind()` with a valid attestation; `unbind()` | Bind without an attestation; bind a second SBT |

Read-only dependencies: Binance Agent ID `HandleRegistry` `0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F` (`balanceOf`,
`handleOf`) and the xHuman Human SBT `0xE3ec133e29adDfbBA26a412c38ed5De37195156f` (`ownerOf`). The binder never
enumerates or looks up other users' wallets; `agentHandle(address)` only passes through the public registry for the
address it is given.

Upstream trust: Human SBTs are soulbound (ERC-5192) and issued by xHuman's humanity verification through its cosigner
`0x8549D77A86848B3aD152C564bB5C6DD6B3eB2345`; the Human SBT proxy owner is `0x81714A558A9a53643e9D30154F0B54C61cb50123`.
`isVerifiedHuman(agent) == true` therefore means "this Agent ID wallet was linked, with the SBT holder's consent, to a
Human SBT issued by xHuman's humanity verification".

## Reproduce the on-chain evidence

All read-only; no keys, no writes.

```bash
# 1. Live contract == this repo (creation bytecode + constructor args == deploy tx input; runtime code with immutables masked)
git worktree add ../binder-v1.1 213695c && (cd ../binder-v1.1 && git submodule update --init --recursive && "$OLDPWD"/scripts/verify-bytecode.sh)

# 2. Hackathon interaction statistics (Submission Period 2026-11-18 08:00 UTC – 2026-12-09 08:00 UTC)
node scripts/binder-stats.mjs --crosscheck --out binder-stats.json     # Node >= 18, zero dependencies
node --test test/binder-stats.test.mjs                                 # decoder self-test
```

The script prints aggregate counts plus, at runtime, the interacting Agent ID addresses needed to check the
30-address Innovation Award threshold. An address counts once, only if it sent a successful bind/unbind transaction
itself (msg.sender of `bind()`; the contract already enforces `balanceOf > 0` there) and holds an Agent ID; deployer and every past or present owner/signer
are excluded. State reads are pinned to one evaluation block. **Do not commit `binder-stats.json` or any other file that lists those addresses or binding records** — the public repo keeps the script and method only; regenerate from chain when needed.

```bash
# 3. Human SBT issuance (total minted, currently valid, unique holders) — aggregates only, no address list
python3 evidence/human-sbt/snapshot_human_sbt.py --out evidence/human-sbt/snapshot.json
```

See [`evidence/human-sbt/METHOD.md`](evidence/human-sbt/METHOD.md) and [`evidence/human-sbt/snapshot.json`](evidence/human-sbt/snapshot.json).
The script reads the live Human SBT proxy, enumerates `ownerOf` via Multicall3, and scans `Transfer` logs from the
proxy-creation block. It reports SBT counts, unique holder addresses, and a SHA-256 commitment over the holder set.
It does **not** claim a unique-person or unique-verified-human count.

## Develop

```sh
forge install
forge test                                   # unit tests
BSC_RPC_URL=https://bsc-rpc.publicnode.com forge test   # + fork tests against BSC mainnet
forge coverage --no-match-coverage "test|lib"
```

## Deploy & verify

```sh
SIGNER=0x.. OWNER=0x.. forge script script/Deploy.s.sol --rpc-url bsc --account <keystore> --broadcast
ETHERSCAN_API_KEY=.. ./scripts/verify.sh 56 <binder> 0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F 0xE3ec133e29adDfbBA26a412c38ed5De37195156f <signer> <owner>
```

On chain 97 the script deploys `TestnetAgentIdRegistry` (a stand-in; the real registry is mainnet only).

## Security model

* **Non-upgradeable, no funds.** No proxy, no payable functions, no token logic; registry and Human SBT addresses are immutable.
* **Agent-side proof of control.** The Agent ID wallet itself must send `bind()`; the xHuman signer alone can never bind anyone.
* **Human consent.** The attestation is issued only after the Human SBT holder logs in to xHuman and confirms.
* **EIP-712 attestation** `Bind(agent, tokenId, sbtOwner, nonce, deadline)` bound to chain id + contract (no cross-chain / cross-contract replay), per-agent monotonically increasing `nonce` (no replay), `deadline` (10-minute TTL in the xHuman backend), and the SBT owner at bind time (detects burn / holder change; assumes Human SBT token ids are never re-issued, see [Known limitations](#known-limitations)).
* **Live verification.** `isVerifiedHuman` is a `view` (the authorization check — `humanOf`/`agentOf` are only lookups of the current-epoch binding record and do not re-check the Agent ID or SBT holder) that returns `false` (instead of reverting) if the Agent ID is gone, the SBT was burned or changed holder, or the signer epoch moved on.
* **Signer compromise containment.** `setSigner` advances `signerEpoch`, retiring every binding made under the old signer at once.
* **Owner cannot renounce** (`RenounceDisabled`) and can only rotate the signer (immediate, owner-only); ownership transfer itself is 2-step (`Ownable2Step`).
* **Privacy.** On-chain data is public by nature: the `Bound` event links an Agent ID wallet to an SBT token id and the SBT holder's address. xHuman's public card/JSON does not reveal the human's identity, token number or custodial wallet, and offers no name→wallet resolver for unbound agents. Trust assumption: xHuman's attestation signer decides who may be bound; see [Known limitations](#known-limitations).
* Reported issues: open a GitHub issue or contact the xHuman.ID team via <https://xhuman.id>.

## Revocation mechanism

| Who | Call | Effect |
|---|---|---|
| Agent wallet | `unbind()` | Removes its own binding |
| Human SBT holder | `unbindByHuman(agent)` | Withdraws consent; also advances the agent's `nonce`, voiding any unused attestation |
| xHuman signer | `revoke(agent)` | Ends the binding (if any) and voids outstanding attestations; safe to call while unbound |
| Owner | `setSigner(newSigner)` | Advances `signerEpoch`: **every** binding from the old signer reads as unbound immediately (`isVerifiedHuman` → `false`) and can be re-bound with a fresh attestation |

Explicit removals (`unbind`, `unbindByHuman`, `revoke`) emit `Unbound(agent, tokenId, by)`; `unbindByHuman`/`revoke` also emit `NonceInvalidated` (a successful `bind` increments the nonce silently). Signer rotation emits `SignerChanged` and voids bindings without per-binding events. A binding also stops counting without any transaction when the Agent ID leaves the wallet or the SBT changes holder or is burned (`isVerifiedHuman` → `false`). Never rotate back to a retired signer key.

## Test results

Last run 2026-12-06 (Asia/Taipei) on commit `b342079` plus the example PRs:

| Suite | Result |
|---|---|
| `forge test` — `test/XHumanAgentBinder.t.sol` | **60 passed**, 0 failed |
| `forge test --match-contract ForkTest` (BSC mainnet fork, read-only, real registry + real Human SBT) | **5 passed**, 0 failed |
| `forge coverage` — `src/XHumanAgentBinder.sol` | 100% lines (87/87), 100% statements (116/116), 100% branches (30/30), 100% functions (17/17) |
| `examples/third-party-agent` — `npm test` (mocked RPC/HTTP) | **44 passed**, 0 failed |

CI (`.github/workflows/ci.yml`) runs the build, the Solidity unit tests, the fork tests and the example's tests on every push; coverage is measured locally with `forge coverage --no-match-coverage "test|lib|script"`.

## API / JSON schema

**On-chain (binder v1.1):** the [Interface](#interface) table above, plus events
`Bound(address indexed agent, uint256 indexed tokenId, address sbtOwner, string handle)`,
`Unbound(address indexed agent, uint256 indexed tokenId, address indexed by)`,
`NonceInvalidated(address indexed agent, uint256 newNonce)`,
`SignerChanged(address indexed oldSigner, address indexed newSigner, uint64 newEpoch)`;
and `bindingOf(agent) → (tokenId, sbtOwner, boundAt)`.

**xHuman public card JSON** (read-only, CORS `*`, ~30 s cache; a cached observation, not a guarantee; example values below are illustrative):

```
GET https://xhuman.id/agent/<name>.ai.json      GET https://xhuman.id/agent/<0xaddress>.json
```

```jsonc
{
  "ok": true,
  "type": "xhuman.agent-binding",
  "state": "verified",               // verified | unbound | not_verified (binding no longer counts) | not_found (HTTP 404)
  "verifiedHuman": true,
  "issuer": "xHuman ID",
  "agent": { "address": "0x…", "handle": "alice", "name": "alice.ai" },   // address only for verified bindings, or when queried by address
  "binding": { "since": "2026-12-07T01:02:03.000Z", "blockNumber": 137800000, "transactionHash": "0x…", "transactionUrl": "https://bscscan.com/tx/0x…" },  // null unless verified; fields may be null if enrichment is unavailable
  "contract": { "address": "0x041EE45770F954419cd1040598ebb64A0a777fb0", "url": "https://bscscan.com/address/0x041E…7fb0#code", "chainId": 56, "chain": "BNB Chain" },
  "cardUrl": "https://xhuman.id/agent/alice.ai",
  "updatedAt": "2026-12-07T01:02:30.000Z"
}
```

Errors: `404 {"ok":false,"type":"xhuman.agent-binding","state":"not_found"}`, `429 {"ok":false,"error":"rate_limited"}`, `503 {"ok":false,"error":"card_unavailable"}`. The JSON never contains the Human ID, token number, SBT owner, custodial wallet or e-mail. Consumers that need current authorization must call the contract views themselves.

## Third-party agent integration example

[`examples/third-party-agent/`](examples/third-party-agent) — dependency-free Node reference: given an Agent ID (name or address) it fetches the xHuman JSON, independently verifies the binding on-chain through the binder views and the Agent ID registry, and returns a structured trust verdict (`verified | not_bound | revoked | stale | agent_id_not_found | mismatch | unavailable`). If xHuman is down it falls back to chain-only; if the chain is unreadable it fails closed. Includes a mock gated service for access control.

```sh
cd examples/third-party-agent && npm test && node src/cli.mjs verify twin3.ai   # live, read-only
```

## Live product

<https://xhuman.id/agent-binder> — the Binance Agent ID × xHuman ID page: log in to xHuman → connect the wallet that holds the Agent ID → bind (the Agent ID wallet sends the transaction) → unbind. Each bound agent gets a public card at `https://xhuman.id/agent/<name>.ai`.

## Draft reference: BusinessNetworkRegistry

> **Status: Undeployed Draft Reference (`src/BusinessNetworkRegistry.sol`)** — Separate from the live `XHumanAgentBinder` v1.1 contract above. Not deployed, not audited, and not included in `script/Deploy.s.sol`; do not deploy as-is.

`BusinessNetworkRegistry` is a minimal, non-upgradeable (`Ownable2Step`, `renounceOwnership()` disabled) opt-in registry reference for `Human` / `Enterprise` memberships identified by an opaque, randomly allocated `bytes32 id` (no PII, no token/payment logic).

### Key differences from `XHumanAgentBinder`

* **Constructor argument order:** `BusinessNetworkRegistry(address initialOwner, address initialIssuer)` takes `owner` first (unlike `XHumanAgentBinder`, where `owner` is last).
* **Issuer rotation (`setIssuer`) semantics:** Advancing `issuerEpoch` invalidates **only unaccepted offers**. Already-accepted records remain active until `validUntil`, controller `revoke`, or new-issuer `suspend` (unlike `XHumanAgentBinder.setSigner`, which voids all existing bindings at once).
* **TOCTOU-bound acceptance:** Controllers must pass the exact terms they inspected: `acceptEnrollment(bytes32 id, Kind expectedKind, uint64 expectedValidUntil, uint64 expectedEpoch)`. If the issuer replaced the offer or rotated `issuerEpoch`, acceptance reverts.
* **Suspension vs. final revocation:**
  * `suspend(bytes32 id)` (issuer-only): non-final deactivation of an active record; also clears any pending offer for `id`. Reinstatement requires a fresh `offerEnrollment` and controller `acceptEnrollment`.
  * `revoke(bytes32 id)` (controller-only): **final** revocation; clears any pending offer and permanently prevents re-offering that `id`.

### Reference interface

| Function | Caller | Purpose |
|---|---|---|
| `setIssuer(address next)` | `owner` | Rotates `issuer`, increments `issuerEpoch`, invalidates unaccepted offers |
| `offerEnrollment(bytes32 id, address controller, Kind kind, uint64 validUntil)` | `issuer` | Creates/overwrites an offer (`validUntil` must be `> block.timestamp` and `<= block.timestamp + 365 days`; live unsuspended records can only be offered a strict `validUntil` extension) |
| `acceptEnrollment(bytes32 id, Kind expectedKind, uint64 expectedValidUntil, uint64 expectedEpoch)` | `controller` | Accepts exact inspected offer; active unsuspended records can only extend `validUntil` |
| `isActive(bytes32 id) → bool` | any (`view`) | `true` iff registered, not `revoked`, not `suspended`, and `validUntil > block.timestamp` |
| `suspend(bytes32 id)` | `issuer` | Non-final suspension of a non-revoked, non-suspended record |
| `revoke(bytes32 id)` | `controller` | Final, irreversible revocation |

### Reference observability script

[`scripts/bnp-registry-stats.mjs`](scripts/bnp-registry-stats.mjs) is a zero-dependency (Node >= 18), read-only event-replay and observability script for `BusinessNetworkRegistry`. It scans contract logs (`eth_getLogs` + `eth_call` at the target block) and outputs a `bnp-registry-stats/v1` JSON report with active `Human` / `Enterprise` counts, expired/suspended/revoked counts, pending acceptable offers, and silently invalidated offers.

```bash
node scripts/bnp-registry-stats.mjs --contract <0x40-hex> [--rpc URL] [--from-block N] [--to-block latest|N] [--initial-issuer 0x40-hex] [--now SEC] [--out FILE]
node --test test/bnp-registry-stats.test.mjs   # decoder, replay, CLI, and schema self-tests
```

#### Issuer history / 發行方歷程

`--initial-issuer` optionally supplies the original issuer address. If omitted, the tool uses `onChainSnapshot.issuer` at epoch 1. After a rotation, replay takes `state.issuer` from the last `IssuerChanged` event in the scan.

`--initial-issuer` 可用來指定最初的發行方地址。若未指定且 `issuerEpoch` 為 1，工具會採用 `onChainSnapshot.issuer`。發行方輪替後，工具會依掃描範圍內最後一筆 `IssuerChanged` 事件更新 `state.issuer`。

If the snapshot shows epoch 2 but the scan starts after the only rotation, `state.issuer` stays `null` or retains the supplied original address. Check `diagnostics.warnings` and rescan from the first registry event to recover the missing history.

若快照顯示 `issuerEpoch` 為 2，但掃描起點晚於唯一一次輪替，`state.issuer` 會是 `null`，或保留手動指定的初始地址。請查看 `diagnostics.warnings`，並從第一筆登記事件所在的區塊重新掃描，補齊輪替紀錄。

#### Historical reports / 歷史報表

If the node has not reached `--from-block`, the tool exits with code 1 without writing a report. Retry when the node reaches your requested end block, or the start block if you use `latest`.

若節點尚未同步到 `--from-block`，工具會以代碼 1 結束，不寫入報表。請等節點同步到指定的結束區塊後再重試。若使用預設值 `latest`，同步到起始區塊即可重試。

For a historical snapshot, start at or before the first registry event and set `--to-block` to the last block to include. Check `scannedBlocks.to` before using the counts. If the node is behind the requested block, a successful scan through the node's latest block still exits with code 0. Check stderr and `diagnostics.warnings`, then retry once the node catches up.

查詢歷史狀態時，請從第一筆登記事件所在的區塊或更早處開始掃描，並用 `--to-block` 指定要納入的最後一個區塊。使用統計數字前，請核對 `scannedBlocks.to`。若節點尚未同步到指定高度，工具成功掃描至節點最新區塊後仍會以代碼 0 結束。請查看標準錯誤輸出和 `diagnostics.warnings`，等節點同步後再重試。

`--now` sets the expiry check time in Unix seconds (`nowSec`). It defaults to the timestamp of the last block scanned. For example, if block 10 contains an offer and block 11 registers the member, `--to-block 10` shows the offer. With `--to-block 11`, setting `--now` to block 10's timestamp still shows the registration.

`--now` 以 Unix 秒數指定判斷是否到期的時間（`nowSec`），預設採用實際掃描的最後一個區塊時間。假設區塊 10 發出邀請，區塊 11 完成登記，使用 `--to-block 10` 會看到邀請。使用 `--to-block 11` 時，即使把 `--now` 設為區塊 10 的時間，報表仍會顯示登記紀錄。

### Reference limitations (pre-release blockers)

* Missing production-grade identity/issuer proof integration, privacy assessment, controller recovery/rotation, testnet audit, and authorized chain selection.
* First-accepted `(controller, kind)` binding for an `id` is permanent in this minimal reference; `offerEnrollment` / `acceptEnrollment` revert with `AlreadyRegistered()` if a different controller or kind is used.
* Not yet aligned with full BNP RFC v0.1 items (no `protocolVersion` field/getter, non-idempotent re-acceptance while active with same/shorter `validUntil`, no `cancelOffer`).

## Known limitations

* **Trust in xHuman's signer.** A binding exists only because xHuman's attestation signer signed it; "verified human" means "issued by xHuman's humanity verification". The owner can rotate the signer, which voids all bindings by design.
* **Public chain data.** A binding publicly links an Agent ID wallet to a Human SBT token id and its holder address; that cannot be undone on-chain, only ended (`unbind*`/`revoke`).
* **Live view, not a guarantee.** `isVerifiedHuman` can turn `false` at any time; the card/JSON is a ~30-second cached observation.
* **Custodial wallets.** xHuman wallets are custodial, so those users end bindings through xHuman (a backend-initiated `revoke`, when the operator has enabled it) or via the agent wallet's `unbind()`; `unbindByHuman` needs the holder's own wallet transaction.
* **Token-id re-issue assumption.** `isVerifiedHuman` assumes Human SBT token ids are never re-issued (true for the Twin3 SBT: ids are monotonic). If a token id were burned and re-minted to the same holder, the old binding would read as valid again (documented in the contract tests).
* **Third-party example** authenticates a claimed Agent ID; production gates must also require a wallet signature proving control of the Agent ID.
* **Not audited** by an external security firm; reviewed internally across models, 100% test coverage on the contract.
* BNB Chain only; the Agent ID registry is mainnet-only (testnet uses a stand-in).

## License

MIT

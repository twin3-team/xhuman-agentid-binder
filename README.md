# xhuman-agentid-binder

**Binance Agent ID (`name.ai`) ⇄ xHuman verified human, on BNB Chain.**

An Agent ID tells you *which wallet* is an agent. It does not tell you *whether a verified human stands behind it*.
`XHumanAgentBinder` links one Agent ID wallet to one [xHuman.ID](https://xhuman.id) / Twin3 Human SBT, so any
dApp can ask a single question on-chain:

```solidity
IXHumanAgentBinder(binder).isVerifiedHuman(agentWallet); // true = Agent ID holder backed by a verified human
```

## How it works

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
| `signer` | `0xe1580B21b5094A79be07ABf7d959C7DB8C679E0A` (xHuman backend key in Secret Manager) | Sign EIP-712 `Bind` attestations (10-minute TTL) only after the SBT holder signs in to xHuman and confirms; `revoke(agent)` | Bind by itself (the Agent ID wallet must send `bind()`); unbind after it has been rotated out |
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

`binder-stats.json` lists every `Bound` / `Unbound` transaction (hash, block, time), the unique interacting addresses,
each address's Agent ID registry check (`balanceOf > 0`, and its handle), active bindings, and the gap to the
30-address Innovation Award threshold. An address counts once, only if it sent a successful bind/unbind transaction
itself (msg.sender of `bind()`; the contract already enforces `balanceOf > 0` there) and holds an Agent ID; deployer and every past or present owner/signer
are excluded. State reads are pinned to one evaluation block.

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

## License

MIT

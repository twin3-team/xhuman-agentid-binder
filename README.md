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
4. The binding is one-to-one (one agent ↔ one SBT token). Either side can end it: the agent via `unbind()`, the signer
   via `revoke(agent)` when the human withdraws consent (this also invalidates any unused attestation).

`isVerifiedHuman` is a live check (returns false instead of reverting when the registry or SBT revert) and returns `false` if the Agent ID is gone, the SBT was burned, or the
SBT holder changed since binding.

## Contracts (BNB Chain mainnet, chain 56)

| Name | Address |
|---|---|
| Binance Agent ID registry (SPACE ID, ERC-721 `AI`) | `0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F` |
| xHuman / Twin3 Human SBT (soulbound ERC-721) | `0xE3ec133e29adDfbBA26a412c38ed5De37195156f` |
| XHumanAgentBinder | _TBD after mainnet deploy_ |

## Interface

| Function | Purpose |
|---|---|
| `bind(tokenId, deadline, signature)` | Agent wallet binds itself to an SBT |
| `unbind()` / `revoke(agent)` | Agent / signer ends a binding |
| `isVerifiedHuman(agent) → bool` | Access-control check for other dApps |
| `humanOf(agent) → tokenId` | Bound SBT id (0 = none) |
| `agentOf(tokenId) → agent` | Reverse lookup |
| `agentHandle(agent) → string` | `alice` for `alice.ai` |
| `bindDigest(...)` | EIP-712 digest the signer signs |

Trust model: non-upgradeable; `owner` (2-step) can only rotate the attestation `signer`. The signer can attest bindings
and revoke them; it cannot bind on behalf of a wallet (the agent must send the tx) nor move funds (the contract holds none).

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

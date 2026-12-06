# Human SBT on-chain evidence (BNB Chain)

Read-only snapshot of the live xHuman / Twin3 Human SBT proxy on BNB Smart Chain (chain id 56).

Contract (proxy): [`0xE3ec133e29adDfbBA26a412c38ed5De37195156f`](https://bscscan.com/address/0xE3ec133e29adDfbBA26a412c38ed5De37195156f)  
Implementation (Twin3V6): [`0x50c9Ec747c468A16011BADf1044B6cD272375dee`](https://bscscan.com/address/0x50c9Ec747c468A16011BADf1044B6cD272375dee#code)

The public files in this directory contain **aggregate counts only**. They do not include holder address lists, token-to-owner maps, or personal data.

## Reproduce

Python 3.10+, no third-party packages. `curl` is used for the Etherscan keyless MCP. Optional: any public BSC HTTPS RPC (the defaults are official dataseeds plus publicnode).

```bash
python3 evidence/human-sbt/snapshot_human_sbt.py --out evidence/human-sbt/snapshot.json
```

Useful flags: `--skip-logs` (state + `ownerOf` enumeration only), `--skip-enum` (state + Transfer logs only), `--block N` (read state at that exact block; if the RPC has no historical state for it, the script exits instead of silently switching to `latest`). Without `--block`, the script takes the current head and reads that numeric block, retrying a newer head if needed. It never records one block number while reading `latest`.

Do not publish the work-dir files under `/tmp` (progress files only). The script never writes a holder list next to the snapshot.

## What is counted (keep these separate)

| Quantity | Meaning | How it is measured |
|---|---|---|
| Total ever minted SBTs | Sequential token ids issued by `mintFor` | `_currentTokenId` at storage slot 0, minus 1 (ids start at 1) |
| Currently valid SBTs | Tokens that exist now (minted minus burned) | ERC-721 `totalSupply()`; current Twin3V6 has no SBT-level revoke, only owner self-`burn` |
| Unique holder addresses | Distinct `ownerOf` addresses for currently valid tokens | Complete `ownerOf(1..minted)` via Multicall3 `aggregate3` |
| Unique verified humans | Unique natural persons | **Not claimed.** On-chain data cannot prove uniqueness of people. |

The current implementation is soulbound (ERC-5192: `locked` is always true; peer-to-peer `_update` reverts `NonTransferable`), one token per address, and `_hasBurned` blocks remint to a burned address. Those rules are confirmed on the live V6 implementation; historical transfers, if any existed under earlier implementations, would still appear in `Transfer` logs.

## Snapshot at block 137777265

Time: **2026-12-06 22:15:58 Asia/Taipei** (`2026-12-06T14:15:58Z`).

| Quantity | Value |
|---|---:|
| Total ever minted SBTs | **143,911** |
| Currently valid SBTs | **143,911** |
| Burned / unminted id gaps | **0** (every id from 1 through 143,911 exists; `tokenByIndex(0)=1`, `tokenByIndex(143910)=143911`) |
| Unique holder addresses | **143,911** (no address holds more than one token) |
| Unique verified humans | **not claimed** |

Holder-set commitment (for reruns, without publishing addresses): SHA-256 of the sorted lowercase `0x`-addresses joined by newline, with a trailing newline = `ec0e457056a3440c219c41e5b566d8bf4da4b715e7483e0a05d83b1e8e1c7683`.

## Creation

- Transaction: [`0xd16946115a924e48ffba49a3b6074c60cb9d33d9ed9a1b68f3fd3d677cb69ac2`](https://bscscan.com/tx/0xd16946115a924e48ffba49a3b6074c60cb9d33d9ed9a1b68f3fd3d677cb69ac2)
- Block: [`50094701`](https://bscscan.com/block/50094701)
- Time: 2025-05-22 11:44:54 Asia/Taipei
- Deployer: `0x344659f3ef3c2d2a0cdf071ea13fa87867777777`
- Source: Etherscan `getcontractcreation` (keyless MCP), cross-checked with `eth_getTransactionByHash` on a public RPC.

## Transfer logs

Chunked `getLogs` of `Transfer(address,address,uint256)` (`topic0` `0xddf252ad…b3ef`) from the creation block through the snapshot block, via the Etherscan keyless MCP (4,077 requests, 2,038 splits). Official BSC dataseeds disable `eth_getLogs`. publicnode only serves about 7.87 million recent blocks of logs (archive token required beyond that), so a public RPC cannot replay the full history.

Among retrieved events: **134,356 mint Transfers, 0 burns, 0 peer-to-peer transfers**. That mint total is **9,555 short** of `_currentTokenId - 1` / `totalSupply` (143,911). The explorer API silently caps a window at 100 results; the script splits every 100-result window, but some wider windows are still incomplete, so **log totals are not used as the minted or holder count**. Contract state plus the complete `ownerOf` enumeration is authoritative. The retrieved events are still consistent with soulbound semantics (no peer-to-peer `Transfer` seen; every id 1..143,911 still exists, so 0 burns).

First retrieved mint: block [51596708](https://bscscan.com/block/51596708) (2025-06-17 13:46:46 Asia/Taipei), tx [`0xe64c972b5ceb667f6ee64dcc58c262e15e81b5a1e932054c11a579dca1350a11`](https://bscscan.com/tx/0xe64c972b5ceb667f6ee64dcc58c262e15e81b5a1e932054c11a579dca1350a11).  
Last retrieved Transfer: block [137394705](https://bscscan.com/block/137394705) (2026-12-04 22:25:36 Asia/Taipei), tx [`0xc2456e56cc5f151503c0f93603c8448c3123fe86c6c9aaab889c088b2762b10f`](https://bscscan.com/tx/0xc2456e56cc5f151503c0f93603c8448c3123fe86c6c9aaab889c088b2762b10f).

## BscScan evidence links

- Proxy: https://bscscan.com/address/0xE3ec133e29adDfbBA26a412c38ed5De37195156f
- Token page: https://bscscan.com/token/0xE3ec133e29adDfbBA26a412c38ed5De37195156f
- Read as proxy: https://bscscan.com/address/0xE3ec133e29adDfbBA26a412c38ed5De37195156f#readProxyContract
- Twin3V6 source: https://bscscan.com/address/0x50c9Ec747c468A16011BADf1044B6cD272375dee#code
- Creation transaction and block: links above

A BscScan `tokenholdercount` cross-check was not available from this environment (the HTML explorer returns 403; the legacy V1 API redirects to Etherscan V2, and no explorer API key is stored in the project Secret Manager). Unique holders therefore come from the complete on-chain `ownerOf` enumeration.

## How to phrase “140,000”

Supported, as a conservative rounded-down description of **issued credentials** (not people):

> 14 萬個數位身份已發行

Do **not** say “exactly 140,000”, and do **not** say “14 萬個已驗證真人” or “140,000 unique humans”. The exact snapshot wording is:

> 截至 2026-12-06 22:15:58（台北時間），Human SBT 累計鑄造 143,911 枚，目前有效 143,911 枚，由 143,911 個不重複地址持有。這是已發行的數位身份（SBT）數量，不是可核實的不重複真人人數。

This matches twin3’s public disclosure standard: the 143,000+ BNB Chain figures are credentials issued, not unique people.

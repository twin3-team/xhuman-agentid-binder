#!/usr/bin/env python3
"""Read-only Human SBT (Twin3V6 proxy) on-chain evidence snapshot.

Reconstructs aggregate counts from BNB Chain (chain id 56) without writing
an address list. Intended for public evidence; do not print or save holder
addresses in the output JSON.

Primary latest-state method (no archive node required):
  - totalSupply() at a pinned block
  - _currentTokenId at storage slot 0 (next id; minted = value - 1)
  - ownerOf(1 .. currentTokenId-1) via batched eth_call

Optional Transfer-log method (chunked getLogs from the proxy creation block):
  - Etherscan keyless MCP (default) or an archive-capable RPC
  - Ranges that return the provider cap (100 on the keyless MCP) are split
    so results are not silently truncated

Usage:
  python3 snapshot_human_sbt.py --out snapshot.json
  BSC_RPC_URL=... ETHERSCAN_MCP_URL=... python3 snapshot_human_sbt.py

Environment (never printed):
  BSC_RPC_URL           JSON-RPC endpoint (latest-state calls)
  BSC_RPC_URLS          comma-separated extra endpoints for parallel calls
  BSC_ARCHIVE_RPC_URL   optional archive RPC for eth_getLogs
  ETHERSCAN_MCP_URL     default https://mcp-keyless.etherscan.io/mcp
  ETHERSCAN_API_KEY     optional Etherscan V2 key (not required)
"""

from __future__ import annotations

from pathlib import Path

import argparse
import hashlib
import json
import os
import random
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo

PROXY = "0xE3ec133e29adDfbBA26a412c38ed5De37195156f"
IMPL_V6 = "0x50c9Ec747c468A16011BADf1044B6cD272375dee"
CHAIN_ID = 56
TRANSFER_TOPIC0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
ZERO_TOPIC = "0x" + ("00" * 32)
SLOT_CURRENT_TOKEN_ID = "0x" + "0" * 64
MULTICALL3 = "0xcA11bde05977b3631167028862bE2a173976CA11"
DEFAULT_RPCS = [
    "https://bsc-dataseed.binance.org",
    "https://bsc-dataseed1.binance.org",
    "https://bsc-dataseed2.binance.org",
    "https://bsc-dataseed3.binance.org",
    "https://bsc.publicnode.com",
]
DEFAULT_MCP = "https://mcp-keyless.etherscan.io/mcp"
# Keyless Etherscan get_logs appears to cap at 100 results without error.
ETHERSCAN_LOG_CAP = 100
TAIPEI = ZoneInfo("Asia/Taipei")

SEL_TOTAL_SUPPLY = "0x18160ddd"
SEL_NAME = "0x06fdde03"
SEL_SYMBOL = "0x95d89b41"
SEL_OWNER = "0x8da5cb5b"
SEL_COSIGNER = "0x33bbbf06"  # getCosigner()
SEL_OWNER_OF = "0x6352211e"
SEL_TOKEN_BY_INDEX = "0x4f6ccce7"
EIP1967_IMPL = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"


def eip(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def now_taipei() -> str:
    return datetime.now(TAIPEI).strftime("%Y-%m-%dT%H:%M:%S+08:00")


def fmt_ts(unix: int) -> dict[str, Any]:
    utc = datetime.fromtimestamp(unix, timezone.utc)
    taipei = datetime.fromtimestamp(unix, TAIPEI)
    return {
        "unix": unix,
        "utc": utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "taipei": taipei.strftime("%Y-%m-%dT%H:%M:%S+08:00"),
    }


def jsonrpc(url: str, method: str, params: Any, timeout: int = 30) -> Any:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(
        url,
        data=body,
        headers={"content-type": "application/json", "user-agent": "human-sbt-evidence/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read())
    if "error" in data:
        raise RuntimeError(data["error"])
    return data["result"]


def jsonrpc_batch(url: str, calls: list[tuple[str, Any]], timeout: int = 60) -> list[Any]:
    payload = [
        {"jsonrpc": "2.0", "id": i, "method": m, "params": p} for i, (m, p) in enumerate(calls)
    ]
    body = json.dumps(payload).encode()
    req = urllib.request.Request(
        url,
        data=body,
        headers={"content-type": "application/json", "user-agent": "human-sbt-evidence/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = json.loads(resp.read())
    if isinstance(raw, dict):
        raise RuntimeError(raw)
    by_id = {item["id"]: item for item in raw}
    out = []
    for i in range(len(calls)):
        item = by_id[i]
        if "error" in item:
            out.append({"error": item["error"]})
        else:
            out.append({"result": item.get("result")})
    return out


def curl_jsonrpc(url: str, method: str, params: Any, timeout: int = 30) -> Any:
    """Fallback when urllib is blocked (some RPCs 403 Python UA)."""
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    r = subprocess.run(
        [
            "curl",
            "-sS",
            "-m",
            str(timeout),
            "-X",
            "POST",
            url,
            "-H",
            "content-type: application/json",
            "-H",
            "user-agent: human-sbt-evidence/1.0",
            "--data",
            payload,
        ],
        capture_output=True,
        text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or r.stdout[:300])
    data = json.loads(r.stdout)
    if "error" in data:
        raise RuntimeError(data["error"])
    return data["result"]


def rpc_call(urls: list[str], method: str, params: Any, timeout: int = 30) -> Any:
    last = None
    for url in urls:
        try:
            try:
                return jsonrpc(url, method, params, timeout=timeout)
            except urllib.error.HTTPError:
                return curl_jsonrpc(url, method, params, timeout=timeout)
        except Exception as exc:
            last = exc
            continue
    raise RuntimeError(f"all RPCs failed for {method}: {last}")


def pad_uint(n: int) -> str:
    return n.to_bytes(32, "big").hex()


def decode_string(hexdata: str) -> str:
    raw = bytes.fromhex(hexdata[2:])
    if len(raw) < 64:
        return raw.rstrip(b"\x00").decode("utf-8", "replace")
    offset = int.from_bytes(raw[0:32], "big")
    length = int.from_bytes(raw[offset : offset + 32], "big")
    return raw[offset + 32 : offset + 32 + length].decode("utf-8", "replace")


def eth_call(urls: list[str], data: str, block: str, to: str = PROXY) -> str:
    return rpc_call(urls, "eth_call", [{"to": to, "data": data}, block])


def mcp_call(mcp_url: str, name: str, arguments: dict[str, Any], timeout: int = 60) -> Any:
    payload = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )
    r = subprocess.run(
        [
            "curl",
            "-sS",
            "-m",
            str(timeout),
            "-X",
            "POST",
            mcp_url,
            "-H",
            "content-type: application/json",
            "-H",
            "accept: application/json, text/event-stream",
            "--data",
            payload,
        ],
        capture_output=True,
        text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or r.stdout[:300])
    raw = r.stdout
    for line in raw.splitlines():
        if not line.startswith("data:"):
            continue
        msg = json.loads(line[5:].strip())
        if "error" in msg:
            raise RuntimeError(msg["error"])
        content = msg["result"]["content"][0]["text"]
        return json.loads(content)
    raise RuntimeError(f"MCP empty response: {raw[:300]}")


def holders_commitment(addresses: set[str]) -> str:
    blob = "\n".join(sorted(a.lower() for a in addresses)) + ("\n" if addresses else "")
    return hashlib.sha256(blob.encode()).hexdigest()



def enc_uint(n: int) -> bytes:
    return n.to_bytes(32, "big")


def enc_addr(addr: str) -> bytes:
    return b"\x00" * 12 + bytes.fromhex(addr[2:])


def enc_bool(flag: bool) -> bytes:
    return enc_uint(1 if flag else 0)


def enc_bytes(data: bytes) -> bytes:
    pad = (32 - (len(data) % 32)) % 32
    return enc_uint(len(data)) + data + (b"\x00" * pad)


def encode_multicall3_aggregate3(calls: list[tuple[str, bool, bytes]]) -> str:
    """ABI-encode Multicall3.aggregate3((address,bool,bytes)[])."""
    sel = bytes.fromhex("82ad56cb")
    bodies: list[bytes] = []
    for target, allow, data in calls:
        # (address,bool,bytes) — bytes is dynamic, so the tuple is dynamic
        body = enc_addr(target) + enc_bool(allow) + enc_uint(96) + enc_bytes(data)
        bodies.append(body)
    arr = enc_uint(len(calls))
    offset = 32 * len(calls)
    for body in bodies:
        arr += enc_uint(offset)
        offset += len(body)
    for body in bodies:
        arr += body
    return "0x" + (sel + enc_uint(32) + arr).hex()


def decode_multicall3_aggregate3(hexdata: str) -> list[tuple[bool, str]]:
    """Decode aggregate3 return: (bool success, bytes returnData)[]."""
    raw = bytes.fromhex(hexdata[2:])
    if len(raw) < 64:
        raise RuntimeError("multicall return too short")
    # returns a dynamic array; first word is offset (usually 32)
    off = int.from_bytes(raw[0:32], "big")
    n = int.from_bytes(raw[off : off + 32], "big")
    base = off + 32
    offsets = [int.from_bytes(raw[base + 32 * i : base + 32 * (i + 1)], "big") for i in range(n)]
    out: list[tuple[bool, str]] = []
    for rel in offsets:
        pos = base + rel
        success = int.from_bytes(raw[pos : pos + 32], "big") != 0
        b_off = int.from_bytes(raw[pos + 32 : pos + 64], "big")
        b_pos = pos + b_off
        ln = int.from_bytes(raw[b_pos : b_pos + 32], "big")
        data = raw[b_pos + 32 : b_pos + 32 + ln]
        out.append((success, "0x" + data.hex()))
    return out



def enumerate_owners(
    urls: list[str],
    block_tag: str,
    max_id: int,
    batch_size: int = 200,
    workers: int = 5,
    progress_path: str | None = None,
) -> dict:
    """ownerOf(1..max_id) at block_tag via Multicall3. Aggregates only."""
    existing = 0
    missing = 0
    missing_ids: list[int] = []
    holders: set[str] = set()
    counts: dict[str, int] = {}
    done = 0

    def one_batch(start: int, rpc: str):
        ids = list(range(start, min(start + batch_size, max_id + 1)))
        calls = []
        for tid in ids:
            data = bytes.fromhex(SEL_OWNER_OF[2:] + pad_uint(tid))
            calls.append((PROXY, True, data))
        calldata = encode_multicall3_aggregate3(calls)
        last_exc = None
        for attempt in range(6):
            try:
                raw = rpc_call([rpc], "eth_call", [{"to": MULTICALL3, "data": calldata}, block_tag], timeout=45)
                decoded = decode_multicall3_aggregate3(raw)
                if len(decoded) != len(ids):
                    raise RuntimeError(f"multicall length {len(decoded)} != {len(ids)}")
                out = []
                unresolved = []
                for tid, (ok, data) in zip(ids, decoded):
                    if ok and data and data != "0x" and len(data) >= 66:
                        owner = "0x" + data[-40:]
                        if owner == "0x" + "0" * 40:
                            unresolved.append(tid)
                        else:
                            out.append((tid, owner.lower()))
                    else:
                        unresolved.append(tid)
                if unresolved:
                    # Distinguish ERC-721 nonexistent (burned/never-minted) from RPC/execution failure.
                    for tid in unresolved:
                        try:
                            raw_one = rpc_call(
                                [rpc],
                                "eth_call",
                                [{"to": PROXY, "data": SEL_OWNER_OF + pad_uint(tid)}, block_tag],
                                timeout=30,
                            )
                            if not raw_one or raw_one == "0x" or len(raw_one) < 66:
                                raise RuntimeError("empty ownerOf")
                            owner = "0x" + raw_one[-40:]
                            if owner == "0x" + "0" * 40:
                                raise RuntimeError("zero owner")
                            out.append((tid, owner.lower()))
                        except Exception as exc:
                            msg = str(exc).lower()
                            if "0x7e273289" in msg or "nonexistent" in msg or "invalid token" in msg:
                                out.append((tid, None))
                            else:
                                raise RuntimeError(f"ownerOf({tid}) unresolved: {exc}") from exc
                return start, out
            except Exception as exc:
                last_exc = exc
                time.sleep(0.3 * (attempt + 1) + random.random() * 0.2)
        raise RuntimeError(f"batch {start} failed: {last_exc}")

    starts = list(range(1, max_id + 1, batch_size))
    eip(f"enumerating ownerOf(1..{max_id}) via Multicall3 in {len(starts)} batches, {workers} workers, tag={block_tag}")
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = []
        for i, start in enumerate(starts):
            rpc = urls[i % len(urls)]
            futs.append(pool.submit(one_batch, start, rpc))
        for fut in as_completed(futs):
            _, rows = fut.result()
            for tid, owner in rows:
                done += 1
                if owner is None:
                    missing += 1
                    if len(missing_ids) < 50:
                        missing_ids.append(tid)
                else:
                    existing += 1
                    holders.add(owner)
                    counts[owner] = counts.get(owner, 0) + 1
            if done % 4000 < batch_size or done >= max_id:
                eip(
                    f"  ownerOf progress {done}/{max_id} existing={existing} unique={len(holders)} missing={missing}"
                )
                if progress_path:
                    with open(progress_path, "w") as f:
                        json.dump(
                            {"done": done, "existing": existing, "unique": len(holders), "missing": missing},
                            f,
                        )

    multi = sum(1 for n in counts.values() if n > 1)
    max_per = max(counts.values()) if counts else 0
    return {
        "token_ids_queried": max_id,
        "existing_tokens": existing,
        "missing_or_burned_or_unminted": missing,
        "missing_id_samples": missing_ids,
        "unique_holder_addresses": len(holders),
        "addresses_holding_more_than_one": multi,
        "max_tokens_per_address": max_per,
        "holders_sha256": holders_commitment(holders),
        "holders_commitment_spec": "sha256 of sorted lowercase 0x-addresses joined by newline, with a trailing newline (empty set: empty string)",
        "enumeration_method": "Multicall3 aggregate3 ownerOf batches against the snapshot block tag",
    }


def scan_logs_mcp(
    mcp_url: str,
    from_block: int,
    to_block: int,
    sleep_s: float = 0.25,
    max_span: int = 25000,
    progress_path: str | None = None,
) -> dict[str, Any]:
    """Adaptive chunked getLogs via Etherscan keyless MCP. Aggregate counts only."""
    mints = 0
    burns = 0
    transfers = 0
    requests = 0
    splits = 0
    first_mint_block = None
    first_mint_tx = None
    last_event_block = None
    last_event_tx = None
    unique_mint_to: set[str] = set()
    failed_leaves: list[dict] = []
    capped_single_blocks: list[int] = []
    attempts: dict[tuple[int, int], int] = {}
    unique_current: dict[int, str] = {}  # tokenId -> owner from logs (private to this fn)
    # We will not persist unique_current addresses; only counts.

    stack = [(from_block, to_block)]
    while stack:
        fr, to = stack.pop()
        if fr > to:
            continue
        if max_span and (to - fr + 1) > max_span:
            mid = (fr + to) // 2
            stack.append((mid + 1, to))
            stack.append((fr, mid))
            splits += 1
            continue
        requests += 1
        try:
            data = mcp_call(
                mcp_url,
                "get_logs",
                {
                    "chainid": str(CHAIN_ID),
                    "address": PROXY,
                    "fromblock": fr,
                    "toblock": to,
                    "topic0": TRANSFER_TOPIC0,
                },
                timeout=90,
            )
        except Exception as exc:
            eip(f"  get_logs {fr}-{to} error: {exc}; splitting or retry")
            if to == fr:
                time.sleep(1.5)
                # retry same block once more then skip
                try:
                    data = mcp_call(
                        mcp_url,
                        "get_logs",
                        {
                            "chainid": str(CHAIN_ID),
                            "address": PROXY,
                            "fromblock": fr,
                            "toblock": to,
                            "topic0": TRANSFER_TOPIC0,
                        },
                        timeout=90,
                    )
                except Exception as exc2:
                    raise RuntimeError(f"get_logs failed at block {fr}: {exc2}") from exc2
            else:
                mid = (fr + to) // 2
                stack.append((mid + 1, to))
                stack.append((fr, mid))
                splits += 1
                time.sleep(sleep_s)
                continue

        status = str(data.get("status"))
        message = str(data.get("message") or "")
        result = data.get("result") or []
        failed_query = isinstance(result, str) or (
            status not in ("0", "1")
        ) or (
            status == "0" and "no records" not in message.lower() and message.lower() not in ("ok", "")
        )
        if failed_query:
            eip(f"  get_logs {fr}-{to} failed status={status} message={message} result={str(result)[:160]}")
            attempts[(fr, to)] = attempts.get((fr, to), 0) + 1
            if attempts[(fr, to)] <= 5:
                stack.append((fr, to))
                time.sleep(max(sleep_s, 0.8))
                continue
            failed_leaves.append({"from": fr, "to": to, "status": status, "message": message[:200]})
            continue

        n = len(result) if isinstance(result, list) else 0
        # Silent cap: split when we hit the cap, unless the range is a single block.
        if n >= ETHERSCAN_LOG_CAP and fr != to:
            mid = (fr + to) // 2
            stack.append((mid + 1, to))
            stack.append((fr, mid))
            splits += 1
            time.sleep(sleep_s)
            continue

        if n >= ETHERSCAN_LOG_CAP and fr == to:
            capped_single_blocks.append(fr)
            eip(f"  single-block cap at {fr}: n={n}; counting these {n} events but marking logs incomplete")

        for ev in result:
            topics = ev.get("topics") or []
            if len(topics) < 4:
                # ERC-20 style (no tokenId topic) — unexpected for this 721
                continue
            frm = "0x" + topics[1][-40:]
            to_addr = "0x" + topics[2][-40:]
            token_id = int(topics[3], 16)
            zero = "0x" + "0" * 40
            bn = int(ev.get("blockNumber", "0x0"), 16) if str(ev.get("blockNumber", "")).startswith("0x") else int(ev.get("blockNumber") or 0)
            txh = ev.get("transactionHash")
            last_event_block = bn
            last_event_tx = txh
            if frm == zero and to_addr != zero:
                mints += 1
                unique_mint_to.add(to_addr.lower())
                unique_current[token_id] = to_addr.lower()
                if first_mint_block is None:
                    first_mint_block = bn
                    first_mint_tx = txh
            elif to_addr == zero and frm != zero:
                burns += 1
                unique_current.pop(token_id, None)
            else:
                transfers += 1
                unique_current[token_id] = to_addr.lower()

        if requests % 20 == 0:
            eip(
                f"  logs progress requests={requests} stack={len(stack)} "
                f"range={fr}-{to} n={n} mints={mints} burns={burns} transfers={transfers}"
            )
            if progress_path:
                with open(progress_path, "w") as f:
                    json.dump(
                        {
                            "requests": requests,
                            "stack": len(stack),
                            "mints": mints,
                            "burns": burns,
                            "transfers": transfers,
                            "last_range": [fr, to],
                        },
                        f,
                    )
        time.sleep(sleep_s)

    current_holders = set(unique_current.values())
    return {
        "provider": "etherscan-keyless-mcp",
        "from_block": from_block,
        "to_block": to_block,
        "requests": requests,
        "splits": splits,
        "mint_transfer_events": mints,
        "burn_transfer_events": burns,
        "peer_to_peer_transfer_events": transfers,
        "unique_mint_recipient_addresses": len(unique_mint_to),
        "unique_current_holder_addresses_from_logs": len(current_holders),
        "holders_sha256_from_logs": holders_commitment(current_holders),
        "first_mint_block": first_mint_block,
        "first_mint_tx": first_mint_tx,
        "last_transfer_event_block": last_event_block,
        "last_transfer_event_tx": last_event_tx,
        "note": "Ranges returning the 100-result cap were recursively split. This does not prove completeness: a single-block 100-result leaf, a failed leaf, or a short/empty explorer response can still under-count. Do not use these log totals as the minted or holder count unless they agree with contract state.",
        "failed_leaves": failed_leaves,
        "capped_single_blocks": capped_single_blocks,
        "retrieved_only": True,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Human SBT on-chain evidence snapshot (aggregates only)")
    ap.add_argument("--out", default="snapshot.json")
    ap.add_argument("--block", type=int, default=0, help="Pin this block (default: latest at start)")
    ap.add_argument("--skip-logs", action="store_true")
    ap.add_argument("--skip-enum", action="store_true")
    ap.add_argument("--logs-only", action="store_true")
    ap.add_argument("--enum-only", action="store_true")
    ap.add_argument("--batch-size", type=int, default=80)
    ap.add_argument("--workers", type=int, default=5)
    ap.add_argument("--work-dir", default="/tmp/human-sbt-scan")
    args = ap.parse_args()
    os.makedirs(args.work_dir, exist_ok=True)

    rpc_env = os.environ.get("BSC_RPC_URL")
    extra = os.environ.get("BSC_RPC_URLS", "")
    urls = []
    if rpc_env:
        urls.append(rpc_env)
    urls.extend([u.strip() for u in extra.split(",") if u.strip()])
    for u in DEFAULT_RPCS:
        if u not in urls:
            urls.append(u)

    mcp_url = os.environ.get("ETHERSCAN_MCP_URL", DEFAULT_MCP)

    eip("resolving snapshot block (RPC endpoints not printed)")
    if args.block:
        bn = args.block
    else:
        bn = int(rpc_call(urls, "eth_blockNumber", []), 16)
    blk = rpc_call(urls, "eth_getBlockByNumber", [hex(bn), False])
    block_hash = blk["hash"]
    ts = int(blk["timestamp"], 16)
    block_tag = hex(bn)
    eip(f"pinned block {bn} {fmt_ts(ts)['taipei']}")

    def _is_missing_state(exc: Exception) -> bool:
        msg = str(exc).lower()
        return any(s in msg for s in ("missing trie node", "header not found", "missing historical", "unknown block"))

    def _state_readable(tag: str) -> None:
        probe = eth_call(urls, SEL_TOTAL_SUPPLY, tag)
        if not probe or probe == "0x":
            raise RuntimeError("empty totalSupply")

    snapshot_consistency = "pinned_block"
    try:
        _state_readable(block_tag)
        eip(f"state readable at block {bn}")
    except Exception as exc:
        if args.block:
            raise SystemExit(
                f"Refusing to snapshot: block {bn} state is unavailable on the configured RPCs ({exc}). "
                "Public BSC nodes often have no historical trie. Omit --block to try a live head, "
                "still read at a numeric block tag (never mixed with 'latest')."
            ) from exc
        if not _is_missing_state(exc):
            raise
        last = exc
        for attempt in range(5):
            bn = int(rpc_call(urls, "eth_blockNumber", []), 16)
            blk = rpc_call(urls, "eth_getBlockByNumber", [hex(bn), False])
            block_hash = blk["hash"]
            ts = int(blk["timestamp"], 16)
            block_tag = hex(bn)
            try:
                _state_readable(block_tag)
                snapshot_consistency = "pinned_block"
                eip(f"retried live head {bn} {fmt_ts(ts)['taipei']}; state read at {block_tag}")
                last = None
                break
            except Exception as exc2:
                last = exc2
                eip(f"live head {bn} not readable ({exc2}); retrying")
                time.sleep(0.4 * (attempt + 1))
        if last is not None:
            raise SystemExit(
                f"Refusing to snapshot: could not read a numeric head block (last error: {last}). "
                "Will not fall back to an unpinned 'latest' tag."
            ) from last

    # Latest-state views at pinned block
    total_supply = int(eth_call(urls, SEL_TOTAL_SUPPLY, block_tag), 16)
    name = decode_string(eth_call(urls, SEL_NAME, block_tag))
    symbol = decode_string(eth_call(urls, SEL_SYMBOL, block_tag))
    owner = "0x" + eth_call(urls, SEL_OWNER, block_tag)[-40:]
    try:
        cosigner = "0x" + eth_call(urls, SEL_COSIGNER, block_tag)[-40:]
    except Exception:
        cosigner = None
    impl_slot = rpc_call(urls, "eth_getStorageAt", [PROXY, EIP1967_IMPL, block_tag])
    impl = "0x" + impl_slot[-40:]
    current_slot = rpc_call(urls, "eth_getStorageAt", [PROXY, SLOT_CURRENT_TOKEN_ID, block_tag])
    current_token_id = int(current_slot, 16)
    minted_from_counter = current_token_id - 1

    # Confirm layout vs live getters, and ERC interface bits (do not hard-code un-checked claims).
    slot1 = rpc_call(urls, "eth_getStorageAt", [PROXY, "0x" + "0" * 63 + "1", block_tag])
    slot17 = rpc_call(urls, "eth_getStorageAt", [PROXY, "0x" + "0" * 62 + "11", block_tag])
    slot1_addr = "0x" + slot1[-40:]
    slot17_addr = "0x" + slot17[-40:]
    KNOWN_AGENT_SBT = "0x222b0b85fbdd1c4ea0ff34d46051e7a4e6eb5d7b"
    layout_slot1_matches_cosigner = bool(cosigner) and slot1_addr.lower() == cosigner.lower()
    layout_slot17_matches_agent_sbt = slot17_addr.lower() == KNOWN_AGENT_SBT
    layout_confirmed_v6 = (
        impl.lower() == IMPL_V6.lower()
        and layout_slot1_matches_cosigner
        and layout_slot17_matches_agent_sbt
    )
    IFACES = {
        "ERC-165": "01ffc9a7",
        "ERC-721": "80ac58cd",
        "ERC-721Enumerable": "780e9d63",
        "ERC-721Metadata": "5b5e139f",
        "ERC-5192": "b45a3c0e",
    }
    interfaces_checked = {}
    for iname, iid in IFACES.items():
        try:
            raw = eth_call(urls, "0x01ffc9a7" + iid + "0" * 56, block_tag)
            interfaces_checked[iname] = int(raw, 16) == 1
        except Exception:
            interfaces_checked[iname] = None
    eip(
        f"name={name} symbol={symbol} totalSupply={total_supply} "
        f"_currentTokenId={current_token_id} minted_from_counter={minted_from_counter}"
    )

    token_by_index = {}
    if total_supply > 0:
        try:
            token_by_index["index_0"] = int(eth_call(urls, SEL_TOKEN_BY_INDEX + pad_uint(0), block_tag), 16)
            token_by_index["index_last"] = int(
                eth_call(urls, SEL_TOKEN_BY_INDEX + pad_uint(total_supply - 1), block_tag), 16
            )
        except Exception as exc:
            eip(f"tokenByIndex check failed: {exc}")

    # Creation via Etherscan MCP
    creation = None
    try:
        cre = mcp_call(
            mcp_url,
            "get_contract_creation",
            {"chainid": str(CHAIN_ID), "contractaddresses": [PROXY]},
        )
        if cre.get("status") == "1" and cre.get("result"):
            creation = cre["result"][0]
            txh = creation.get("txHash")
            creation_rpc_checked = False
            if txh:
                try:
                    tx = rpc_call(urls, "eth_getTransactionByHash", [txh])
                    if tx and int(tx.get("blockNumber") or "0x0", 16) == int(creation["blockNumber"]):
                        creation_rpc_checked = True
                except Exception as exc:
                    eip(f"creation tx RPC cross-check failed: {exc}")
            creation["rpc_cross_checked"] = creation_rpc_checked
            eip(
                f"creation tx={txh} block={creation.get('blockNumber')} "
                f"time={creation.get('timestamp')} rpc_cross_checked={creation_rpc_checked}"
            )
    except Exception as exc:
        eip(f"creation lookup failed: {exc}")

    creation_block = int(creation["blockNumber"]) if creation and creation.get("blockNumber") else None
    creation_ts = int(creation["timestamp"]) if creation and creation.get("timestamp") else None

    enum_result = None
    if not args.skip_enum and not args.logs_only:
        enum_result = enumerate_owners(
            urls,
            block_tag,
            minted_from_counter,
            batch_size=args.batch_size,
            workers=args.workers,
            progress_path=os.path.join(args.work_dir, "enum-progress.json"),
        )

    log_result = None
    if not args.skip_logs and not args.enum_only:
        if not creation_block:
            raise SystemExit("cannot scan logs without creation block")
        eip(f"scanning Transfer logs {creation_block}..{bn}")
        log_result = scan_logs_mcp(
            mcp_url,
            creation_block,
            bn,
            progress_path=os.path.join(args.work_dir, "logs-progress.json"),
        )

    burned_from_counter = minted_from_counter - total_supply
    valid = total_supply  # ERC-721 enumerable totalSupply = existing tokens

    # Phrase / classification
    verified_human_claim = {
        "can_claim_unique_verified_humans": False,
        "reason": (
            "On-chain data counts Soulbound Tokens and holder addresses, not unique natural persons. "
            "xHuman's public product documentation describes mintFor as following an off-chain humanity "
            "check, one token per address; this snapshot does not independently verify that off-chain process "
            "or equate addresses with unique people. Official wording treats the figure as credentials issued, "
            "not unique people."
        ),
    }

    snapshot = {
        "schema": "twin3.human-sbt.onchain-evidence.v1",
        "generated_at_taipei": now_taipei(),
        "chain": {
            "id": CHAIN_ID,
            "name": "BNB Smart Chain",
        },
        "contract": {
            "proxy": PROXY,
            "implementation_eip1967": impl,
            "implementation_known_v6": IMPL_V6,
            "implementation_matches_known_v6": impl.lower() == IMPL_V6.lower(),
            "name": name,
            "symbol": symbol,
            "owner": owner,
            "cosigner": cosigner,
            "interfaces_checked": interfaces_checked,
            "storage_layout_check": {
                "slot0_uint": current_token_id,
                "slot1_address": slot1_addr,
                "slot17_address": slot17_addr,
                "slot1_matches_getCosigner": layout_slot1_matches_cosigner,
                "slot17_matches_known_agent_sbt": layout_slot17_matches_agent_sbt,
                "v6_layout_confirmed": layout_confirmed_v6,
            },
            "semantics": {
                "source": "Twin3V6 verified source, applied only when implementation matches 0x50c9…5dee and slot 1/17 checks pass; not an independent audit of off-chain humanity verification.",
                "token_standard": "ERC-721 enumerable; ERC-5192 reported only if supportsInterface(0xb45a3c0e) is true in interfaces_checked",
                "mint": "V6 mintFor(to, matrix) onlyCosigner; one token per address; token ids sequential from 1 via _currentTokenId",
                "burn": "V6 owner self-burn only; no SBT-level revoke",
                "currently_valid_definition": "ERC-721 totalSupply() = currently existing tokens",
                "layout": (
                    "_currentTokenId is storage slot 0 (next id). Slot 1 matches getCosigner() and slot 17 matches the known Agent SBT."
                    if layout_confirmed_v6
                    else "V6 slot-0 interpretation was not confirmed (implementation or slot 1/17 mismatch). Slot 0 is still reported as a raw uint, but minted-from-counter is not treated as authoritative."
                ),
            },
        },
        "snapshot": {
            "block_number": bn,
            "block_hash": block_hash,
            "timestamp": fmt_ts(ts),
            "method_block_tag": block_tag,
            "consistency": snapshot_consistency,
        },
        "creation": {
            "transaction_hash": creation.get("txHash") if creation else None,
            "block_number": creation_block,
            "timestamp": fmt_ts(creation_ts) if creation_ts else None,
            "deployer": creation.get("contractCreator") if creation else None,
            "source": (
                "Etherscan V2 getcontractcreation via keyless MCP, cross-checked with eth_getTransactionByHash"
                if creation and creation.get("rpc_cross_checked")
                else "Etherscan V2 getcontractcreation via keyless MCP (RPC cross-check not confirmed)"
            ),
            "rpc_cross_checked": bool(creation and creation.get("rpc_cross_checked")),
        },
        "counts": {
            "total_ever_minted_sbt": minted_from_counter if layout_confirmed_v6 else None,
            "currently_valid_sbt": valid,
            "burned_or_unminted_gap_sbt": (minted_from_counter - valid) if layout_confirmed_v6 else None,
            "minted_from_slot0_raw": minted_from_counter,
            "minted_from_slot0_authoritative": layout_confirmed_v6,
            "unique_holder_addresses": (enum_result or {}).get("unique_holder_addresses"),
            "verifiable_unique_verified_humans": None,
        },
        "cross_checks": {
            "totalSupply": total_supply,
            "currentTokenId_slot0": current_token_id,
            "token_by_index": token_by_index,
            "enumeration_matches_totalSupply": (
                None
                if not enum_result
                else enum_result.get("existing_tokens") == total_supply
            ),
            "ownerOf_enumeration": enum_result,
            "transfer_logs": log_result,
            "log_vs_state": None,
        },
        "verified_human_claim": verified_human_claim,
        "bscscan_evidence_links": {
            "proxy": f"https://bscscan.com/address/{PROXY}",
            "token": f"https://bscscan.com/token/{PROXY}",
            "read_proxy": f"https://bscscan.com/address/{PROXY}#readProxyContract",
            "implementation_v6": f"https://bscscan.com/address/{IMPL_V6}#code",
            "creation_tx": f"https://bscscan.com/tx/{creation.get('txHash')}" if creation and creation.get("txHash") else None,
            "creation_block": f"https://bscscan.com/block/{creation_block}" if creation_block else None,
        },
        "method": {
            "read_only": True,
            "pinned_block_state": (
                "eth_call / eth_getStorageAt / ownerOf enumeration all used the numeric snapshot block tag; 'latest' was never used as a mix-in"
                if snapshot_consistency == "pinned_block"
                else "snapshot is not an exact-block pin"
            ),
            "logs": "chunked getLogs of Transfer from the proxy creation block to the snapshot block via Etherscan keyless MCP, splitting any 100-result cap window",
            "public_rpc_limitation": "Official BSC dataseeds disable eth_getLogs; publicnode serves only ~7.87 million recent blocks of logs (archive token required beyond that). Full-history logs therefore use the explorer MCP, not a public RPC.",
            "privacy": "The public snapshot contains aggregate counts and a SHA-256 commitment over the sorted holder set. It does not contain holder addresses, token-to-owner maps, or personal data.",
            "bscscan_token_holder_count": "BscScan token-holder HTML and the tokenholdercount API were not available without a paid explorer key from this environment (site 403; V1 API redirected to Etherscan V2). Unique holders are taken from the complete ownerOf enumeration and, when the log scan finishes, cross-checked against reconstructed log state.",
        },
        "phrase_guidance": {
            "exact_snapshot": (
                f"At block {bn} ({fmt_ts(ts)['taipei']} Asia/Taipei), the contract had "
                f"{minted_from_counter:,} Human SBTs ever minted and {valid:,} currently valid, "
                f"by totalSupply and _currentTokenId."
                if snapshot_consistency == "pinned_block" and layout_confirmed_v6
                else (
                    f"Observation at head block {bn} ({fmt_ts(ts)['taipei']} Asia/Taipei): "
                    f"currently valid (totalSupply) = {valid:,}."
                    + ("" if layout_confirmed_v6 else " Minted-from-slot-0 is not authoritative because the V6 layout was not confirmed.")
                )
            ),
            "supported_140000_wording": (
                (
                    "「14 萬個數位身份已發行」is supported only as a conservative, rounded-down description of issued Human SBT credentials "
                    f"(exact ever-minted count at this snapshot: {minted_from_counter:,}; currently valid: {valid:,}). "
                    "Do not say exactly 140,000. Do not say 14 萬 unique verified humans or unique people. "
                    "Preferred exact phrase: 「截至 %s（台北時間），Human SBT 累計鑄造 %s 枚，目前有效 %s 枚」。"
                    % (fmt_ts(ts)["taipei"], f"{minted_from_counter:,}", f"{valid:,}")
                )
                if layout_confirmed_v6 and minted_from_counter >= 140_000
                else (
                    "Do not use「14 萬」wording at this snapshot: V6 layout was not confirmed, so minted-from-slot-0 is not an authoritative ever-minted count."
                    if not layout_confirmed_v6
                    else f"Do not use「14 萬」wording at this snapshot: ever-minted is {minted_from_counter:,}, which is below 140,000."
                )
            ),
            "not_supported": [
                "exactly 140,000 SBTs or identities",
                "140,000 unique verified humans / unique people / 14 萬個已驗證真人",
                "equating holder addresses with unique natural persons",
            ],
        },
    }

    if log_result:
        if layout_confirmed_v6:
            log_result["complete_versus_state"] = log_result["mint_transfer_events"] == minted_from_counter
            log_result["mint_event_gap_versus_currentTokenId"] = minted_from_counter - log_result["mint_transfer_events"]
            log_result["authoritative_minted_source"] = (
                "storage slot 0 _currentTokenId - 1, cross-checked with totalSupply"
                + (" and a complete ownerOf enumeration" if enum_result and enum_result.get("existing_tokens") == total_supply else "")
            )
        else:
            log_result["complete_versus_state"] = None
            log_result["mint_event_gap_versus_currentTokenId"] = None
            log_result["authoritative_minted_source"] = (
                "withheld: V6 layout was not confirmed, so slot 0 is not an authoritative minted source"
            )
        log_result["limitation"] = (
            "Explorer getLogs can silently cap or under-return windows. Log totals are retrieved-only and "
            "must not be used as the minted or holder count unless they agree with contract state. "
            "Zero burns or peer-to-peer transfers in the retrieved set are statements about that set only."
        )
        snapshot["cross_checks"]["transfer_logs"] = log_result
        snapshot["cross_checks"]["log_vs_state"] = {
            "mints_match_counter": (log_result["mint_transfer_events"] == minted_from_counter) if layout_confirmed_v6 else None,
            "burns_match_gap": (log_result["burn_transfer_events"] == burned_from_counter) if layout_confirmed_v6 else None,
            "peer_to_peer_transfer_events_retrieved": log_result["peer_to_peer_transfer_events"],
            "valid_from_retrieved_logs": log_result["mint_transfer_events"] - log_result["burn_transfer_events"],
            "holders_sha256_match": (
                None
                if not enum_result
                else log_result.get("holders_sha256_from_logs") == enum_result.get("holders_sha256")
            ),
            "authoritative": "state_and_ownerOf_enumeration",
        }

    if enum_result and enum_result.get("existing_tokens") != total_supply:
        snapshot["counts"]["unique_holder_addresses"] = None
        snapshot["cross_checks"]["enumeration_authoritative"] = False
        eip(
            f"ERROR: ownerOf existing={enum_result.get('existing_tokens')} != totalSupply={total_supply}; "
            "holder count withheld"
        )
        Path(args.out).write_text(json.dumps(snapshot, indent=2) + "\n")
        return 2
    elif enum_result:
        snapshot["cross_checks"]["enumeration_authoritative"] = True

    os.makedirs(os.path.dirname(os.path.abspath(args.out)) or ".", exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(snapshot, f, indent=2)
        f.write("\n")
    eip(f"wrote {args.out}")
    print(json.dumps({
        "block": bn,
        "total_ever_minted_sbt": minted_from_counter if layout_confirmed_v6 else None,
        "currently_valid_sbt": valid,
        "unique_holder_addresses": (enum_result or {}).get("unique_holder_addresses"),
        "burns": burned_from_counter if layout_confirmed_v6 else None,
        "minted_from_slot0_raw": minted_from_counter,
        "minted_from_slot0_authoritative": layout_confirmed_v6,
        "logs": {k: log_result[k] for k in ("mint_transfer_events", "burn_transfer_events", "peer_to_peer_transfer_events") } if log_result else None,
        "out": args.out,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

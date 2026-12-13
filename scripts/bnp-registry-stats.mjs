#!/usr/bin/env node
// Read-only observability & event-replay tool for BusinessNetworkRegistry (BNP EVM reference).
// Zero dependencies (Node >= 18). Read-only: only eth_* read calls, no signing, no writes.
//
//   node scripts/bnp-registry-stats.mjs --contract 0x... [--rpc URL] [--from-block N] [--to-block latest] [--initial-issuer 0x...] [--now UNIX_SEC] [--out stats.json]
//
// Why this exists: BusinessNetworkRegistry has no on-chain counters/enumeration, emits no event on
// initial deployment for `issuer`, emits no event on member expiry, and silently invalidates offers
// on issuer rotation, expiry, suspend/revoke, or non-extending renewal. This script decodes logs
// and replays the contract rules to produce accurate counts and diagnostics.
import { writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const KIND = Object.freeze({ 0: "None", 1: "Human", 2: "Enterprise" });

export const TOPIC = Object.freeze({
  IssuerChanged: "0x272f61645a658e3956eb68b87fd88beff75dfc0d6ab608e4ddee3d3ed6a0af81",            // IssuerChanged(address,uint64)
  EnrollmentOffered: "0x63b0f2a95c5cdb16e467de2f31b266f27ebe7aff5978229477996b86b075c265",        // EnrollmentOffered(bytes32,address,uint8,uint64,uint64)
  Registered: "0x588e2e1986db0510c529f405f103e1b993e72e07467df23bffbb751468d45db9",               // Registered(bytes32,address,uint8,uint64,uint64)
  Revoked: "0xe5af7daed5ab2a2dc5f98d53619f05089c0c14d11a6621f6b906a2366c9a7ab3",                  // Revoked(bytes32)
  Suspended: "0x5cc1ddb624837dd7db35ce0d5c9a7f3596ffe54b069c67fea6d9e39de2bcab78",                // Suspended(bytes32)
  OwnershipTransferred: "0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0",     // OwnershipTransferred(address,address)
  OwnershipTransferStarted: "0x38d16b8cac22d99fc7c124b9cd0de2d3fa1faef420bfe791d8c362d765e22700"  // OwnershipTransferStarted(address,address)
});

export const SEL = Object.freeze({
  owner: "0x8da5cb5b",
  pendingOwner: "0xe30c3978",
  issuer: "0x1d143848",
  issuerEpoch: "0x91cb6a23",
  isActive: "0x5c36901c",
  offers: "0x474d3ff0",
  records: "0x01e64725"
});

const NAME_BY_TOPIC = Object.fromEntries(Object.entries(TOPIC).map(([k, v]) => [v, k]));

const hex = n => "0x" + BigInt(n).toString(16);
const num = h => Number(BigInt(h));
const addr = w => "0x" + String(w).slice(-40).toLowerCase();
const word = (dataHex, idx) => {
  const body = String(dataHex ?? "0x").replace(/^0x/, "");
  const chunk = body.slice(idx * 64, idx * 64 + 64);
  if (chunk.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(chunk)) {
    throw new Error(`invalid log data at word ${idx}`);
  }
  return chunk;
};
const uintWord = (dataHex, idx) => Number(BigInt("0x" + word(dataHex, idx)));
const iso = s => new Date(s * 1000).toISOString();

const requireTopic = (l, idx, eventName) => {
  const t = l?.topics?.[idx];
  if (typeof t !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(t)) {
    throw new Error(`${eventName} log missing or invalid topic[${idx}]`);
  }
  return t;
};

export function sanitizeRpcUrl(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.trim() === "") {
    throw new Error("RPC URL must be a non-empty http(s) URL");
  }
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new Error("invalid RPC URL");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error(`unsupported RPC URL protocol: ${u.protocol}`);
  }
  const hasPath = u.pathname && u.pathname !== "/";
  return `${u.protocol}//${u.host}${hasPath ? "/***" : ""}`;
}

function parseNonNegInt(raw, flagName) {
  if (typeof raw === "boolean" || String(raw).trim() === "") {
    throw new Error(`${flagName} must be a non-negative integer`);
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new Error(`${flagName} must be a non-negative safe integer`);
  }
  return n;
}

export const USAGE = `Usage: node scripts/bnp-registry-stats.mjs --contract <0x...> [options]

Options:
  --contract <addr>        BusinessNetworkRegistry contract address (required)
  --rpc <url>              JSON-RPC URL (default: $RPC_URL or https://bsc-rpc.publicnode.com)
  --from-block <n>         Start block number (default: 0)
  --to-block <n|latest>    End block number or "latest" (default: latest)
  --initial-issuer <addr>  Initial issuer address if not inferable from logs
  --now <unix-sec>         Evaluation timestamp in seconds (default: toBlock timestamp)
  --out <file>             Write JSON report to file instead of stdout
  -h, --help               Show this help message`;

export function parseCliArgs(argv = process.argv.slice(2), env = process.env) {
  if (argv.includes("--help") || argv.includes("-h")) {
    return { help: true };
  }
  const getVal = (name, dflt) => {
    const i = argv.indexOf(name);
    if (i < 0) return dflt;
    const val = argv[i + 1];
    if (val === undefined || val.startsWith("--")) {
      throw new Error(`${name} requires a value`);
    }
    return val;
  };

  const contract = getVal("--contract", "");
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(contract))) {
    throw new Error("--contract <0x40-hex-address> is required for live RPC scan");
  }
  const initialIssuerRaw = getVal("--initial-issuer", "");
  if (initialIssuerRaw !== "" && !/^0x[0-9a-fA-F]{40}$/.test(String(initialIssuerRaw))) {
    throw new Error("--initial-issuer must be a 0x40-hex address");
  }
  const initialIssuer = initialIssuerRaw ? initialIssuerRaw.toLowerCase() : null;

  const rpcUrl = getVal("--rpc", env.RPC_URL || "https://bsc-rpc.publicnode.com");
  sanitizeRpcUrl(rpcUrl);

  const out = getVal("--out", "");
  if (out !== "" && out.trim() === "") {
    throw new Error("--out must be a non-empty file path");
  }

  const fromBlock = parseNonNegInt(getVal("--from-block", "0"), "--from-block");
  const toArg = getVal("--to-block", "latest");
  let toBlock = "latest";
  if (toArg !== "latest") {
    toBlock = parseNonNegInt(toArg, "--to-block");
    if (toBlock < fromBlock) {
      throw new Error("--to-block must be >= --from-block");
    }
  }

  const nowRaw = getVal("--now", null);
  const nowSec = nowRaw === null ? null : parseNonNegInt(nowRaw, "--now");

  return { help: false, contract: contract.toLowerCase(), initialIssuer, rpcUrl, out, fromBlock, toBlock, nowSec };
}

export function decodeLog(l, ts = 0, from = null) {
  if (!l || typeof l !== "object") throw new Error("log entry must be an object");
  if (!Number.isFinite(ts) || ts < 0) throw new Error("timestamp must be a non-negative finite number");
  const topic0 = String(l.topics?.[0] ?? "").toLowerCase();
  const name = NAME_BY_TOPIC[topic0] ?? "Unknown";
  const e = {
    event: name,
    txHash: l.transactionHash ?? null,
    blockNumber: l.blockNumber != null ? num(l.blockNumber) : null,
    logIndex: l.logIndex != null ? num(l.logIndex) : null,
    time: iso(ts),
    timestamp: ts,
    txFrom: from
  };

  if (name === "IssuerChanged") {
    e.issuer = addr(requireTopic(l, 1, name));
    e.epoch = uintWord(l.data, 0);
  } else if (name === "EnrollmentOffered" || name === "Registered") {
    const kindCode = uintWord(l.data, 0);
    e.id = requireTopic(l, 1, name).toLowerCase();
    e.controller = addr(requireTopic(l, 2, name));
    e.kindCode = kindCode;
    e.kind = KIND[kindCode] ?? `Unknown(${kindCode})`;
    e.validUntil = uintWord(l.data, 1);
    e.epoch = uintWord(l.data, 2);
  } else if (name === "Revoked" || name === "Suspended") {
    e.id = requireTopic(l, 1, name).toLowerCase();
  } else if (name === "OwnershipTransferred" || name === "OwnershipTransferStarted") {
    e.previousOwner = addr(requireTopic(l, 1, name));
    e.newOwner = addr(requireTopic(l, 2, name));
  } else {
    e.topic0 = topic0 || null;
  }
  return e;
}

export function replayRegistryEvents(events, { nowSec = Math.floor(Date.now() / 1000), initialIssuer = null, initialEpoch = 1, onChainEpoch = null } = {}) {
  let issuer = initialIssuer ? initialIssuer.toLowerCase() : null;
  let issuerEpoch = Number.isInteger(initialEpoch) && initialEpoch >= 1 ? initialEpoch : 1;
  let issuerRotations = 0;
  let owner = null;
  let pendingOwner = null;

  const offers = new Map();
  const records = new Map();
  const silentInvalidations = [];
  const reasonCounts = { replaced: 0, issuer_rotated: 0, revoked: 0, suspended: 0, expired: 0, non_extending_renewal: 0 };
  const eventCounts = { IssuerChanged: 0, EnrollmentOffered: 0, Registered: 0, Revoked: 0, Suspended: 0, Unknown: 0 };

  const dropOffer = (id, reason, atEvent) => {
    const prev = offers.get(id);
    if (!prev) return;
    offers.delete(id);
    reasonCounts[reason]++;
    silentInvalidations.push({ id, reason, offerEpoch: prev.epoch, offerValidUntil: prev.validUntil, atBlock: atEvent.blockNumber, txHash: atEvent.txHash });
  };

  const invalidateStaleEpochOffers = (atEvent) => {
    for (const [id, o] of [...offers.entries()]) {
      if (o.epoch !== issuerEpoch) dropOffer(id, "issuer_rotated", atEvent);
    }
  };

  for (const e of events) {
    if (e.event in eventCounts) eventCounts[e.event]++;

    if (e.event === "OwnershipTransferred") {
      owner = e.newOwner;
      pendingOwner = null;
    } else if (e.event === "OwnershipTransferStarted") {
      pendingOwner = e.newOwner;
    } else if (e.event === "IssuerChanged") {
      issuer = e.issuer;
      issuerEpoch = e.epoch;
      issuerRotations++;
      invalidateStaleEpochOffers(e);
    } else if (e.event === "EnrollmentOffered") {
      if (Number.isInteger(e.epoch) && e.epoch > issuerEpoch) {
        issuerEpoch = e.epoch;
        invalidateStaleEpochOffers(e);
      }
      if (offers.has(e.id)) dropOffer(e.id, "replaced", e);
      offers.set(e.id, {
        id: e.id,
        controller: e.controller,
        kind: e.kind,
        kindCode: e.kindCode,
        validUntil: e.validUntil,
        epoch: e.epoch,
        blockNumber: e.blockNumber,
        txHash: e.txHash
      });
    } else if (e.event === "Registered") {
      if (Number.isInteger(e.epoch) && e.epoch > issuerEpoch) {
        issuerEpoch = e.epoch;
        invalidateStaleEpochOffers(e);
      }
      offers.delete(e.id);
      records.set(e.id, {
        id: e.id,
        controller: e.controller,
        kind: e.kind,
        kindCode: e.kindCode,
        validUntil: e.validUntil,
        epoch: e.epoch,
        revoked: false,
        suspended: false,
        blockNumber: e.blockNumber,
        txHash: e.txHash
      });
    } else if (e.event === "Revoked") {
      const r = records.get(e.id);
      if (r) { r.revoked = true; r.suspended = false; }
      dropOffer(e.id, "revoked", e);
    } else if (e.event === "Suspended") {
      const r = records.get(e.id);
      if (r) r.suspended = true;
      dropOffer(e.id, "suspended", e);
    }
  }

  if (Number.isInteger(onChainEpoch) && onChainEpoch > issuerEpoch) {
    issuerEpoch = onChainEpoch;
  }

  // Evaluate remaining offers against nowSec and existing records (mirrors acceptEnrollment L73-L80).
  const pendingAcceptableOffers = [];
  const unacceptableOffers = [];
  for (const o of offers.values()) {
    const r = records.get(o.id);
    let invalidReason = null;
    if (o.epoch !== issuerEpoch) invalidReason = "issuer_rotated";
    else if (o.validUntil <= nowSec) invalidReason = "expired";
    else if (r && r.revoked) invalidReason = "revoked";
    else if (r && !r.suspended && r.validUntil >= o.validUntil) invalidReason = "non_extending_renewal";

    if (invalidReason) {
      reasonCounts[invalidReason]++;
      unacceptableOffers.push({ ...o, invalidReason });
    } else {
      pendingAcceptableOffers.push(o);
    }
  }

  // Classify records at nowSec (mirrors isActive L86-L89).
  const classifiedRecords = [];
  let activeHuman = 0;
  let activeEnterprise = 0;
  let expiredRecords = 0;
  let suspendedRecords = 0;
  let revokedRecords = 0;

  for (const r of records.values()) {
    let status;
    if (r.revoked) { status = "revoked"; revokedRecords++; }
    else if (r.suspended) { status = "suspended"; suspendedRecords++; }
    else if (r.validUntil <= nowSec) { status = "expired"; expiredRecords++; }
    else {
      status = "active";
      if (r.kind === "Human") activeHuman++;
      else if (r.kind === "Enterprise") activeEnterprise++;
    }
    classifiedRecords.push({ ...r, status, isActive: status === "active" });
  }

  const activeRecords = activeHuman + activeEnterprise;
  const warnings = [];
  if (issuer === null) warnings.push("Initial issuer is unknown from events alone (no IssuerChanged emitted in constructor); pass --initial-issuer or query issuer() on-chain.");
  if (unacceptableOffers.length > 0) warnings.push(`${unacceptableOffers.length} stored offer(s) cannot be accepted (expired or non-extending renewal) and emitted no cancellation event.`);
  if (expiredRecords > 0) warnings.push(`${expiredRecords} record(s) expired silently without on-chain events.`);
  if (eventCounts.Unknown > 0) warnings.push(`${eventCounts.Unknown} unknown log event(s) encountered.`);

  return {
    nowSec,
    nowIso: iso(nowSec),
    state: {
      owner,
      pendingOwner,
      issuer,
      issuerEpoch,
      issuerRotations
    },
    counts: {
      totalEvents: events.length,
      unknownEvents: eventCounts.Unknown,
      issuerRotations,
      offersEmitted: eventCounts.EnrollmentOffered,
      registeredEvents: eventCounts.Registered,
      revokedEvents: eventCounts.Revoked,
      suspendedEvents: eventCounts.Suspended,
      pendingAcceptableOffers: pendingAcceptableOffers.length,
      unacceptableStoredOffers: unacceptableOffers.length,
      silentlyInvalidatedOffersTotal: silentInvalidations.length + unacceptableOffers.length,
      totalRecords: classifiedRecords.length,
      activeRecords,
      activeHuman,
      activeEnterprise,
      expiredRecords,
      suspendedRecords,
      revokedRecords
    },
    diagnostics: {
      issuerKnown: issuer !== null,
      silentOfferInvalidationsByReason: reasonCounts,
      unacceptableOfferIds: unacceptableOffers.map(o => o.id),
      warnings
    },
    pendingAcceptableOffers,
    unacceptableOffers,
    silentInvalidations,
    records: classifiedRecords
  };
}

let rpcId = 0;
const NON_RETRYABLE_HTTP = new Set([400, 401, 403, 404]);

export async function rpc(rpcUrl, method, params, opts = {}) {
  const { tries = 4, timeoutMs = 15_000, backoffMs = 400 } =
    typeof opts === "number" ? { tries: opts } : opts;

  for (let a = 0; ; a++) {
    try {
      const res = await fetch(rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method, params }),
        signal: AbortSignal.timeout(timeoutMs)
      });
      if (!res.ok) {
        const err = new Error(`RPC HTTP ${res.status} for ${method}`);
        err.httpStatus = res.status;
        if (NON_RETRYABLE_HTTP.has(res.status)) err.nonRetryable = true;
        throw err;
      }
      const j = await res.json();
      if (!j || typeof j !== "object") {
        throw new Error(`Invalid JSON-RPC response for ${method}`);
      }
      if (j.error) {
        throw Object.assign(new Error(j.error.message || `RPC error ${j.error.code}`), { rpcError: j.error });
      }
      if (j.result === undefined) {
        throw new Error(`Missing JSON-RPC result for ${method}`);
      }
      return j.result;
    } catch (e) {
      if (e.rpcError || e.nonRetryable || a >= tries - 1) {
        if (e.name === "TimeoutError" || e.name === "AbortError") {
          throw new Error(`RPC timeout after ${timeoutMs}ms for ${method}`, { cause: e });
        }
        throw e;
      }
      await new Promise(r => setTimeout(r, backoffMs * 2 ** a));
    }
  }
}

export async function getLogsAdaptive(rpcUrl, contract, from, to, out, rpcOpts) {
  try {
    const logs = await rpc(rpcUrl, "eth_getLogs", [{ address: contract, fromBlock: hex(from), toBlock: hex(to) }], rpcOpts);
    if (!Array.isArray(logs)) {
      throw Object.assign(new Error("eth_getLogs returned non-array result"), { nonRetryable: true });
    }
    out.push(...logs);
  } catch (e) {
    if (e.nonRetryable || e.rpcError?.code === -32601 || to <= from) throw e;
    const mid = Math.floor((from + to) / 2);
    await getLogsAdaptive(rpcUrl, contract, from, mid, out, rpcOpts);
    await getLogsAdaptive(rpcUrl, contract, mid + 1, to, out, rpcOpts);
  }
}

const isAddress = v => /^0x[0-9a-fA-F]{40}$/.test(String(v ?? ""));

export function parseArgs(argv = process.argv.slice(2), env = process.env) {
  if (argv.includes("--help") || argv.includes("-h")) return { help: true };

  const take = (flag, dflt) => {
    const i = argv.indexOf(flag);
    if (i < 0) return dflt;
    const val = argv[i + 1];
    if (val === undefined || val.startsWith("--")) throw new Error(`${flag} requires a value`);
    return val;
  };
  const nonNegInt = (flag, raw) => {
    if (!/^\d+$/.test(String(raw))) throw new Error(`${flag} must be a non-negative integer`);
    return Number(raw);
  };

  const contract = take("--contract", "");
  if (!isAddress(contract)) throw new Error("--contract <0x40-hex-address> is required for live RPC scan");

  const initialIssuerRaw = take("--initial-issuer", null);
  if (initialIssuerRaw !== null && !isAddress(initialIssuerRaw)) {
    throw new Error("--initial-issuer must be a 0x40-hex address");
  }

  const fromBlock = nonNegInt("--from-block", take("--from-block", "0"));
  const toArg = take("--to-block", "latest");
  if (toArg !== "latest") {
    const toBlockNum = nonNegInt("--to-block", toArg);
    if (fromBlock > toBlockNum) {
      throw new Error(`--from-block (${fromBlock}) must be <= --to-block (${toBlockNum})`);
    }
  }

  const nowRaw = take("--now", null);
  const nowSec = nowRaw !== null ? nonNegInt("--now", nowRaw) : null;

  return {
    help: false,
    contract: contract.toLowerCase(),
    rpcUrl: take("--rpc", env.RPC_URL || "https://bsc-rpc.publicnode.com"),
    out: take("--out", ""),
    fromBlock,
    toArg,
    initialIssuer: initialIssuerRaw ? initialIssuerRaw.toLowerCase() : null,
    nowSec
  };
}

export function buildStatsReport({
  rpcUrl,
  chainId,
  contract,
  fromBlock,
  toBlock,
  onChainSnapshot,
  events,
  nowSec,
  initialIssuer = null,
  generatedAt = new Date().toISOString()
}) {
  // If no explicit initialIssuer was given and on-chain issuerEpoch is still 1 (never rotated),
  // onChainSnapshot.issuer is the initial issuer.
  const effectiveInitialIssuer =
    initialIssuer ?? (onChainSnapshot.issuerEpoch === 1 ? onChainSnapshot.issuer : null);
  const summary = replayRegistryEvents(events, { nowSec, initialIssuer: effectiveInitialIssuer });

  const snapshotIssuer = onChainSnapshot.issuer ? onChainSnapshot.issuer.toLowerCase() : null;
  if (summary.state.issuer !== null && snapshotIssuer !== null && summary.state.issuer !== snapshotIssuer) {
    summary.diagnostics.warnings.push(
      `Replayed issuer (${summary.state.issuer}) differs from on-chain issuer (${snapshotIssuer}); check --from-block.`
    );
  }
  if (summary.state.issuerEpoch !== onChainSnapshot.issuerEpoch) {
    summary.diagnostics.warnings.push(
      `Replayed issuerEpoch (${summary.state.issuerEpoch}) differs from on-chain issuerEpoch (${onChainSnapshot.issuerEpoch}); check --from-block.`
    );
  }

  return {
    schema: "bnp-registry-stats/v1",
    generatedAt,
    rpc: rpcUrl.replace(/\/\/[^/@]*@/, "//***@"),
    chainId,
    contract: contract.toLowerCase(),
    scannedBlocks: { from: fromBlock, to: toBlock },
    onChainSnapshot,
    ...summary
  };
}

const requireWordResult = (res, label, contract) => {
  if (typeof res !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(res)) {
    throw new Error(
      `eth_call ${label} returned empty or invalid word (${String(res)}); verify --contract ${contract} is a deployed BusinessNetworkRegistry`
    );
  }
  return res;
};

const requireBlock = (block, blockTag) => {
  if (!block || typeof block !== "object" || block.timestamp == null) {
    throw new Error(`eth_getBlockByNumber(${blockTag}) returned null or missing timestamp`);
  }
  return block;
};

async function main() {
  const opts = parseCliArgs();
  if (opts.help) {
    console.log(USAGE);
    return;
  }

  const chainId = num(await rpc(opts.rpcUrl, "eth_chainId", []));
  const latest = num(await rpc(opts.rpcUrl, "eth_blockNumber", []));
  const toBlock = opts.toBlock === "latest" ? latest : Math.min(latest, opts.toBlock);
  if (opts.fromBlock > toBlock) {
    throw new Error(`--from-block (${opts.fromBlock}) exceeds target block (${toBlock})`);
  }
  const latestBlock = requireBlock(
    await rpc(opts.rpcUrl, "eth_getBlockByNumber", [hex(toBlock), false]),
    toBlock
  );
  const nowSec = opts.nowSec ?? num(latestBlock.timestamp);

  const call = (sel, blockTag = hex(toBlock)) => rpc(opts.rpcUrl, "eth_call", [{ to: opts.contract, data: sel }, blockTag]);
  const [onChainOwner, onChainIssuer, onChainEpoch] = await Promise.all([
    call(SEL.owner).then(r => addr(requireWordResult(r, "owner()", opts.contract))),
    call(SEL.issuer).then(r => addr(requireWordResult(r, "issuer()", opts.contract))),
    call(SEL.issuerEpoch).then(r => num(requireWordResult(r, "issuerEpoch()", opts.contract)))
  ]);

  const raw = [];
  for (let from = opts.fromBlock; from <= toBlock; from += 10000) {
    await getLogsAdaptive(opts.rpcUrl, opts.contract, from, Math.min(from + 9999, toBlock), raw);
  }
  raw.sort((a, b) => num(a.blockNumber) - num(b.blockNumber) || num(a.logIndex) - num(b.logIndex));

  const blockTime = {};
  for (const l of raw) {
    const bn = num(l.blockNumber);
    if (!(bn in blockTime)) {
      const blk = requireBlock(
        await rpc(opts.rpcUrl, "eth_getBlockByNumber", [l.blockNumber, false]),
        bn
      );
      blockTime[bn] = num(blk.timestamp);
    }
  }
  const events = raw.map(l => decodeLog(l, blockTime[num(l.blockNumber)], null));
  const result = buildStatsReport({
    rpcUrl: sanitizeRpcUrl(opts.rpcUrl),
    chainId,
    contract: opts.contract,
    fromBlock: opts.fromBlock,
    toBlock,
    onChainSnapshot: { owner: onChainOwner, issuer: onChainIssuer, issuerEpoch: onChainEpoch },
    events,
    nowSec,
    initialIssuer: opts.initialIssuer
  });

  const text = JSON.stringify(result, null, 2);
  if (opts.out) writeFileSync(opts.out, text + "\n");
  else console.log(text);

  console.error(
    `active=${result.counts.activeRecords} (human=${result.counts.activeHuman}, enterprise=${result.counts.activeEnterprise}) ` +
    `expired=${result.counts.expiredRecords} suspended=${result.counts.suspendedRecords} revoked=${result.counts.revokedRecords} ` +
    `pendingOffers=${result.counts.pendingAcceptableOffers} silentInvalid=${result.counts.silentlyInvalidatedOffersTotal} epoch=${onChainEpoch}`
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(e => { console.error("FAILED:", e.message); process.exit(1); });
}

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
const requireHexInt = (h, label) => {
  if (typeof h !== "string" || !/^0x[0-9a-fA-F]+$/.test(h)) {
    throw new Error(`${label} must be a 0x-hex integer (got ${String(h)})`);
  }
  const n = Number(BigInt(h));
  if (!Number.isSafeInteger(n)) {
    throw new Error(`${label} exceeds safe integer range`);
  }
  return n;
};
const addr = w => "0x" + String(w).slice(-40).toLowerCase();
const word = (dataHex, idx) => {
  const body = String(dataHex ?? "0x").replace(/^0x/, "");
  const chunk = body.slice(idx * 64, idx * 64 + 64);
  if (chunk.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(chunk)) {
    throw new Error(`invalid or short log data at word ${idx}`);
  }
  return chunk;
};
const uintWord = (dataHex, idx) => {
  const n = Number(BigInt("0x" + word(dataHex, idx)));
  if (!Number.isSafeInteger(n)) {
    throw new Error(`log data word ${idx} exceeds safe integer range`);
  }
  return n;
};
const iso = s => new Date(s * 1000).toISOString();

const requireTopic = (l, idx, eventName) => {
  const t = l?.topics?.[idx];
  if (typeof t !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(t)) {
    throw new Error(`${eventName} log missing or invalid topic[${idx}]`);
  }
  return t;
};

const hasAddressPadding = word => /^0x0{24}/.test(word);

const requireAddressTopic = (l, idx, eventName) => {
  const t = requireTopic(l, idx, eventName);
  if (!hasAddressPadding(t)) {
    throw new Error(`${eventName} log invalid address padding in topic[${idx}]`);
  }
  return addr(t);
};

export function sanitizeRpcUrl(rawUrl) {
  const raw = String(rawUrl ?? "");
  try {
    const u = new URL(raw);
    const hadAuth = u.username !== "" || u.password !== "";
    u.username = "";
    u.password = "";
    u.hash = "";
    const redactedPath = u.pathname.replace(/\/(v2|v3|apikey|api-key)\/[^/]+/gi, "/$1/***");
    const hostPart = hadAuth ? `***@${u.host}` : u.host;
    const pathPart = redactedPath === "/" && !raw.split(/[?#]/)[0].endsWith("/") ? "" : redactedPath;
    const queryKeys = [...u.searchParams.keys()];
    const queryPart = queryKeys.length > 0
      ? "?" + queryKeys.map(k => `${encodeURIComponent(k)}=***`).join("&")
      : "";
    return `${u.protocol}//${hostPart}${pathPart}${queryPart}`;
  } catch {
    return raw.replace(/\/\/[^/@]*@/, "//***@").replace(/[?#].*$/, "");
  }
}

function validateHttpUrl(rawUrl) {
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
}

function parseNonNegInt(raw, flagName) {
  if (typeof raw === "boolean" || !/^\d+$/.test(String(raw))) {
    throw new Error(`${flagName} must be a non-negative integer`);
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n)) {
    throw new Error(`${flagName} must be a non-negative safe integer`);
  }
  return n;
}

export const USAGE = `Usage: node scripts/bnp-registry-stats.mjs --contract <0x...> [options]

Options:
  --contract <addr>        BusinessNetworkRegistry contract address (required)
  --rpc <url>              JSON-RPC URL (default: $RPC_URL or https://bsc-rpc.publicnode.com)
  --from-block <n>         Start block number (default: 0)
  --to-block <n|latest>    Inclusive end block, capped at the node's latest block (default: latest)
  --initial-issuer <addr>  Initial issuer address if not inferable from logs
  --now <unix-sec>         Override expiry evaluation time without changing the scan range (default: last scanned block's timestamp)
  --out <file>             Write JSON report to file instead of stdout
  -h, --help               Show this help message`;

export function parseCliArgs(argv = process.argv.slice(2), env = process.env) {
  if (!Array.isArray(argv)) {
    throw new Error("argv must be an array");
  }
  if (argv.includes("--help") || argv.includes("-h")) {
    return { help: true };
  }
  const seen = new Set();
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith("-")) {
      throw new Error(`unexpected positional argument: ${token}`);
    }
    if (!VALUE_FLAGS.has(token)) {
      throw new Error(`unknown option: ${token}`);
    }
    if (seen.has(token)) {
      throw new Error(`duplicate option: ${token}`);
    }
    seen.add(token);
    const val = argv[i + 1];
    if (val === undefined || val.startsWith("--")) {
      throw new Error(`${token} requires a value`);
    }
    i++;
  }

  const getVal = (name, dflt) => {
    const i = argv.indexOf(name);
    if (i < 0) return dflt;
    return argv[i + 1];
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

  const rpcUrl = getVal("--rpc", env?.RPC_URL || "https://bsc-rpc.publicnode.com");
  validateHttpUrl(rpcUrl);

  const out = getVal("--out", null);
  if (out !== null && out.trim() === "") {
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

  return { help: false, contract: contract.toLowerCase(), initialIssuer, rpcUrl, out: out ?? "", fromBlock, toBlock, nowSec };
}

export function decodeLog(l, ts = 0, from = null) {
  if (!l || typeof l !== "object") throw new Error("log must be an object");
  if (!Number.isFinite(ts) || ts < 0) throw new Error("timestamp must be a non-negative finite number");
  const topic0 = String(l.topics?.[0] ?? "").toLowerCase();
  const name = NAME_BY_TOPIC[topic0] ?? "Unknown";
  const e = {
    event: name,
    txHash: l.transactionHash ?? null,
    blockNumber: l.blockNumber != null ? requireHexInt(l.blockNumber, "log.blockNumber") : null,
    logIndex: l.logIndex != null ? requireHexInt(l.logIndex, "log.logIndex") : null,
    time: iso(ts),
    timestamp: ts,
    txFrom: from
  };

  if (name === "IssuerChanged") {
    e.issuer = requireAddressTopic(l, 1, name);
    e.epoch = uintWord(l.data, 0);
  } else if (name === "EnrollmentOffered" || name === "Registered") {
    const kindCode = uintWord(l.data, 0);
    e.id = requireTopic(l, 1, name).toLowerCase();
    e.controller = requireAddressTopic(l, 2, name);
    e.kindCode = kindCode;
    e.kind = KIND[kindCode] ?? `Unknown(${kindCode})`;
    e.validUntil = uintWord(l.data, 1);
    e.epoch = uintWord(l.data, 2);
  } else if (name === "Revoked" || name === "Suspended") {
    e.id = requireTopic(l, 1, name).toLowerCase();
  } else if (name === "OwnershipTransferred" || name === "OwnershipTransferStarted") {
    e.previousOwner = requireAddressTopic(l, 1, name);
    e.newOwner = requireAddressTopic(l, 2, name);
  } else {
    e.topic0 = topic0 || null;
  }
  return e;
}

export function replayRegistryEvents(events, opts = {}) {
  return replayEvents(events, opts, 1);
}

function replayEvents(events, opts, snapshotEpoch) {
  const { nowSec = Math.floor(Date.now() / 1000), initialIssuer = null, initialEpoch = 1, onChainEpoch = null } = opts ?? {};
  if (!Array.isArray(events)) {
    throw new Error("events must be an array");
  }
  if (typeof nowSec !== "number" || !Number.isFinite(nowSec) || nowSec < 0) {
    throw new Error("nowSec must be a non-negative finite number");
  }
  if (initialIssuer !== null && typeof initialIssuer !== "string") {
    throw new Error("initialIssuer must be a string or null");
  }
  let issuer = initialIssuer ? initialIssuer.toLowerCase() : null;
  let issuerEpoch = Number.isInteger(initialEpoch) && initialEpoch >= 1 ? initialEpoch : 1;
  let issuerRotations = 0;
  let owner = null;
  let pendingOwner = null;

  const offers = new Map();
  const records = new Map();
  const silentInvalidations = [];
  const reasonCounts = { replaced: 0, issuer_rotated: 0, revoked: 0, suspended: 0, expired: 0, non_extending_renewal: 0 };
  const eventCounts = {
    IssuerChanged: 0,
    EnrollmentOffered: 0,
    Registered: 0,
    Revoked: 0,
    Suspended: 0,
    OwnershipTransferred: 0,
    OwnershipTransferStarted: 0,
    Unknown: 0
  };
  const unknownEvents = [];

  const dropOffer = (id, reason, atEvent) => {
    const prev = offers.get(id);
    if (!prev) return;
    offers.delete(id);
    reasonCounts[reason]++;
    silentInvalidations.push({ id, reason, offerEpoch: prev.epoch, offerValidUntil: prev.validUntil, atBlock: atEvent.blockNumber, txHash: atEvent.txHash });
  };

  const invalidateStaleEpochOffers = (atEvent) => {
    for (const [id, o] of offers.entries()) {
      if (o.epoch !== issuerEpoch) dropOffer(id, "issuer_rotated", atEvent);
    }
  };

  const requireEventId = (e) => {
    if (typeof e.id !== "string" || e.id.trim() === "") {
      throw new Error(`${e.event} event missing valid id`);
    }
    return e.id.toLowerCase();
  };
  const requireEventInt = (val, label, min = 0) => {
    if (!Number.isSafeInteger(val) || val < min) {
      throw new Error(`${label} must be a safe integer >= ${min}`);
    }
    return val;
  };
  const normAddr = (v) => (typeof v === "string" ? v.toLowerCase() : (v ?? null));

  for (const e of events) {
    if (!e || typeof e !== "object") {
      throw new Error("event entry must be an object");
    }
    if (e.event in eventCounts) eventCounts[e.event]++;

    if (e.event === "OwnershipTransferred") {
      owner = normAddr(e.newOwner);
      pendingOwner = null;
    } else if (e.event === "OwnershipTransferStarted") {
      // Ownable2Step signals cancellation by nominating the zero address.
      const nominee = normAddr(e.newOwner);
      pendingOwner = nominee === "0x" + "0".repeat(40) ? null : nominee;
    } else if (e.event === "IssuerChanged") {
      if (!Number.isSafeInteger(e.epoch) || e.epoch < 1) {
        throw new Error("IssuerChanged event missing valid epoch");
      }
      issuer = normAddr(e.issuer);
      issuerEpoch = e.epoch;
      issuerRotations++;
      invalidateStaleEpochOffers(e);
    } else if (e.event === "EnrollmentOffered") {
      const id = requireEventId(e);
      const validUntil = requireEventInt(e.validUntil, "EnrollmentOffered event validUntil", 0);
      const epoch = requireEventInt(e.epoch, "EnrollmentOffered event epoch", 1);
      if (epoch > issuerEpoch) {
        issuerEpoch = epoch;
        invalidateStaleEpochOffers(e);
      }
      if (offers.has(id)) dropOffer(id, "replaced", e);
      offers.set(id, {
        id,
        controller: normAddr(e.controller),
        kind: e.kind,
        kindCode: e.kindCode,
        validUntil,
        epoch,
        blockNumber: e.blockNumber,
        txHash: e.txHash
      });
    } else if (e.event === "Registered") {
      const id = requireEventId(e);
      const validUntil = requireEventInt(e.validUntil, "Registered event validUntil", 0);
      const epoch = requireEventInt(e.epoch, "Registered event epoch", 1);
      if (epoch > issuerEpoch) {
        issuerEpoch = epoch;
        invalidateStaleEpochOffers(e);
      }
      offers.delete(id);
      records.set(id, {
        id,
        controller: normAddr(e.controller),
        kind: e.kind,
        kindCode: e.kindCode,
        validUntil,
        epoch,
        revoked: false,
        suspended: false,
        blockNumber: e.blockNumber,
        txHash: e.txHash
      });
    } else if (e.event === "Revoked") {
      const id = requireEventId(e);
      const r = records.get(id);
      if (r) {
        r.revoked = true;
        r.suspended = false;
      } else {
        records.set(id, {
          id,
          controller: null,
          kind: null,
          kindCode: null,
          validUntil: null,
          epoch: null,
          revoked: true,
          suspended: false,
          blockNumber: e.blockNumber ?? null,
          txHash: e.txHash ?? null
        });
      }
      dropOffer(id, "revoked", e);
    } else if (e.event === "Suspended") {
      const id = requireEventId(e);
      const r = records.get(id);
      if (r) {
        r.suspended = true;
      } else {
        records.set(id, {
          id,
          controller: null,
          kind: null,
          kindCode: null,
          validUntil: null,
          epoch: null,
          revoked: false,
          suspended: true,
          blockNumber: e.blockNumber ?? null,
          txHash: e.txHash ?? null
        });
      }
      dropOffer(id, "suspended", e);
    } else if (e.event === "Unknown") {
      unknownEvents.push({
        topic0: e.topic0 ?? null,
        blockNumber: e.blockNumber,
        logIndex: e.logIndex,
        txHash: e.txHash
      });
    }
  }

  if (Number.isInteger(onChainEpoch) && onChainEpoch > issuerEpoch) {
    issuerEpoch = onChainEpoch;
  }

  // Evaluate remaining offers against nowSec and existing records (mirrors acceptEnrollment L73-L80).
  // A newer snapshot rules out stale offers even if the rotation log is missing.
  // Keep the replayed epoch intact for the report's drift warning.
  const offerEpoch = Math.max(issuerEpoch, snapshotEpoch);
  const pendingAcceptableOffers = [];
  const unacceptableOffers = [];
  for (const o of offers.values()) {
    const r = records.get(o.id);
    let invalidReason = null;
    if (o.epoch !== offerEpoch) invalidReason = "issuer_rotated";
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
  if (unacceptableOffers.length > 0) {
    const reasons = [...new Set(unacceptableOffers.map(o => o.invalidReason))].join(", ");
    warnings.push(`${unacceptableOffers.length} stored offer(s) cannot be accepted (${reasons}) and emitted no cancellation event.`);
  }
  if (expiredRecords > 0) warnings.push(`${expiredRecords} record(s) expired silently without on-chain events.`);
  if (eventCounts.Unknown > 0) {
    const first = unknownEvents[0];
    warnings.push(
      `${eventCounts.Unknown} unknown log event(s) encountered (first: topic0=${first.topic0 ?? "none"} block=${first.blockNumber ?? "?"} tx=${first.txHash ?? "?"}).`
    );
  }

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
      ownershipTransferredEvents: eventCounts.OwnershipTransferred,
      ownershipTransferStartedEvents: eventCounts.OwnershipTransferStarted,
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
      unknownEvents,
      warnings
    },
    pendingAcceptableOffers,
    unacceptableOffers,
    silentInvalidations,
    records: classifiedRecords
  };
}

let rpcId = 0;
const RPC_TIMEOUT_MS = 15_000;

function redactRpcSecrets(text, rpcUrl, sanitized) {
  if (typeof text !== "string" || !rpcUrl) return text;
  let out = text.split(rpcUrl).join(sanitized);
  try {
    const u = new URL(rpcUrl);
    if (u.href !== rpcUrl) {
      out = out.split(u.href).join(sanitized);
    }
    if (u.username !== "" || u.password !== "") {
      const auth = u.password !== "" ? `${u.username}:${u.password}@` : `${u.username}@`;
      out = out.split(auth).join("***@");
      const decodedAuth = u.password !== ""
        ? `${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}@`
        : `${decodeURIComponent(u.username)}@`;
      if (decodedAuth !== auth) out = out.split(decodedAuth).join("***@");
    }
    const redactedPath = u.pathname.replace(/\/(v2|v3|apikey|api-key)\/[^/]+/gi, "/$1/***");
    const queryKeys = [...u.searchParams.keys()];
    const redactedQuery = queryKeys.length > 0
      ? "?" + queryKeys.map(k => `${encodeURIComponent(k)}=***`).join("&")
      : "";
    if (u.search !== "" && u.pathname + u.search !== redactedPath + redactedQuery) {
      out = out.split(u.pathname + u.search).join(redactedPath + redactedQuery);
      out = out.split(u.search).join(redactedQuery);
    }
    if (redactedPath !== u.pathname) {
      out = out.split(u.pathname).join(redactedPath);
    }
  } catch {
    // rpcUrl already validated; ignore if unparseable
  }
  return out;
}

function trySetProp(obj, prop, val) {
  try {
    obj[prop] = val;
    return true;
  } catch {
    return false;
  }
}

function sanitizeRpcError(err, rpcUrl) {
  if (!err || !rpcUrl) return err;
  const sanitized = sanitizeRpcUrl(rpcUrl);
  const seen = new Set();
  const queue = [err];
  while (queue.length > 0) {
    const cur = queue.shift();
    if (!cur || typeof cur !== "object" || seen.has(cur)) continue;
    seen.add(cur);
    if (typeof cur.message === "string") {
      const nextMsg = redactRpcSecrets(cur.message, rpcUrl, sanitized);
      if (nextMsg !== cur.message && !trySetProp(cur, "message", nextMsg) && cur === err) {
        const wrapped = new Error(nextMsg, cur.cause !== undefined ? { cause: cur.cause } : undefined);
        wrapped.name = cur.name || "Error";
        for (const k of ["httpStatus", "rpcError", "nonRetryable"]) {
          if (k in cur) wrapped[k] = cur[k];
        }
        err = wrapped;
      }
    }
    if (typeof cur.stack === "string") {
      const nextStack = redactRpcSecrets(cur.stack, rpcUrl, sanitized);
      if (nextStack !== cur.stack) trySetProp(cur, "stack", nextStack);
    }
    if (typeof cur.url === "string") {
      const nextUrl = redactRpcSecrets(cur.url, rpcUrl, sanitized);
      if (nextUrl !== cur.url) trySetProp(cur, "url", nextUrl);
    }
    if (cur.cause && typeof cur.cause === "object") queue.push(cur.cause);
    if (Array.isArray(cur.errors)) {
      for (const inner of cur.errors) {
        if (inner && typeof inner === "object") queue.push(inner);
      }
    }
  }
  return err;
}

export async function rpc(rpcUrl, method, params, opts = {}, fetchImpl = fetch) {
  validateHttpUrl(rpcUrl);
  const { tries = 4, timeoutMs = RPC_TIMEOUT_MS, backoffMs = 400 } =
    typeof opts === "number" ? { tries: opts } : (opts ?? {});
  if (!Number.isSafeInteger(tries) || tries < 1) {
    throw new Error("rpc tries must be a positive safe integer");
  }
  if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error("rpc timeoutMs must be a positive finite number");
  }
  if (typeof backoffMs !== "number" || !Number.isFinite(backoffMs) || backoffMs < 0) {
    throw new Error("rpc backoffMs must be a non-negative finite number");
  }
  for (let a = 0; ; a++) {
    try {
      const res = await fetchImpl(rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method, params }),
        signal: typeof AbortSignal?.timeout === "function" ? AbortSignal.timeout(timeoutMs) : undefined
      });
      if (!res.ok) {
        const nonRetryable = res.status >= 400 && res.status < 500 && res.status !== 429 && res.status !== 408;
        const body = typeof res.text === "function" ? await res.text().catch(() => "") : "";
        throw Object.assign(
          new Error(`RPC HTTP ${res.status} for ${method}${body ? `: ${body.slice(0, 120)}` : ""}`),
          { httpStatus: res.status, nonRetryable }
        );
      }
      const j = await res.json();
      if (!j || typeof j !== "object") {
        throw new Error(`Invalid JSON-RPC response for ${method}`);
      }
      // Some providers include result: null alongside a range error.
      if (j.result != null && Object.hasOwn(j, "error")) {
        throw Object.assign(
          new Error(`Invalid JSON-RPC response for ${method}: both result and error present`),
          { nonRetryable: true }
        );
      }
      if (j.error) {
        throw Object.assign(
          new Error(`RPC ${method} error (${j.error.code ?? "?"}): ${j.error.message || `RPC error ${j.error.code}`}`),
          { rpcError: j.error }
        );
      }
      if (j.result === undefined) {
        throw new Error(`Missing JSON-RPC result for ${method}`);
      }
      return j.result;
    } catch (e) {
      // Let the adaptive scanner narrow a timed-out range before retrying.
      const splitRange = opts?.splitOnGatewayTimeout && e?.httpStatus === 504;
      if (splitRange || e?.rpcError || e?.nonRetryable || a >= tries - 1) {
        const err = (e?.name === "TimeoutError" || e?.name === "AbortError")
          ? new Error(`RPC timeout after ${timeoutMs}ms for ${method}`, { cause: e })
          : (e instanceof Error ? e : new Error(String(e)));
        throw sanitizeRpcError(err, rpcUrl);
      }
      await new Promise(r => setTimeout(r, backoffMs * 2 ** a));
    }
  }
}

const DEFAULT_BLOCK_CONCURRENCY = 8;
const DEFAULT_MAX_LOGS = 100_000;
const RANGE_ERROR_RE = /range|limit|exceed|too many|too wide|too large|more than|response size|timeout|window/i;
const THROTTLE_ERROR_RE = /\b(?:rate[ _-]?limit(?:ed|ing|s)?|too many requests|quota|requests per second)\b/i;

export function isRangeLimitError(err) {
  if (!err) return false;
  if (err.httpStatus === 413 || err.httpStatus === 504) return true;
  if (err.rpcError) {
    // Providers also use -32005 for throttling. Splitting would increase request volume.
    const message = String(err.rpcError.message ?? err.message ?? "");
    if (err.rpcError.code === 429 || THROTTLE_ERROR_RE.test(message)) return false;
    if (err.rpcError.code === -32005) return true;
    return RANGE_ERROR_RE.test(message);
  }
  return false;
}

export async function mapWithConcurrency(items, limit, fn) {
  const concurrency = Math.max(1, Math.min(limit, items.length || 1));
  const results = new Array(items.length);
  let next = 0;
  let failed = false;
  const worker = async () => {
    while (!failed && next < items.length) {
      const idx = next++;
      try {
        results[idx] = await fn(items[idx], idx);
      } catch (err) {
        // Promise.all rejects immediately, but other workers may still be in flight.
        failed = true;
        throw err;
      }
    }
  };
  await Promise.all(Array.from({ length: concurrency }, worker));
  return results;
}

export async function getLogsAdaptive(rpcUrl, contract, from, to, out, opts = {}) {
  const { maxLogs = DEFAULT_MAX_LOGS, rpcFn = rpc, ...rpcOpts } = opts ?? {};
  if (rpcFn === rpc) rpcOpts.splitOnGatewayTimeout = from < to;
  try {
    const logs = await rpcFn(rpcUrl, "eth_getLogs", [{ address: contract, fromBlock: hex(from), toBlock: hex(to) }], rpcOpts);
    if (!Array.isArray(logs)) {
      throw Object.assign(new Error("eth_getLogs returned non-array result"), { nonRetryable: true });
    }
    if (out.length + logs.length > maxLogs) {
      throw Object.assign(new Error(`eth_getLogs exceeded maxLogs limit (${maxLogs})`), { nonRetryable: true });
    }
    // Validate the exact request before combining batches and losing their boundaries.
    for (const log of logs) {
      if (log?.removed === true || log?.blockNumber === undefined) continue;
      const bn = requireHexInt(log.blockNumber, "log.blockNumber");
      if (bn < from || bn > to) {
        throw new Error(`eth_getLogs returned block ${bn} outside scan range [${from}, ${to}]`);
      }
    }
    for (const log of logs) out.push(log);
  } catch (e) {
    if (!isRangeLimitError(e) || to <= from) {
      // Keep the original error for callers, including its retry metadata.
      trySetProp(e, "logRange", { from, to });
      throw e;
    }
    // Adding two safe block numbers can round the midpoint up to the upper bound.
    const mid = from + Math.floor((to - from) / 2);
    const startLength = out.length;
    try {
      await getLogsAdaptive(rpcUrl, contract, from, mid, out, opts);
      await getLogsAdaptive(rpcUrl, contract, mid + 1, to, out, opts);
    } catch (err) {
      // A retry of this range must not duplicate logs from successful subranges.
      out.length = startLength;
      throw err;
    }
  }
}

const isAddress = v => /^0x[0-9a-fA-F]{40}$/.test(String(v ?? ""));

const VALUE_FLAGS = new Set(["--contract", "--rpc", "--from-block", "--to-block", "--initial-issuer", "--now", "--out"]);

export function parseArgs(argv = process.argv.slice(2), env = process.env) {
  if (!Array.isArray(argv)) throw new Error("argv must be an array");
  if (argv.includes("--help") || argv.includes("-h")) return { help: true };

  const seen = new Set();
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith("-")) {
      throw new Error(`unexpected positional argument: ${token}`);
    }
    if (!VALUE_FLAGS.has(token)) {
      throw new Error(`unknown option: ${token}`);
    }
    if (seen.has(token)) {
      throw new Error(`duplicate option: ${token}`);
    }
    seen.add(token);
    const val = argv[i + 1];
    if (val === undefined || val.startsWith("--")) throw new Error(`${token} requires a value`);
    i++;
  }

  const take = (flag, dflt) => {
    const i = argv.indexOf(flag);
    if (i < 0) return dflt;
    return argv[i + 1];
  };
  const nonNegInt = (flag, raw) => {
    if (!/^\d+$/.test(String(raw))) throw new Error(`${flag} must be a non-negative integer`);
    const n = Number(raw);
    if (!Number.isSafeInteger(n)) throw new Error(`${flag} exceeds safe integer range`);
    return n;
  };

  const contract = take("--contract", "");
  if (!isAddress(contract)) throw new Error("--contract <0x40-hex-address> is required for live RPC scan");

  const initialIssuerRaw = take("--initial-issuer", null);
  if (initialIssuerRaw !== null && !isAddress(initialIssuerRaw)) {
    throw new Error("--initial-issuer must be a 0x40-hex address");
  }

  const rpcUrl = take("--rpc", env?.RPC_URL || "https://bsc-rpc.publicnode.com");
  let parsedRpc;
  try {
    parsedRpc = new URL(rpcUrl);
  } catch {
    throw new Error("--rpc must be a valid http(s) URL");
  }
  if (parsedRpc.protocol !== "http:" && parsedRpc.protocol !== "https:") {
    throw new Error("--rpc must use http: or https: protocol");
  }

  const out = take("--out", null);
  if (out !== null && out.trim() === "") {
    throw new Error("--out must be a non-empty file path");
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
    rpcUrl,
    out: out ?? "",
    fromBlock,
    toArg,
    initialIssuer: initialIssuerRaw ? initialIssuerRaw.toLowerCase() : null,
    nowSec
  };
}

export function buildStatsReport(params) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new Error("params must be an object");
  }
  const {
    rpcUrl,
    chainId,
    contract,
    fromBlock,
    toBlock,
    onChainSnapshot: snapshot,
    events,
    nowSec,
    initialIssuer = null,
    generatedAt = new Date().toISOString()
  } = params;
  if (!Number.isSafeInteger(chainId) || chainId < 0) {
    throw new Error("chainId must be a non-negative safe integer");
  }
  if (typeof contract !== "string" || !isAddress(contract)) {
    throw new Error("contract must be a 0x40-hex address");
  }
  if (!Number.isSafeInteger(fromBlock) || fromBlock < 0) {
    throw new Error("fromBlock must be a non-negative safe integer");
  }
  if (!Number.isSafeInteger(toBlock) || toBlock < fromBlock) {
    throw new Error("toBlock must be a safe integer >= fromBlock");
  }
  if (initialIssuer !== null && (typeof initialIssuer !== "string" || !isAddress(initialIssuer))) {
    throw new Error("initialIssuer must be a 0x40-hex address or null");
  }
  if (typeof generatedAt !== "string" || generatedAt.trim() === "") {
    throw new Error("generatedAt must be a non-empty string");
  }
  if (!snapshot || typeof snapshot !== "object" || Array.isArray(snapshot)) {
    throw new Error("onChainSnapshot must be an object");
  }
  const { owner, issuer, issuerEpoch } = snapshot;
  if (typeof owner !== "string" || !isAddress(owner)) {
    throw new Error("onChainSnapshot.owner must be a 0x40-hex address");
  }
  if (typeof issuer !== "string" || !isAddress(issuer)) {
    throw new Error("onChainSnapshot.issuer must be a 0x40-hex address");
  }
  if (!Number.isSafeInteger(issuerEpoch) || issuerEpoch < 1) {
    throw new Error("onChainSnapshot.issuerEpoch must be a positive safe integer");
  }
  // If no explicit initialIssuer was given and on-chain issuerEpoch is still 1 (never rotated),
  // onChainSnapshot.issuer is the initial issuer.
  const effectiveInitialIssuer =
    initialIssuer ?? (issuerEpoch === 1 ? issuer : null);
  const summary = replayEvents(events, { nowSec, initialIssuer: effectiveInitialIssuer }, issuerEpoch);

  const snapshotOwner = owner.toLowerCase();
  if (summary.state.owner !== null && summary.state.owner !== snapshotOwner) {
    summary.diagnostics.warnings.push(
      `Replayed owner (${summary.state.owner}) differs from on-chain owner (${snapshotOwner}); check --from-block.`
    );
  }
  const snapshotIssuer = issuer.toLowerCase();
  if (summary.state.issuer !== null && summary.state.issuer !== snapshotIssuer) {
    summary.diagnostics.warnings.push(
      `Replayed issuer (${summary.state.issuer}) differs from on-chain issuer (${snapshotIssuer}); check --from-block.`
    );
  }
  if (summary.state.issuerEpoch !== issuerEpoch) {
    summary.diagnostics.warnings.push(
      `Replayed issuerEpoch (${summary.state.issuerEpoch}) differs from on-chain issuerEpoch (${issuerEpoch}); check --from-block.`
    );
  }

  return {
    schema: "bnp-registry-stats/v1",
    generatedAt,
    rpc: sanitizeRpcUrl(rpcUrl),
    chainId,
    contract: contract.toLowerCase(),
    scannedBlocks: { from: fromBlock, to: toBlock },
    onChainSnapshot: { owner, issuer, issuerEpoch },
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

const requireAddressResult = (res, label, contract) => {
  const value = requireWordResult(res, label, contract);
  if (!hasAddressPadding(value)) {
    throw new Error(`eth_call ${label} returned invalid address padding`);
  }
  return addr(value);
};

const requireBlock = (block, blockTag) => {
  if (!block || typeof block !== "object" || block.timestamp == null) {
    throw new Error(`eth_getBlockByNumber(${blockTag}) returned null or missing timestamp`);
  }
  if (block.number !== undefined) {
    const number = requireHexInt(block.number, `block[${blockTag}].number`);
    if (number !== blockTag) {
      throw new Error(`eth_getBlockByNumber(${blockTag}) returned block ${number}`);
    }
  }
  return block;
};

async function fetchBlockTimestamp(rpcUrl, bn) {
  let block;
  try {
    block = await rpc(rpcUrl, "eth_getBlockByNumber", [hex(bn), false]);
  } catch (err) {
    throw new Error(`block ${bn}: ${err.message}`, { cause: err });
  }
  return requireHexInt(requireBlock(block, bn).timestamp, `block[${bn}].timestamp`);
}

function sameLogEvent(a, b) {
  const sameHex = (x, y) => x === y ||
    (typeof x === "string" && typeof y === "string" && x.toLowerCase() === y.toLowerCase());
  return sameHex(a.blockHash, b.blockHash) &&
    sameHex(a.transactionHash, b.transactionHash) &&
    sameHex(a.data, b.data) &&
    Array.isArray(a.topics) && Array.isArray(b.topics) &&
    a.topics.length === b.topics.length &&
    a.topics.every((topic, i) => sameHex(topic, b.topics[i]));
}

async function main() {
  let opts;
  try {
    opts = parseCliArgs();
  } catch (e) {
    e.isCliUsageError = true;
    throw e;
  }
  if (opts.help) {
    console.log(USAGE);
    return;
  }

  const chainId = requireHexInt(await rpc(opts.rpcUrl, "eth_chainId", []), "eth_chainId");
  const latest = requireHexInt(await rpc(opts.rpcUrl, "eth_blockNumber", []), "eth_blockNumber");
  const toBlock = opts.toBlock === "latest" ? latest : Math.min(latest, opts.toBlock);
  if (opts.fromBlock > toBlock) {
    const retryBlock = opts.toBlock === "latest" ? opts.fromBlock : opts.toBlock;
    throw new Error(
      `--from-block (${opts.fromBlock}) exceeds target block (${toBlock}). ` +
      `The node's latest block is ${latest}. Retry when the node reaches block ${retryBlock}.`
    );
  }
  const latestBlockTs = await fetchBlockTimestamp(opts.rpcUrl, toBlock);
  const nowSec = opts.nowSec ?? latestBlockTs;

  const call = async field => {
    try {
      return await rpc(opts.rpcUrl, "eth_call", [{ to: opts.contract, data: SEL[field] }, hex(toBlock)]);
    } catch (err) {
      throw new Error(`block ${toBlock}, ${field}(): ${err.message}`, { cause: err });
    }
  };
  const [onChainOwner, onChainIssuer, onChainEpoch] = await Promise.all([
    call("owner").then(r => requireAddressResult(r, "owner()", opts.contract)),
    call("issuer").then(r => requireAddressResult(r, "issuer()", opts.contract)),
    call("issuerEpoch").then(r => requireHexInt(requireWordResult(r, "issuerEpoch()", opts.contract), "issuerEpoch()"))
  ]);

  const raw = [];
  for (let from = opts.fromBlock; from <= toBlock; from += 10000) {
    await getLogsAdaptive(opts.rpcUrl, opts.contract, from, Math.min(from + 9999, toBlock), raw);
  }
  const keyed = [];
  const seenLogs = new Map();
  const blockTime = { [toBlock]: latestBlockTs };
  let removedLogs = 0;
  let duplicateLogs = 0;
  for (const l of raw) {
    if (!l || typeof l !== "object") throw new Error("eth_getLogs returned non-object log entry");
    if (Object.hasOwn(l, "removed") && typeof l.removed !== "boolean") {
      throw new Error("eth_getLogs log.removed must be a boolean when present");
    }
    if (l.removed === true) {
      removedLogs++;
      continue;
    }
    if (Object.hasOwn(l, "address")) {
      if (typeof l.address !== "string") throw new Error("eth_getLogs log.address must be a string when present");
      if (l.address.toLowerCase() !== opts.contract) {
        throw new Error(`eth_getLogs returned log for unexpected address ${l.address}`);
      }
    }
    const bn = requireHexInt(l.blockNumber, "log.blockNumber");
    const li = requireHexInt(l.logIndex, "log.logIndex");
    // Even duplicate logs can supply or contradict the time for this block.
    if (l.blockTimestamp != null) {
      const timestamp = requireHexInt(l.blockTimestamp, `log.blockTimestamp@${bn}`);
      if (bn in blockTime && blockTime[bn] !== timestamp) {
        throw new Error(`eth_getLogs returned conflicting timestamps at block ${bn}, logIndex ${li}`);
      }
      blockTime[bn] = timestamp;
    }
    const key = `${bn}:${li}`;
    const previous = seenLogs.get(key);
    if (previous) {
      // Never let RPC response order decide which state transition to replay.
      if (!sameLogEvent(previous, l)) {
        throw new Error(`eth_getLogs returned conflicting logs at block ${bn}, logIndex ${li}`);
      }
      duplicateLogs++;
      continue;
    }
    seenLogs.set(key, l);
    keyed.push({ l, bn, li });
  }
  keyed.sort((a, b) => a.bn - b.bn || a.li - b.li);

  const missingBlocks = new Set();
  for (const { bn } of keyed) {
    if (!(bn in blockTime)) missingBlocks.add(bn);
  }
  await mapWithConcurrency([...missingBlocks], DEFAULT_BLOCK_CONCURRENCY, async (bn) => {
    blockTime[bn] = await fetchBlockTimestamp(opts.rpcUrl, bn);
  });
  const events = keyed.map(({ l, bn, li }) => {
    try {
      return decodeLog(l, blockTime[bn], null);
    } catch (err) {
      throw new Error(`Cannot decode log at block ${bn}, logIndex ${li}: ${err.message}`, { cause: err });
    }
  });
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

  const hasReplayWarnings = result.diagnostics.warnings.length > 0;
  if (opts.toBlock !== "latest" && opts.toBlock > latest) {
    const warning = `Requested block ${opts.toBlock} is unavailable on this node. The report includes data only through block ${toBlock}. Retry when the node reaches block ${opts.toBlock}.`;
    result.diagnostics.warnings.push(warning);
    console.error("WARNING:", warning);
  }

  const text = JSON.stringify(result, null, 2);
  if (opts.out) {
    try {
      writeFileSync(opts.out, text + "\n");
    } catch (err) {
      const hint = {
        ENOENT: "Create the parent directory or choose an existing one.",
        ENOTDIR: "A file was used as a parent directory. Check the output path.",
        EISDIR: "Include a file name after the directory.",
        ENOSPC: "Choose a location with enough free space."
      }[err.code] ?? "Choose a writable file or omit --out to print JSON to stdout.";
      throw new Error(`Could not write report to --out ${JSON.stringify(opts.out)} (${err.code ?? "write error"}). ${hint}`, { cause: err });
    }
  } else {
    console.log(text);
  }

  // Keep raw event metadata in JSON. A shortened scan already has its own notice.
  if (hasReplayWarnings) {
    const count = result.diagnostics.warnings.length;
    console.error(`WARNING: ${count} warning${count === 1 ? "" : "s"}. See diagnostics.warnings in the JSON report.`);
  }

  console.error(
    `active=${result.counts.activeRecords} (human=${result.counts.activeHuman}, enterprise=${result.counts.activeEnterprise}) ` +
    `expired=${result.counts.expiredRecords} suspended=${result.counts.suspendedRecords} revoked=${result.counts.revokedRecords} ` +
    `pendingOffers=${result.counts.pendingAcceptableOffers} silentInvalid=${result.counts.silentlyInvalidatedOffersTotal} epoch=${onChainEpoch} ` +
    `rawLogs=${raw.length} removedLogs=${removedLogs} duplicateLogs=${duplicateLogs}`
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(e => {
    const range = e.logRange;
    const context = range ? `blocks [${range.from}, ${range.to}]: ` : "";
    console.error("FAILED:", context + e.message);
    if (e?.isCliUsageError) console.error("Run with --help for usage.");
    process.exit(1);
  });
}

import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { TOPIC, SEL, decodeLog, replayRegistryEvents, sanitizeRpcUrl, parseCliArgs, parseArgs, buildStatsReport, rpc, getLogsAdaptive, isRangeLimitError, mapWithConcurrency } from "../scripts/bnp-registry-stats.mjs";

const execFileAsync = promisify(execFile);

const w = hex => hex.replace(/^0x/, "").toLowerCase().padStart(64, "0");
const b32 = n => "0x" + BigInt(n).toString(16).padStart(64, "0");
const addrTopic = a => "0x" + w(a);
const dataWords = (...vals) => "0x" + vals.map(v => BigInt(v).toString(16).padStart(64, "0")).join("");

const ISSUER_1 = "0x1111111111111111111111111111111111111111";
const ISSUER_2 = "0x2222222222222222222222222222222222222222";
const HUMAN_CTRL = "0x3333333333333333333333333333333333333333";
const ENT_CTRL = "0x4444444444444444444444444444444444444444";

test("pins BusinessNetworkRegistry topics and selectors", () => {
  assert.deepEqual(TOPIC, {
    IssuerChanged: "0x272f61645a658e3956eb68b87fd88beff75dfc0d6ab608e4ddee3d3ed6a0af81",
    EnrollmentOffered: "0x63b0f2a95c5cdb16e467de2f31b266f27ebe7aff5978229477996b86b075c265",
    Registered: "0x588e2e1986db0510c529f405f103e1b993e72e07467df23bffbb751468d45db9",
    Revoked: "0xe5af7daed5ab2a2dc5f98d53619f05089c0c14d11a6621f6b906a2366c9a7ab3",
    Suspended: "0x5cc1ddb624837dd7db35ce0d5c9a7f3596ffe54b069c67fea6d9e39de2bcab78",
    OwnershipTransferred: "0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0",
    OwnershipTransferStarted: "0x38d16b8cac22d99fc7c124b9cd0de2d3fa1faef420bfe791d8c362d765e22700"
  });
  assert.deepEqual(SEL, {
    owner: "0x8da5cb5b",
    pendingOwner: "0xe30c3978",
    issuer: "0x1d143848",
    issuerEpoch: "0x91cb6a23",
    isActive: "0x5c36901c",
    offers: "0x474d3ff0",
    records: "0x01e64725"
  });
});

test("decodes all BusinessNetworkRegistry events and unknown logs", () => {
  const idH = b32(100);
  const offered = decodeLog({
    transactionHash: "0x01", blockNumber: "0xa", logIndex: "0x0",
    topics: [TOPIC.EnrollmentOffered, idH, addrTopic(HUMAN_CTRL)],
    data: dataWords(1, 2000, 1)
  }, 1000, ISSUER_1);
  assert.equal(offered.event, "EnrollmentOffered");
  assert.equal(offered.id, idH);
  assert.equal(offered.controller, HUMAN_CTRL);
  assert.equal(offered.kind, "Human");
  assert.equal(offered.validUntil, 2000);
  assert.equal(offered.epoch, 1);

  const registered = decodeLog({
    transactionHash: "0x02", blockNumber: "0xb", logIndex: "0x1",
    topics: [TOPIC.Registered, idH, addrTopic(ENT_CTRL)],
    data: dataWords(2, 3000, 1)
  }, 1100, ENT_CTRL);
  assert.equal(registered.event, "Registered");
  assert.equal(registered.kind, "Enterprise");
  assert.equal(registered.validUntil, 3000);

  const rotated = decodeLog({
    transactionHash: "0x03", blockNumber: "0xc", logIndex: "0x0",
    topics: [TOPIC.IssuerChanged, addrTopic(ISSUER_2)],
    data: dataWords(2)
  }, 1200, ISSUER_1);
  assert.equal(rotated.event, "IssuerChanged");
  assert.equal(rotated.issuer, ISSUER_2);
  assert.equal(rotated.epoch, 2);

  const suspended = decodeLog({
    transactionHash: "0x04", blockNumber: "0xd", logIndex: "0x0",
    topics: [TOPIC.Suspended, idH],
    data: "0x"
  }, 1300, ISSUER_2);
  assert.equal(suspended.event, "Suspended");
  assert.equal(suspended.id, idH);

  const revoked = decodeLog({
    transactionHash: "0x05", blockNumber: "0xe", logIndex: "0x0",
    topics: [TOPIC.Revoked, idH],
    data: "0x"
  }, 1400, HUMAN_CTRL);
  assert.equal(revoked.event, "Revoked");
  assert.equal(revoked.id, idH);

  const unknown = decodeLog({
    transactionHash: "0x06", blockNumber: "0xf", logIndex: "0x0",
    topics: ["0x" + "ab".repeat(32)],
    data: "0x"
  }, 1500, null);
  assert.equal(unknown.event, "Unknown");
  assert.equal(unknown.topic0, "0x" + "ab".repeat(32));
});

test("replays rules, flags missing initial issuer, and classifies silent offer invalidations", () => {
  const id1 = b32(1); // active Human, then gets non-extending renewal offer
  const id2 = b32(2); // active Enterprise, then expires silently by nowSec
  const id3 = b32(3); // offered in epoch 1, silently invalidated by IssuerChanged
  const id4 = b32(4); // offered, replaced, registered, suspended (with pending offer), reinstated
  const id5 = b32(5); // registered, offered renewal, then revoked (deletes pending offer)
  const id6 = b32(6); // offered, never accepted, expired by nowSec

  const mkOffer = (tx, bn, id, ctrl, kindCode, validUntil, epoch) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.EnrollmentOffered, id, addrTopic(ctrl)],
    data: dataWords(kindCode, validUntil, epoch)
  }, bn * 10);
  const mkReg = (tx, bn, id, ctrl, kindCode, validUntil, epoch) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.Registered, id, addrTopic(ctrl)],
    data: dataWords(kindCode, validUntil, epoch)
  }, bn * 10);
  const mkRot = (tx, bn, next, epoch) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.IssuerChanged, addrTopic(next)],
    data: dataWords(epoch)
  }, bn * 10);
  const mkSusp = (tx, bn, id) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.Suspended, id], data: "0x"
  }, bn * 10);
  const mkRev = (tx, bn, id) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.Revoked, id], data: "0x"
  }, bn * 10);

  // Before any IssuerChanged, initial issuer is unknown unless passed explicitly.
  const preRot = replayRegistryEvents([mkOffer("0x1", 1, id3, HUMAN_CTRL, 1, 5000, 1)], { nowSec: 1000 });
  assert.equal(preRot.diagnostics.issuerKnown, false);
  assert.equal(preRot.counts.pendingAcceptableOffers, 1);
  assert.ok(preRot.diagnostics.warnings.some(wMsg => wMsg.includes("Initial issuer is unknown")));

  const events = [
    mkOffer("0xa1", 10, id1, HUMAN_CTRL, 1, 5000, 1),
    mkReg("0xa2", 11, id1, HUMAN_CTRL, 1, 5000, 1),
    mkOffer("0xa3", 12, id2, ENT_CTRL, 2, 1500, 1),
    mkReg("0xa4", 13, id2, ENT_CTRL, 2, 1500, 1),
    mkOffer("0xa5", 14, id3, HUMAN_CTRL, 1, 5000, 1),
    mkOffer("0xa6", 15, id4, HUMAN_CTRL, 1, 4000, 1),
    mkOffer("0xa7", 16, id4, HUMAN_CTRL, 1, 4500, 1), // replaces 0xa6
    mkReg("0xa8", 17, id4, HUMAN_CTRL, 1, 4500, 1),
    mkRot("0xa9", 18, ISSUER_2, 2),                    // invalidates id3 offer
    mkOffer("0xaa", 19, id4, HUMAN_CTRL, 1, 6000, 2), // renewal offer on id4
    mkSusp("0xab", 20, id4),                          // suspends id4 & deletes 0xaa
    mkOffer("0xac", 21, id4, HUMAN_CTRL, 1, 3000, 2), // reinstatement offer (shorter ok when suspended)
    mkReg("0xad", 22, id4, HUMAN_CTRL, 1, 3000, 2),
    mkOffer("0xae", 23, id5, ENT_CTRL, 2, 5000, 2),
    mkReg("0xaf", 24, id5, ENT_CTRL, 2, 5000, 2),
    mkOffer("0xb0", 25, id5, ENT_CTRL, 2, 6000, 2),
    mkRev("0xb1", 26, id5),                           // revokes id5 & deletes 0xb0
    mkOffer("0xb2", 27, id1, HUMAN_CTRL, 1, 4000, 2), // non-extending renewal (4000 <= 5000)
    mkOffer("0xb3", 28, id6, HUMAN_CTRL, 1, 1800, 2), // expires at nowSec=2000
    mkOffer("0xb4", 29, b32(7), ENT_CTRL, 2, 9000, 2) // acceptable pending offer
  ];

  const res = replayRegistryEvents(events, { nowSec: 2000 });
  assert.equal(res.diagnostics.issuerKnown, true);
  assert.equal(res.state.issuer, ISSUER_2);
  assert.equal(res.state.issuerEpoch, 2);
  assert.equal(res.counts.issuerRotations, 1);
  assert.equal(res.counts.activeRecords, 2); // id1, id4
  assert.equal(res.counts.activeHuman, 2);
  assert.equal(res.counts.activeEnterprise, 0);
  assert.equal(res.counts.expiredRecords, 1); // id2
  assert.equal(res.counts.suspendedRecords, 0);
  assert.equal(res.counts.revokedRecords, 1); // id5
  assert.equal(res.counts.pendingAcceptableOffers, 1); // b32(7)
  assert.equal(res.counts.unacceptableStoredOffers, 2); // id1 (non_extending_renewal), id6 (expired)
  assert.deepEqual(res.diagnostics.silentOfferInvalidationsByReason, {
    replaced: 1,
    issuer_rotated: 1,
    revoked: 1,
    suspended: 1,
    expired: 1,
    non_extending_renewal: 1
  });
  assert.equal(res.counts.silentlyInvalidatedOffersTotal, 6);
});

test("parseArgs validates CLI flags, addresses, integers, and help", () => {
  assert.deepEqual(parseArgs(["--help"]), { help: true });
  assert.deepEqual(parseArgs(["-h"]), { help: true });

  const parsed = parseArgs(
    [
      "--contract", "0xAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAa",
      "--initial-issuer", "0x" + ISSUER_1.slice(2).toUpperCase(),
      "--from-block", "100",
      "--to-block", "250",
      "--now", "2000",
      "--out", "out.json"
    ],
    { RPC_URL: "https://rpc.example" }
  );
  assert.deepEqual(parsed, {
    help: false,
    contract: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    rpcUrl: "https://rpc.example",
    out: "out.json",
    fromBlock: 100,
    toArg: "250",
    initialIssuer: ISSUER_1,
    nowSec: 2000
  });

  assert.throws(() => parseArgs([]), /--contract/);
  assert.throws(() => parseArgs(["--contract", "0x123"]), /--contract/);
  assert.throws(() => parseArgs(["--contract", ISSUER_1, "--initial-issuer", "bad"]), /--initial-issuer/);
  assert.throws(() => parseArgs(["--contract", ISSUER_1, "--from-block", "abc"]), /--from-block/);
  assert.throws(() => parseArgs(["--contract", ISSUER_1, "--from-block", "200", "--to-block", "100"]), /--from-block \(200\) must be <= --to-block \(100\)/);
  assert.throws(() => parseArgs(["--contract", ISSUER_1, "--to-block", "-1"]), /--to-block/);
  assert.throws(() => parseArgs(["--contract", ISSUER_1, "--now", "1.5"]), /--now/);
  assert.throws(() => parseArgs(["--contract", ISSUER_1, "--rpc"]), /requires a value/);
});

test("buildStatsReport emits bnp-registry-stats/v1 schema, resolves epoch-1 issuer, and flags snapshot drift", () => {
  const contract = "0x9999999999999999999999999999999999999999";
  const owner1 = "0x5555555555555555555555555555555555555555";
  const owner2 = "0x6666666666666666666666666666666666666666";

  const ownershipEvents = [
    decodeLog({
      transactionHash: "0x10", blockNumber: "0x1", logIndex: "0x0",
      topics: [TOPIC.OwnershipTransferStarted, addrTopic(owner1), addrTopic(owner2)],
      data: "0x"
    }, 100),
    decodeLog({
      transactionHash: "0x11", blockNumber: "0x2", logIndex: "0x0",
      topics: [TOPIC.OwnershipTransferred, addrTopic(owner1), addrTopic(owner2)],
      data: "0x"
    }, 200)
  ];

  // Epoch 1 without IssuerChanged: onChainSnapshot.issuer resolves initialIssuer automatically.
  const report = buildStatsReport({
    rpcUrl: "https://user:secret@bsc-rpc.example/v1",
    chainId: 56,
    contract,
    fromBlock: 0,
    toBlock: 50,
    onChainSnapshot: { owner: owner2, issuer: "0x" + ISSUER_1.slice(2).toUpperCase(), issuerEpoch: 1 },
    events: ownershipEvents,
    nowSec: 300,
    generatedAt: "2026-12-14T00:00:00.000Z"
  });

  assert.equal(report.schema, "bnp-registry-stats/v1");
  assert.equal(report.generatedAt, "2026-12-14T00:00:00.000Z");
  assert.equal(report.rpc, "https://***@bsc-rpc.example/v1");
  assert.equal(report.chainId, 56);
  assert.equal(report.contract, contract);
  assert.deepEqual(report.scannedBlocks, { from: 0, to: 50 });
  assert.equal(report.state.owner, owner2);
  assert.equal(report.state.pendingOwner, null);
  assert.equal(report.state.issuer, ISSUER_1);
  assert.equal(report.diagnostics.issuerKnown, true);
  assert.equal(report.diagnostics.warnings.length, 0);

  // When onChainSnapshot has rotated ahead of scanned events, drift warnings are emitted.
  const drifted = buildStatsReport({
    rpcUrl: "https://bsc-rpc.example",
    chainId: 56,
    contract,
    fromBlock: 10,
    toBlock: 50,
    onChainSnapshot: { owner: owner2, issuer: ISSUER_2, issuerEpoch: 2 },
    events: [],
    nowSec: 300,
    initialIssuer: ISSUER_1
  });
  assert.ok(drifted.diagnostics.warnings.some(m => m.includes("Replayed issuer")));
  assert.ok(drifted.diagnostics.warnings.some(m => m.includes("Replayed issuerEpoch")));
});

test("epoch 2 issuer replay needs the rotation event even when the original issuer is supplied", () => {
  const rotation = { event: "IssuerChanged", blockNumber: 10, issuer: ISSUER_2, epoch: 2 };
  const scan = (fromBlock, initialIssuer) => buildStatsReport({
    rpcUrl: "https://rpc.example", chainId: 56, contract: CONTRACT,
    fromBlock, toBlock: 20, nowSec: 300, initialIssuer,
    onChainSnapshot: { owner: HUMAN_CTRL, issuer: ISSUER_2, issuerEpoch: 2 },
    events: [rotation].filter(event => event.blockNumber >= fromBlock)
  });

  for (const initialIssuer of [null, ISSUER_1]) {
    const partial = scan(11, initialIssuer);
    assert.equal(partial.state.issuer, initialIssuer);
    assert.equal(partial.onChainSnapshot.issuer, ISSUER_2);
    assert.ok(partial.diagnostics.warnings.some(w => w.includes("Replayed issuerEpoch")));

    const complete = scan(10, initialIssuer);
    assert.equal(complete.state.issuer, ISSUER_2);
    assert.equal(complete.state.issuerEpoch, 2);
    assert.deepEqual(complete.diagnostics.warnings, []);
  }
});

test("report excludes stale offers when the snapshot shows a missing issuer rotation", () => {
  const reportAt = issuerEpoch => buildStatsReport({
    rpcUrl: "https://rpc.example", chainId: 56, contract: ENT_CTRL,
    fromBlock: 10, toBlock: 50, nowSec: 300,
    onChainSnapshot: { owner: HUMAN_CTRL, issuer: ISSUER_2, issuerEpoch },
    events: [
      { event: "Registered", id: b32(1), kind: "Human", validUntil: 500, epoch: 2 },
      { event: "EnrollmentOffered", id: b32(1), kind: "Human", validUntil: 600, epoch: 2 }
    ]
  });

  assert.equal(reportAt(2).counts.pendingAcceptableOffers, 1);
  const report = reportAt(3);
  assert.equal(report.counts.pendingAcceptableOffers, 0);
  assert.deepEqual(report.pendingAcceptableOffers, []);
  assert.equal(report.counts.unacceptableStoredOffers, 1);
  assert.equal(report.unacceptableOffers[0].invalidReason, "issuer_rotated");
  assert.equal(report.diagnostics.silentOfferInvalidationsByReason.issuer_rotated, 1);
  assert.equal(report.counts.activeHuman, 1);
  assert.equal(report.state.issuerEpoch, 2);
  assert.ok(report.diagnostics.warnings.some(m => m.includes("Replayed issuerEpoch (2)")));
});

test("decodeLog rejects malformed topics on known events", () => {
  assert.throws(
    () => decodeLog({ topics: [TOPIC.IssuerChanged], data: dataWords(2) }, 100),
    /IssuerChanged log missing or invalid topic\[1\]/
  );
  assert.throws(
    () => decodeLog({ topics: [TOPIC.EnrollmentOffered, b32(1)], data: dataWords(1, 2000, 1) }, 100),
    /EnrollmentOffered log missing or invalid topic\[2\]/
  );
});

const hex = n => "0x" + BigInt(n).toString(16);

test("sanitizeRpcUrl redacts credentials, paths, and queries", () => {
  assert.equal(sanitizeRpcUrl("https://bsc-rpc.publicnode.com"), "https://bsc-rpc.publicnode.com");
  assert.equal(sanitizeRpcUrl("https://bsc-rpc.publicnode.com/"), "https://bsc-rpc.publicnode.com/");
  assert.equal(
    sanitizeRpcUrl("https://user:secret@eth.example.com/v2/my-api-key?apikey=123"),
    "https://***@eth.example.com/v2/***?apikey=***"
  );
  assert.equal(sanitizeRpcUrl("http://127.0.0.1:8545/?token=abc"), "http://127.0.0.1:8545/?token=***");
});

test("parseCliArgs validates required flags, numeric bounds, and missing flag values", () => {
  const valid = parseCliArgs(
    ["--contract", "0xAbCdEf0123456789012345678901234567890123", "--from-block", "10", "--to-block", "20", "--now", "1700000000"],
    {}
  );
  assert.equal(valid.contract, "0xabcdef0123456789012345678901234567890123");
  assert.equal(valid.fromBlock, 10);
  assert.equal(valid.toBlock, 20);
  assert.equal(valid.nowSec, 1700000000);
  assert.equal(valid.initialIssuer, null);
  assert.equal(parseCliArgs(["--help"], {}).help, true);
  assert.equal(parseCliArgs(["-h"], {}).help, true);
  assert.equal(
    parseCliArgs(["--contract", ISSUER_1, "--initial-issuer", "0xAbCdEf0123456789012345678901234567890123"], {}).initialIssuer,
    "0xabcdef0123456789012345678901234567890123"
  );

  assert.throws(() => parseCliArgs([], {}), /--contract/);
  assert.throws(() => parseCliArgs(["--contract", "0x1234"], {}), /--contract/);
  assert.throws(() => parseCliArgs(["--contract", ISSUER_1, "--initial-issuer", "bad"], {}), /--initial-issuer/);
  assert.throws(() => parseCliArgs(["--contract", ISSUER_1, "--rpc"], {}), /requires a value/);
  assert.throws(() => parseCliArgs(["--contract", ISSUER_1, "--rpc", "--out", "a.json"], {}), /requires a value/);
  assert.throws(() => parseCliArgs(["--contract", ISSUER_1, "--rpc", "file:///etc/passwd"], {}), /unsupported RPC URL protocol/);
  assert.throws(() => parseCliArgs(["--contract", ISSUER_1, "--from-block", "-1"], {}), /non-negative/);
  assert.throws(() => parseCliArgs(["--contract", ISSUER_1, "--from-block", "abc"], {}), /non-negative/);
  assert.throws(() => parseCliArgs(["--contract", ISSUER_1, "--from-block", "100", "--to-block", "50"], {}), />= --from-block/);
  assert.throws(() => parseCliArgs(["--contract", ISSUER_1, "--now", "1.5"], {}), /non-negative/);
  assert.throws(() => parseCliArgs(["--contract", ISSUER_1, "--out", "   "], {}), /non-empty file path/);
});

test("decodeLog rejects malformed log inputs, timestamps, topics, and data words", () => {
  assert.throws(() => decodeLog(null, 0), /object/);
  assert.throws(() => decodeLog({ topics: [] }, -1), /timestamp/);
  assert.throws(() => decodeLog({ topics: [] }, Number.NaN), /timestamp/);
  assert.throws(() => decodeLog({ topics: [TOPIC.IssuerChanged], data: dataWords(1) }, 10), /invalid topic\[1\]/);
  assert.throws(() => decodeLog({ topics: [TOPIC.EnrollmentOffered, b32(1)], data: dataWords(1, 2, 3) }, 10), /invalid topic\[2\]/);
  assert.throws(() => decodeLog({ topics: [TOPIC.Revoked, "0xshort"], data: "0x" }, 10), /invalid topic\[1\]/);
  assert.throws(() => decodeLog({ topics: [TOPIC.IssuerChanged, addrTopic(ISSUER_1)], data: "0x" + "zz".repeat(32) }, 10), /invalid or short log data/);
});

const SCRIPT_PATH = new URL("../scripts/bnp-registry-stats.mjs", import.meta.url).pathname;
const CONTRACT = "0x9999999999999999999999999999999999999999";
const OWNER = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

function runCli(args) {
  return execFileAsync(process.execPath, [SCRIPT_PATH, ...args], { encoding: "utf8" });
}

test("CLI --help prints usage and rejects invalid arguments", async () => {
  const help = await runCli(["--help"]);
  assert.match(help.stdout, /Usage: node scripts\/bnp-registry-stats\.mjs --contract/);
  assert.match(help.stdout, /--initial-issuer/);

  await assert.rejects(
    runCli([]),
    err => err.code === 1 && /--contract <0x40-hex-address> is required/.test(err.stderr)
  );
  await assert.rejects(
    runCli(["--contract", CONTRACT, "--out"]),
    err => err.code === 1 && /--out requires a value/.test(err.stderr)
  );
  await assert.rejects(
    runCli(["--contract", CONTRACT, "--initial-issuer", "not-an-address"]),
    err => err.code === 1 && /--initial-issuer must be a 0x40-hex address/.test(err.stderr)
  );
});

test("E2E CLI scans JSON-RPC, bisects wide log ranges, infers initialIssuer, and writes redacted JSON report", async () => {
  const idH = b32(11);
  const idE = b32(12);
  const logs = [
    {
      transactionHash: "0x11", blockNumber: "0xa", logIndex: "0x0",
      topics: [TOPIC.EnrollmentOffered, idH, addrTopic(HUMAN_CTRL)],
      data: dataWords(1, 5000, 1)
    },
    {
      transactionHash: "0x12", blockNumber: "0xb", logIndex: "0x0",
      topics: [TOPIC.Registered, idH, addrTopic(HUMAN_CTRL)],
      data: dataWords(1, 5000, 1)
    },
    {
      transactionHash: "0x13", blockNumber: "0x14", logIndex: "0x0",
      topics: [TOPIC.EnrollmentOffered, idE, addrTopic(ENT_CTRL)],
      data: dataWords(2, 6000, 1)
    }
  ];
  const timestamps = { 10: 1000, 11: 1100, 20: 1500, 25: 2000 };
  const snapshotCalls = [];
  let ethGetLogsCalls = 0;
  let failedScanRanges;

  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", c => { body += c; });
    req.on("end", () => {
      const { id, method, params } = JSON.parse(body);
      const reply = (result, error) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(error ? { jsonrpc: "2.0", id, error } : { jsonrpc: "2.0", id, result }));
      };

      if (method === "eth_chainId") return reply("0x38");
      if (method === "eth_blockNumber") return reply("0x19"); // 25
      if (method === "eth_getBlockByNumber") {
        const bn = Number(BigInt(params[0]));
        return reply({ timestamp: hex(timestamps[bn] ?? 2000) });
      }
      if (method === "eth_call") {
        snapshotCalls.push(params[1]);
        const sel = params[0]?.data;
        if (sel === SEL.owner) return reply(addrTopic(OWNER));
        if (sel === SEL.issuer) return reply(addrTopic(ISSUER_1));
        if (sel === SEL.issuerEpoch) return reply(dataWords(1));
      }
      if (method === "eth_getLogs") {
        ethGetLogsCalls++;
        const from = Number(BigInt(params[0].fromBlock));
        const to = Number(BigInt(params[0].toBlock));
        if (failedScanRanges) {
          failedScanRanges.push([from, to]);
          if (to === 11) return reply(null, { code: -32005, message: "block range too wide" });
        }
        // Force getLogsAdaptive to bisect any range wider than 10 blocks.
        if (to - from > 10) return reply(null, { code: -32005, message: "block range too wide" });
        const matched = logs.filter(l => {
          const bn = Number(BigInt(l.blockNumber));
          return bn >= from && bn <= to;
        });
        return reply(matched);
      }
      return reply(null, { code: -32601, message: `Unsupported method: ${method}` });
    });
  });

  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const rpcUrl = `http://127.0.0.1:${port}/secret-key?token=xyz`;
  const dir = mkdtempSync(join(tmpdir(), "bnp-e2e-"));
  const outFile = join(dir, "stats.json");

  try {
    // 1) --out file path + epoch=1 automatic initialIssuer inference + URL redaction
    const res1 = await runCli([
      "--contract", CONTRACT,
      "--rpc", rpcUrl,
      "--from-block", "0",
      "--to-block", "25",
      "--out", outFile
    ]);
    assert.equal(res1.stdout, "");
    assert.match(res1.stderr, /active=1 \(human=1, enterprise=0\).*pendingOffers=1.*epoch=1/);
    assert.ok(ethGetLogsCalls >= 3, "expected adaptive eth_getLogs bisection");

    const report = JSON.parse(readFileSync(outFile, "utf8"));
    assert.equal(report.schema, "bnp-registry-stats/v1");
    assert.equal(report.rpc, `http://127.0.0.1:${port}/secret-key?token=***`);
    assert.equal(report.chainId, 56);
    assert.equal(report.contract, CONTRACT);
    assert.deepEqual(report.scannedBlocks, { from: 0, to: 25 });
    assert.deepEqual(report.onChainSnapshot, { owner: OWNER, issuer: ISSUER_1, issuerEpoch: 1 });
    assert.equal(report.diagnostics.issuerKnown, true);
    assert.equal(report.state.issuer, ISSUER_1);
    assert.deepEqual(report.diagnostics.warnings, []);
    assert.doesNotMatch(res1.stderr, /WARNING:/);
    assert.equal(report.counts.activeHuman, 1);
    assert.equal(report.counts.pendingAcceptableOffers, 1);
    assert.equal(report.records.length, 1);
    assert.equal(report.records[0].status, "active");

    // 2) stdout mode + explicit --initial-issuer & --now override
    const res2 = await runCli([
      "--contract", CONTRACT,
      "--rpc", rpcUrl,
      "--initial-issuer", ISSUER_2,
      "--now", "5500"
    ]);
    const stdoutReport = JSON.parse(res2.stdout);
    assert.equal(stdoutReport.state.issuer, ISSUER_2);
    assert.equal(stdoutReport.counts.activeRecords, 0);
    assert.equal(stdoutReport.counts.expiredRecords, 1);
    assert.equal(stdoutReport.counts.pendingAcceptableOffers, 1);

    // The terminal summary must flag diagnostics even when JSON is redirected.
    assert.ok(stdoutReport.diagnostics.warnings.some(w => w.includes("Replayed issuer")));
    const notice = `WARNING: ${stdoutReport.diagnostics.warnings.length} warnings. See diagnostics.warnings in the JSON report.`;
    assert.ok(res2.stderr.split("\n").includes(notice));
    const saved = await runCli([
      "--contract", CONTRACT, "--rpc", rpcUrl, "--initial-issuer", ISSUER_2,
      "--now", "5500", "--out", outFile
    ]);
    assert.equal(saved.stdout, "");
    assert.ok(saved.stderr.split("\n").includes(notice));
    assert.deepEqual(JSON.parse(readFileSync(outFile, "utf8")).diagnostics, stdoutReport.diagnostics);

    const single = await runCli(["--contract", CONTRACT, "--rpc", rpcUrl, "--initial-issuer", ISSUER_2]);
    assert.equal(JSON.parse(single.stdout).diagnostics.warnings.length, 1);
    assert.match(single.stderr, /WARNING: 1 warning\. See diagnostics\.warnings/);

    // A node behind the requested end block must not look like a complete scan.
    assert.doesNotMatch(res1.stderr, /WARNING: Requested block/);
    assert.doesNotMatch(res2.stderr, /WARNING: Requested block/);
    const limited = await runCli([
      "--contract", CONTRACT, "--rpc", rpcUrl, "--to-block", "30"
    ]);
    const partial = JSON.parse(limited.stdout);
    assert.deepEqual(partial.scannedBlocks, { from: 0, to: 25 });
    assert.equal(partial.nowSec, timestamps[25]);
    assert.deepEqual(partial.counts, report.counts);
    assert.equal(partial.diagnostics.warnings.length, 1);
    const [warning] = partial.diagnostics.warnings;
    assert.match(warning, /Requested block 30.*through block 25.*Retry/);
    assert.deepEqual(limited.stderr.split("\n").filter(line => line.startsWith("WARNING:")), [`WARNING: ${warning}`]);

    // 3) Historical snapshots immediately before and at registration.
    // The later Enterprise offer at block 20 must appear in neither report.
    for (const [target, timestamp, active, pending] of [[10, 1000, 0, 1], [11, 1100, 1, 0]]) {
      const start = snapshotCalls.length;
      const { stdout, stderr } = await runCli([
        "--contract", CONTRACT, "--rpc", rpcUrl,
        "--from-block", "10", "--to-block", String(target)
      ]);
      const historical = JSON.parse(stdout);
      assert.deepEqual(historical.scannedBlocks, { from: 10, to: target });
      assert.equal(historical.nowSec, timestamp);
      assert.deepEqual(snapshotCalls.slice(start), Array(3).fill(hex(target)));
      assert.equal(historical.counts.offersEmitted, 1);
      assert.equal(historical.counts.activeHuman, active);
      assert.equal(historical.counts.pendingAcceptableOffers, pending);
      assert.deepEqual(historical.pendingAcceptableOffers.map(o => o.id), pending ? [idH] : []);
      assert.deepEqual(historical.records.map(r => [r.id, r.status]), active ? [[idH, "active"]] : []);
      assert.ok(stderr.startsWith(`active=${active} (human=${active}, enterprise=0)`));
      assert.ok(stderr.includes(`pendingOffers=${pending} silentInvalid=0`));
    }

    // README example: changing the expiry clock cannot undo block 11's registration.
    const earlierClock = await runCli([
      "--contract", CONTRACT, "--rpc", rpcUrl,
      "--from-block", "10", "--to-block", "11", "--now", String(timestamps[10])
    ]);
    const replay = JSON.parse(earlierClock.stdout);
    assert.equal(replay.nowSec, timestamps[10]);
    assert.equal(replay.scannedBlocks.to, 11);
    assert.deepEqual(replay.records.map(r => r.id), [idH]);
    assert.deepEqual(replay.pendingAcceptableOffers, []);

    // A failed second half must not publish block 10's offer as still pending.
    const previousReport = readFileSync(outFile);
    failedScanRanges = [];
    await assert.rejects(runCli([
      "--contract", CONTRACT, "--rpc", rpcUrl, "--from-block", "10", "--to-block", "11",
      "--out", outFile
    ]), err => {
      assert.equal(err.code, 1);
      assert.equal(err.stdout, "");
      assert.match(err.stderr, /FAILED: .*block range too wide/);
      assert.doesNotMatch(err.stderr, /^active=/m);
      return true;
    });
    assert.deepEqual(failedScanRanges, [[10, 11], [10, 10], [11, 11]]);
    assert.deepEqual(readFileSync(outFile), previousReport);
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("replayRegistryEvents handles partial-range epoch advancement, onChainEpoch, and initialIssuer", () => {
  const mkOffer = (tx, bn, id, ctrl, kindCode, validUntil, epoch) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.EnrollmentOffered, id, addrTopic(ctrl)],
    data: dataWords(kindCode, validUntil, epoch)
  }, bn * 10);

  // Partial scan starting at epoch 2 then epoch 3 without IssuerChanged in slice
  const partialEvents = [
    mkOffer("0xc1", 100, b32(10), HUMAN_CTRL, 1, 5000, 2),
    mkOffer("0xc2", 101, b32(11), ENT_CTRL, 2, 5000, 3)
  ];
  const partial = replayRegistryEvents(partialEvents, { nowSec: 2000, initialIssuer: ISSUER_1 });
  assert.equal(partial.diagnostics.issuerKnown, true);
  assert.equal(partial.state.issuer, ISSUER_1);
  assert.equal(partial.state.issuerEpoch, 3);
  assert.equal(partial.counts.pendingAcceptableOffers, 1);
  assert.equal(partial.pendingAcceptableOffers[0].id, b32(11));
  assert.equal(partial.diagnostics.silentOfferInvalidationsByReason.issuer_rotated, 1);
  assert.ok(!partial.diagnostics.warnings.some(wMsg => wMsg.includes("Initial issuer is unknown")));

  // onChainEpoch ahead of scanned events invalidates epoch-3 offer
  const ahead = replayRegistryEvents(partialEvents, { nowSec: 2000, onChainEpoch: 4 });
  assert.equal(ahead.state.issuerEpoch, 4);
  assert.equal(ahead.counts.pendingAcceptableOffers, 0);
  assert.equal(ahead.counts.unacceptableStoredOffers, 1);
  assert.equal(ahead.unacceptableOffers[0].invalidReason, "issuer_rotated");
});

test("diagnostics locate unknown events, count ownership events, and warn on owner drift", () => {
  const unknownTopic = "0x" + "cd".repeat(32);
  const owner1 = "0x5555555555555555555555555555555555555555";
  const owner2 = "0x6666666666666666666666666666666666666666";
  const events = [
    decodeLog({
      transactionHash: "0xdead", blockNumber: "0x2a", logIndex: "0x3",
      topics: [unknownTopic], data: "0x"
    }, 1000),
    decodeLog({
      transactionHash: "0xbeef", blockNumber: "0x2b", logIndex: "0x0",
      topics: [TOPIC.OwnershipTransferStarted, addrTopic(owner1), addrTopic(owner2)], data: "0x"
    }, 1010),
    decodeLog({
      transactionHash: "0xcafe", blockNumber: "0x2c", logIndex: "0x0",
      topics: [TOPIC.OwnershipTransferred, addrTopic(owner1), addrTopic(owner2)], data: "0x"
    }, 1020)
  ];

  const summary = replayRegistryEvents(events, { nowSec: 1100, initialIssuer: ISSUER_1 });
  assert.equal(summary.counts.unknownEvents, 1);
  assert.equal(summary.counts.ownershipTransferStartedEvents, 1);
  assert.equal(summary.counts.ownershipTransferredEvents, 1);
  assert.deepEqual(summary.diagnostics.unknownEvents, [
    { topic0: unknownTopic, blockNumber: 42, logIndex: 3, txHash: "0xdead" }
  ]);
  assert.ok(summary.diagnostics.warnings.some(m => m.includes(unknownTopic) && m.includes("block=42") && m.includes("tx=0xdead")));

  const ownerDrift = buildStatsReport({
    rpcUrl: "https://bsc-rpc.example",
    chainId: 56,
    contract: "0x9999999999999999999999999999999999999999",
    fromBlock: 0,
    toBlock: 50,
    onChainSnapshot: { owner: owner1, issuer: ISSUER_1, issuerEpoch: 1 },
    events,
    nowSec: 1100,
    initialIssuer: ISSUER_1
  });
  assert.ok(ownerDrift.diagnostics.warnings.some(m => m.includes("Replayed owner") && m.includes("differs from on-chain owner")));
});

test("rpc surfaces HTTP status and JSON-RPC method context", async () => {
  await assert.rejects(
    () => rpc("https://rpc.example", "eth_getLogs", [], 1, async () => ({
      ok: false,
      status: 429,
      text: async () => "rate limited"
    })),
    /RPC HTTP 429 for eth_getLogs: rate limited/
  );

  await assert.rejects(
    () => rpc("https://rpc.example", "eth_call", [], 1, async () => ({
      ok: true,
      json: async () => ({ error: { code: -32000, message: "execution reverted" } })
    })),
    /RPC eth_call error \(-32000\): execution reverted/
  );
});

const withMockRpc = async (handler, fn) => {
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", c => { body += c; });
    req.on("end", () => {
      const payload = body ? JSON.parse(body) : {};
      handler(payload, res);
    });
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    return await fn(`http://127.0.0.1:${port}`);
  } finally {
    server.close();
  }
};

test("getLogsAdaptive rejects a non-null result alongside an error field without retrying or splitting", async () => {
  for (const error of [null, { code: -32005, message: "range too wide" }]) {
    let requests = 0;
    const out = [{ blockNumber: "0x1" }];
    await withMockRpc((req, res) => {
      requests++;
      res.end(JSON.stringify({
        jsonrpc: "2.0", id: req.id, result: [{ blockNumber: "0x2" }], error
      }));
    }, async url => {
      await assert.rejects(
        getLogsAdaptive(url, ISSUER_1, 2, 5, out, { backoffMs: 0 }),
        {
          message: /Invalid JSON-RPC response for eth_getLogs.*both result and error/,
          nonRetryable: true,
          logRange: { from: 2, to: 5 }
        }
      );
    });
    assert.equal(requests, 1);
    assert.deepEqual(out, [{ blockNumber: "0x1" }]);
  }
});

test("rpc retries transient HTTP 503, fails fast on 403, times out on hang, and rejects missing result", async () => {
  // 1) Transient 503 recovers on 2nd attempt
  let attempts503 = 0;
  await withMockRpc((req, res) => {
    attempts503++;
    if (attempts503 === 1) {
      res.writeHead(503, { "content-type": "text/plain" });
      return res.end("upstream unavailable");
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: "0x38" }));
  }, async url => {
    const out = await rpc(url, "eth_chainId", [], { tries: 3, backoffMs: 5, timeoutMs: 2000 });
    assert.equal(out, "0x38");
    assert.equal(attempts503, 2);
  });

  // 2) 403 Forbidden fails immediately without retrying
  let attempts403 = 0;
  await withMockRpc((_req, res) => {
    attempts403++;
    res.writeHead(403, { "content-type": "text/plain" });
    res.end("forbidden");
  }, async url => {
    await assert.rejects(
      () => rpc(url, "eth_chainId", [], { tries: 4, backoffMs: 5, timeoutMs: 2000 }),
      /RPC HTTP 403 for eth_chainId/
    );
    assert.equal(attempts403, 1);
  });

  // 3) Timeout aborts hung request
  const timers = [];
  await withMockRpc((_req, res) => {
    timers.push(setTimeout(() => { if (!res.writableEnded) res.end(); }, 500));
  }, async url => {
    await assert.rejects(
      () => rpc(url, "eth_blockNumber", [], { tries: 1, backoffMs: 5, timeoutMs: 40 }),
      /RPC timeout after 40ms for eth_blockNumber/
    );
  });
  for (const t of timers) clearTimeout(t);

  // 4) Missing JSON-RPC result throws clear error
  await withMockRpc((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id }));
  }, async url => {
    await assert.rejects(
      () => rpc(url, "eth_chainId", [], { tries: 1, backoffMs: 5, timeoutMs: 2000 }),
      /Missing JSON-RPC result for eth_chainId/
    );
  });
});

test("getLogsAdaptive bisects range errors and fails fast on 403 or non-array result", async () => {
  // 1) Bisects when range > 5 and recovers all logs
  let calls = 0;
  await withMockRpc((req, res) => {
    calls++;
    const from = Number(BigInt(req.params[0].fromBlock));
    const to = Number(BigInt(req.params[0].toBlock));
    res.writeHead(200, { "content-type": "application/json" });
    if (to - from > 5) {
      return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, error: { code: -32005, message: "range too wide" } }));
    }
    const items = from <= 7 && 7 <= to
      ? [{ transactionHash: "0x01", blockNumber: "0x7", logIndex: "0x0", topics: [], data: "0x" }]
      : [];
    res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: items }));
  }, async url => {
    const out = [];
    await getLogsAdaptive(url, ISSUER_1, 0, 10, out, { tries: 1, backoffMs: 5, timeoutMs: 2000 });
    assert.equal(out.length, 1);
    assert.equal(out[0].blockNumber, "0x7");
    assert.equal(calls, 3);
  });

  // 2) HTTP 403 does not bisect 0..1000 down to single blocks
  let forbiddenCalls = 0;
  await withMockRpc((_req, res) => {
    forbiddenCalls++;
    res.writeHead(403, { "content-type": "text/plain" });
    res.end("forbidden");
  }, async url => {
    await assert.rejects(
      () => getLogsAdaptive(url, ISSUER_1, 0, 1000, [], { tries: 2, backoffMs: 5, timeoutMs: 2000 }),
      /RPC HTTP 403/
    );
    assert.equal(forbiddenCalls, 1);
  });

  // 3) Non-array result does not bisect
  let nullCalls = 0;
  await withMockRpc((req, res) => {
    nullCalls++;
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: null }));
  }, async url => {
    await assert.rejects(
      () => getLogsAdaptive(url, ISSUER_1, 0, 1000, [], { tries: 1, backoffMs: 5, timeoutMs: 2000 }),
      /non-array result/
    );
    assert.equal(nullCalls, 1);
  });
});

test("CLI fails cleanly on empty eth_call (0x) and null block responses", async () => {
  // 1) Null block from eth_getBlockByNumber
  await withMockRpc((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    if (req.method === "eth_chainId") return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: "0x38" }));
    if (req.method === "eth_blockNumber") return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: "0x5" }));
    if (req.method === "eth_getBlockByNumber") return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: null }));
    res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: "0x" }));
  }, async url => {
    try {
      await execFileAsync(process.execPath, [
        "scripts/bnp-registry-stats.mjs",
        "--contract", ISSUER_1,
        "--rpc", url,
        "--from-block", "0",
        "--to-block", "5"
      ]);
      assert.fail("expected CLI to fail");
    } catch (err) {
      assert.equal(err.code, 1);
      assert.match(err.stderr, /returned null or missing timestamp/);
    }
  });

  // 2) Empty eth_call ("0x") for non-contract address
  await withMockRpc((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    if (req.method === "eth_chainId") return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: "0x38" }));
    if (req.method === "eth_blockNumber") return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: "0x5" }));
    if (req.method === "eth_getBlockByNumber") return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { timestamp: "0x64" } }));
    if (req.method === "eth_call") return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: "0x" }));
    res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: [] }));
  }, async url => {
    try {
      await execFileAsync(process.execPath, [
        "scripts/bnp-registry-stats.mjs",
        "--contract", ISSUER_1,
        "--rpc", url,
        "--from-block", "0",
        "--to-block", "5"
      ]);
      assert.fail("expected CLI to fail");
    } catch (err) {
      assert.equal(err.code, 1);
      assert.match(err.stderr, /eth_call .* returned empty or invalid word/);
    }
  });
});

test("sanitizeRpcUrl redacts credentials, query parameters, and provider API-key paths", () => {
  assert.equal(sanitizeRpcUrl("https://user:secret@bsc-rpc.example/v1"), "https://***@bsc-rpc.example/v1");
  assert.equal(sanitizeRpcUrl("https://bsc-rpc.example"), "https://bsc-rpc.example");
  assert.equal(
    sanitizeRpcUrl("https://rpc.example/node?apikey=topsecret&net=bsc#frag"),
    "https://rpc.example/node?apikey=***&net=***"
  );
  assert.equal(
    sanitizeRpcUrl("https://mainnet.infura.io/v3/abc123def456"),
    "https://mainnet.infura.io/v3/***"
  );
  assert.equal(
    sanitizeRpcUrl("https://bnb-mainnet.g.alchemy.com/v2/my-secret-key"),
    "https://bnb-mainnet.g.alchemy.com/v2/***"
  );
  assert.equal(
    sanitizeRpcUrl("https://rpc.example/apikey/secret-token"),
    "https://rpc.example/apikey/***"
  );
});

test("parseArgs enforces fail-closed validation on RPC URLs, unknown flags, empty --out, and safe integers", () => {
  assert.throws(() => parseArgs(["--contract", ISSUER_1, "--rpc", "file:///etc/passwd"]), /http: or https:/);
  assert.throws(() => parseArgs(["--contract", ISSUER_1, "--rpc", "not-a-url"]), /valid http\(s\) URL/);
  assert.throws(() => parseArgs(["--contract", ISSUER_1, "--inital-issuer", ISSUER_2]), /unknown option/);
  assert.throws(() => parseArgs(["--contract", ISSUER_1, "extra-arg"]), /unexpected positional argument/);
  assert.throws(() => parseArgs(["--contract", ISSUER_1, "--out", "   "]), /--out must be a non-empty/);
  assert.throws(() => parseArgs(["--contract", ISSUER_1, "--from-block", "99999999999999999999"]), /safe integer/);
});

test("decodeLog rejects non-object logs, dirty address padding, and non-hex data words", () => {
  assert.throws(() => decodeLog(null, 100), /log must be an object/);
  assert.throws(
    () => decodeLog({
      topics: [TOPIC.IssuerChanged, "0x" + "1".repeat(24) + ISSUER_1.slice(2)],
      data: dataWords(2)
    }, 100),
    /invalid address padding in topic\[1\]/
  );
  assert.throws(
    () => decodeLog({
      topics: [TOPIC.EnrollmentOffered, b32(1), "0x" + "f".repeat(24) + HUMAN_CTRL.slice(2)],
      data: dataWords(1, 2000, 1)
    }, 100),
    /invalid address padding in topic\[2\]/
  );
  assert.throws(
    () => decodeLog({
      topics: [TOPIC.IssuerChanged, addrTopic(ISSUER_1)],
      data: "0x" + "z".repeat(64)
    }, 100),
    /invalid or short log data/
  );
});

test("isRangeLimitError and getLogsAdaptive avoid query amplification and enforce maxLogs", async () => {
  const contract = "0x9999999999999999999999999999999999999999";
  assert.equal(isRangeLimitError({ rpcError: { code: -32005, message: "limit" } }), true);
  assert.equal(isRangeLimitError({ rpcError: { code: -32000, message: "exceed maximum block range" } }), true);
  assert.equal(isRangeLimitError({ httpStatus: 413 }), true);
  assert.equal(isRangeLimitError({ rpcError: { code: -32601, message: "Method not found" } }), false);
  assert.equal(isRangeLimitError({ rpcError: { code: -32602, message: "invalid address" } }), false);

  let nonRangeCalls = 0;
  await assert.rejects(
    getLogsAdaptive("http://127.0.0.1:1", contract, 0, 9999, [], {
      rpcFn: async () => {
        nonRangeCalls++;
        throw Object.assign(new Error("Method not found"), { rpcError: { code: -32601, message: "Method not found" } });
      }
    }),
    /Method not found/
  );
  assert.equal(nonRangeCalls, 1);

  let rangeCalls = 0;
  const out = [];
  await assert.rejects(
    getLogsAdaptive("http://127.0.0.1:1", contract, 0, 10, out, {
      maxLogs: 2,
      rpcFn: async (_url, _method, [filter]) => {
        rangeCalls++;
        const from = Number(BigInt(filter.fromBlock));
        const to = Number(BigInt(filter.toBlock));
        if (to - from > 5) {
          throw Object.assign(new Error("block range too wide"), { rpcError: { code: -32005, message: "block range too wide" } });
        }
        return [{ id: 1 }, { id: 2 }, { id: 3 }];
      }
    }),
    /exceeded maxLogs limit \(2\)/
  );
  assert.equal(rangeCalls, 2);
});

test("mapWithConcurrency bounds in-flight workers and preserves order", async () => {
  let inFlight = 0;
  let maxInFlight = 0;
  const results = await mapWithConcurrency([10, 20, 30, 40, 50], 2, async (x) => {
    inFlight++;
    maxInFlight = Math.max(maxInFlight, inFlight);
    await new Promise(r => setTimeout(r, 5));
    inFlight--;
    return x * 2;
  });
  assert.deepEqual(results, [20, 40, 60, 80, 100]);
  assert.ok(maxInFlight <= 2 && maxInFlight >= 1);
});

test("mapWithConcurrency keeps input indices when a slow first lookup finishes last", async () => {
  let releaseFirst;
  const first = new Promise(resolve => { releaseFirst = resolve; });
  const completed = [];
  const batch = mapWithConcurrency([30, 10, 30, 20], 2, async (value, index) => {
    if (index === 0) await first;
    completed.push(index);
    return [value, index];
  });

  // The free worker can drain the queue even while the first lookup is pending.
  await new Promise(resolve => setImmediate(resolve));
  const beforeRelease = completed.slice();
  releaseFirst();
  const results = await batch;
  assert.deepEqual(beforeRelease, [1, 2, 3]);
  assert.deepEqual(completed, [1, 2, 3, 0]);
  assert.deepEqual(results, [[30, 0], [10, 1], [30, 2], [20, 3]]);
});

test("mapWithConcurrency stops scheduling queued lookups after a worker fails", async () => {
  const started = [];
  const failure = new Error("block unavailable");
  let finishLookup;
  const inFlight = new Promise(resolve => { finishLookup = resolve; });
  const batch = mapWithConcurrency([10, 20, 30, 40], 2, async bn => {
    started.push(bn);
    if (bn === 10) throw failure;
    if (bn === 20) await inFlight;
  });

  await assert.rejects(batch, err => err === failure);
  finishLookup();
  // Let the other worker resume and attempt to take another item.
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(started, [10, 20]);
});

test("E2E CLI caches block timestamps, reuses toBlock & log.blockTimestamp, and fails fast on non-range errors", async () => {
  const contract = "0x9999999999999999999999999999999999999999";
  const owner = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const id1 = b32(21);
  const id2 = b32(22);
  const logs = [
    {
      transactionHash: "0x21", blockNumber: "0xa", logIndex: "0x0",
      topics: [TOPIC.EnrollmentOffered, id1, addrTopic(HUMAN_CTRL)],
      data: dataWords(1, 5000, 1)
    },
    {
      transactionHash: "0x22", blockNumber: "0xa", logIndex: "0x1",
      topics: [TOPIC.Registered, id1, addrTopic(HUMAN_CTRL)],
      data: dataWords(1, 5000, 1)
    },
    {
      transactionHash: "0x23", blockNumber: "0xc", logIndex: "0x0",
      blockTimestamp: "0x4b0",
      topics: [TOPIC.EnrollmentOffered, id2, addrTopic(ENT_CTRL)],
      data: dataWords(2, 6000, 1)
    },
    {
      transactionHash: "0x24", blockNumber: "0x19", logIndex: "0x0",
      topics: [TOPIC.Registered, id2, addrTopic(ENT_CTRL)],
      data: dataWords(2, 6000, 1)
    }
  ];

  const blockFetchCounts = new Map();
  let historyAvailable = true;
  let getLogsCalls = 0;
  let failGetLogsNonRange = false;

  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", c => { body += c; });
    req.on("end", () => {
      const { id, method, params } = JSON.parse(body);
      const reply = (result, error) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(error ? { jsonrpc: "2.0", id, error } : { jsonrpc: "2.0", id, result }));
      };
      if (method === "eth_chainId") return reply("0x38");
      if (method === "eth_blockNumber") return reply("0x19");
      if (method === "eth_getBlockByNumber") {
        const bn = Number(BigInt(params[0]));
        blockFetchCounts.set(bn, (blockFetchCounts.get(bn) ?? 0) + 1);
        if (!historyAvailable && bn < 25) return reply(null);
        return reply({ timestamp: "0x" + (bn === 25 ? 2000 : 1000).toString(16) });
      }
      if (method === "eth_call") {
        const sel = params[0]?.data;
        if (sel === SEL.owner) return reply(addrTopic(owner));
        if (sel === SEL.issuer) return reply(addrTopic(ISSUER_1));
        if (sel === SEL.issuerEpoch) return reply(dataWords(1));
      }
      if (method === "eth_getLogs") {
        getLogsCalls++;
        if (failGetLogsNonRange) {
          return reply(null, { code: -32601, message: "eth_getLogs disabled" });
        }
        return reply(logs);
      }
      return reply(null, { code: -32601, message: `Unsupported: ${method}` });
    });
  });

  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const rpcUrl = `http://127.0.0.1:${port}`;
  try {
    const res = await execFileAsync(process.execPath, [
      SCRIPT_PATH, "--contract", contract, "--rpc", rpcUrl, "--from-block", "0", "--to-block", "25"
    ], { encoding: "utf8" });
    const report = JSON.parse(res.stdout);
    assert.equal(report.counts.activeRecords, 2);
    assert.equal(blockFetchCounts.get(25), 1);
    assert.equal(blockFetchCounts.get(10), 1);
    assert.equal(blockFetchCounts.get(12), undefined);

    // Only the second log in block 10 includes its time. Historical blocks are now unavailable.
    logs[1].blockTimestamp = "0x3e8";
    historyAvailable = false;
    blockFetchCounts.clear();
    const mixed = await execFileAsync(process.execPath, [
      SCRIPT_PATH, "--contract", contract, "--rpc", rpcUrl, "--from-block", "0", "--to-block", "25"
    ], { encoding: "utf8" });
    assert.deepEqual(JSON.parse(mixed.stdout).counts, report.counts);
    assert.deepEqual([...blockFetchCounts], [[25, 1]]);

    getLogsCalls = 0;
    failGetLogsNonRange = true;
    await assert.rejects(
      execFileAsync(process.execPath, [
        SCRIPT_PATH, "--contract", contract, "--rpc", rpcUrl, "--from-block", "0", "--to-block", "25"
      ], { encoding: "utf8" }),
      err => err.code === 1 && /eth_getLogs disabled/.test(err.stderr)
    );
    assert.equal(getLogsCalls, 1, "non-range error should not bisect into multiple eth_getLogs calls");
  } finally {
    server.close();
  }
});

test("CLI rejects non-zero address padding before publishing a registry snapshot", async () => {
  for (const field of ["owner", "issuer"]) {
    let logRequests = 0;
    await withMockRpc((req, res) => {
      let result;
      if (req.method === "eth_chainId") result = "0x38";
      if (req.method === "eth_blockNumber") result = "0x5";
      if (req.method === "eth_getBlockByNumber") result = { timestamp: "0x64" };
      if (req.method === "eth_call") {
        const selector = req.params[0].data;
        result = selector === SEL.issuerEpoch ? dataWords(1) : addrTopic(ISSUER_1);
        if (selector === SEL[field]) result = "0x" + "0".repeat(23) + "1" + ISSUER_1.slice(2);
      }
      if (req.method === "eth_getLogs") {
        logRequests++;
        result = [];
      }
      res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result }));
    }, async url => {
      await assert.rejects(
        execFileAsync(process.execPath, [SCRIPT_PATH, "--contract", ISSUER_1, "--rpc", url]),
        err => err.code === 1 && err.stdout === "" &&
          err.stderr.includes(`eth_call ${field}() returned invalid address padding`)
      );
      assert.equal(logRequests, 0);
    });
  }
});

test("parseCliArgs enforces fail-closed validation on unknown flags, positionals, duplicates, empty --out, and non-decimal ints", () => {
  assert.throws(() => parseCliArgs(["--contract", ISSUER_1, "--inital-issuer", ISSUER_2], {}), /unknown option/);
  assert.throws(() => parseCliArgs(["--contract", ISSUER_1, "extra-arg"], {}), /unexpected positional argument/);
  assert.throws(() => parseCliArgs(["--contract", ISSUER_1, "--contract", ISSUER_2], {}), /duplicate option/);
  assert.throws(() => parseCliArgs(["--contract", ISSUER_1, "--out", ""], {}), /non-empty file path/);
  assert.throws(() => parseCliArgs(["--contract", ISSUER_1, "--from-block", "0x10"], {}), /non-negative integer/);
  assert.throws(() => parseCliArgs(["--contract", ISSUER_1, "--now", "1e5"], {}), /non-negative integer/);
  assert.throws(() => parseCliArgs(["--contract", ISSUER_1, "--from-block", "99999999999999999999"], {}), /safe integer/);
});

test("CLI enforces fail-closed validation on unknown flags, reorged logs, mismatched log address, and malformed hex ints", async () => {
  await assert.rejects(
    runCli(["--contract", CONTRACT, "--inital-issuer", ISSUER_1]),
    err => err.code === 1 && /unknown option: --inital-issuer/.test(err.stderr)
  );

  // Skip removed=true logs so reorged events are not replayed.
  await withMockRpc((req, res) => {
    let result;
    if (req.method === "eth_chainId") result = "0x38";
    if (req.method === "eth_blockNumber") result = "0x5";
    if (req.method === "eth_getBlockByNumber") result = { timestamp: "0x64" };
    if (req.method === "eth_call") {
      const selector = req.params[0].data;
      result = selector === SEL.issuerEpoch ? dataWords(1) : addrTopic(ISSUER_1);
    }
    if (req.method === "eth_getLogs") {
      result = [
        {
          address: CONTRACT,
          removed: true,
          transactionHash: "0x01",
          blockNumber: "0x3",
          logIndex: "0x0",
          topics: [TOPIC.Registered, b32(1), addrTopic(HUMAN_CTRL)],
          data: dataWords(1, 500, 1)
        }
      ];
    }
    res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result }));
  }, async url => {
    const out = await runCli(["--contract", CONTRACT, "--rpc", url, "--now", "100"]);
    const report = JSON.parse(out.stdout);
    assert.equal(report.counts.totalEvents, 0);
    assert.equal(report.counts.activeRecords, 0);
  });

  // Reject logs from a different contract address.
  await withMockRpc((req, res) => {
    let result;
    if (req.method === "eth_chainId") result = "0x38";
    if (req.method === "eth_blockNumber") result = "0x5";
    if (req.method === "eth_getBlockByNumber") result = { timestamp: "0x64" };
    if (req.method === "eth_call") {
      const selector = req.params[0].data;
      result = selector === SEL.issuerEpoch ? dataWords(1) : addrTopic(ISSUER_1);
    }
    if (req.method === "eth_getLogs") {
      result = [
        {
          address: ISSUER_2,
          transactionHash: "0x01",
          blockNumber: "0x3",
          logIndex: "0x0",
          topics: [TOPIC.Registered, b32(1), addrTopic(HUMAN_CTRL)],
          data: dataWords(1, 500, 1)
        }
      ];
    }
    res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result }));
  }, async url => {
    await assert.rejects(
      runCli(["--contract", CONTRACT, "--rpc", url]),
      err => err.code === 1 && /unexpected address/.test(err.stderr)
    );
  });

  // Reject malformed hex integer in eth_chainId.
  await withMockRpc((req, res) => {
    const result = req.method === "eth_chainId" ? "0x" : "0x5";
    res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result }));
  }, async url => {
    await assert.rejects(
      runCli(["--contract", CONTRACT, "--rpc", url]),
      err => err.code === 1 && /eth_chainId must be a 0x-hex integer/.test(err.stderr)
    );
  });
});

test("replayRegistryEvents covers suspended-to-revoked, Registered epoch advancement, strict renewal, and expiry boundaries", () => {
  const mkOffer = (tx, bn, id, ctrl, kindCode, validUntil, epoch) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.EnrollmentOffered, id, addrTopic(ctrl)],
    data: dataWords(kindCode, validUntil, epoch)
  }, bn * 10);
  const mkReg = (tx, bn, id, ctrl, kindCode, validUntil, epoch) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.Registered, id, addrTopic(ctrl)],
    data: dataWords(kindCode, validUntil, epoch)
  }, bn * 10);
  const mkSusp = (tx, bn, id) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.Suspended, id], data: "0x"
  }, bn * 10);
  const mkRev = (tx, bn, id) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.Revoked, id], data: "0x"
  }, bn * 10);

  const idSuspRev = b32(81);
  const idRenew = b32(82);
  const idExactBoundary = b32(83);
  const idStaleOffer = b32(84);
  const idPartialReg = b32(85);
  const idOfferBoundary = b32(86);

  const events = [
    // 1) suspended -> revoked clears suspended flag and counts only as revoked
    mkReg("0xe1", 1, idSuspRev, HUMAN_CTRL, 1, 5000, 1),
    mkSusp("0xe2", 2, idSuspRev),
    mkRev("0xe3", 3, idSuspRev),
    // 2) active record extended via strictly greater validUntil
    mkReg("0xe4", 4, idRenew, ENT_CTRL, 2, 2000, 1),
    mkOffer("0xe5", 5, idRenew, ENT_CTRL, 2, 4000, 1),
    mkReg("0xe6", 6, idRenew, ENT_CTRL, 2, 4000, 1),
    // 3) exact validUntil === nowSec boundary for Record
    mkReg("0xe7", 7, idExactBoundary, HUMAN_CTRL, 1, 1000, 1),
    // 4) Registered without prior EnrollmentOffered in slice advances epoch and drops stale offer
    mkOffer("0xe9", 8, idStaleOffer, HUMAN_CTRL, 1, 5000, 1),
    mkReg("0xea", 9, idPartialReg, ENT_CTRL, 2, 5000, 2),
    // 5) exact validUntil === nowSec boundary for Offer (in current epoch 2)
    mkOffer("0xe8", 10, idOfferBoundary, HUMAN_CTRL, 1, 1000, 2)
  ];

  const at999 = replayRegistryEvents(events, { nowSec: 999, initialIssuer: ISSUER_1 });
  assert.equal(at999.state.issuerEpoch, 2);
  assert.equal(at999.counts.suspendedRecords, 0);
  assert.equal(at999.counts.revokedRecords, 1);
  assert.equal(at999.counts.activeRecords, 3); // idRenew, idExactBoundary, idPartialReg
  assert.equal(at999.counts.pendingAcceptableOffers, 1); // idOfferBoundary
  assert.equal(at999.diagnostics.silentOfferInvalidationsByReason.issuer_rotated, 1); // idStaleOffer
  const suspRevRec = at999.records.find(r => r.id === idSuspRev);
  assert.equal(suspRevRec.revoked, true);
  assert.equal(suspRevRec.suspended, false);
  const renewRec = at999.records.find(r => r.id === idRenew);
  assert.equal(renewRec.validUntil, 4000);

  const at1000 = replayRegistryEvents(events, { nowSec: 1000, initialIssuer: ISSUER_1 });
  assert.equal(at1000.counts.activeRecords, 2); // idRenew, idPartialReg (idExactBoundary expired at ==)
  assert.equal(at1000.counts.expiredRecords, 1);
  assert.equal(at1000.counts.pendingAcceptableOffers, 0);
  assert.equal(at1000.diagnostics.silentOfferInvalidationsByReason.expired, 1); // idOfferBoundary
});

test("getLogsAdaptive bisects and recovers on HTTP 413/504, and stops on single-block 413", async () => {
  // 1) HTTP 413 on wide range bisects and recovers logs without retrying the wide range
  let calls413 = 0;
  await withMockRpc((req, res) => {
    calls413++;
    const from = Number(BigInt(req.params[0].fromBlock));
    const to = Number(BigInt(req.params[0].toBlock));
    if (to - from > 5) {
      res.writeHead(413, { "content-type": "text/plain" });
      return res.end("payload too large");
    }
    res.writeHead(200, { "content-type": "application/json" });
    const items = from <= 8 && 8 <= to
      ? [{ transactionHash: "0x11", blockNumber: "0x8", logIndex: "0x0", topics: [], data: "0x" }]
      : [];
    res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: items }));
  }, async url => {
    const out = [];
    await getLogsAdaptive(url, ISSUER_1, 0, 10, out, { tries: 3, backoffMs: 5, timeoutMs: 2000 });
    assert.equal(out.length, 1);
    assert.equal(out[0].blockNumber, "0x8");
    assert.equal(calls413, 3);
  });

  // 2) Single-block HTTP 413 (from === to) cannot bisect further and throws
  let singleCalls = 0;
  await withMockRpc((_req, res) => {
    singleCalls++;
    res.writeHead(413, { "content-type": "text/plain" });
    res.end("payload too large");
  }, async url => {
    await assert.rejects(
      () => getLogsAdaptive(url, ISSUER_1, 5, 5, [], { tries: 2, backoffMs: 5, timeoutMs: 2000 }),
      /RPC HTTP 413 for eth_getLogs/
    );
    assert.equal(singleCalls, 1);
  });
});

test("rpc handles null rejections and decodeLog/replayRegistryEvents reject malformed inputs", async () => {
  await assert.rejects(
    () => rpc("https://user:secret@rpc.example.com/v2/mykey", "eth_chainId", [], { tries: 1, backoffMs: 1 }, async () => {
      throw null;
    }),
    /null/
  );

  assert.throws(
    () => decodeLog({ topics: [TOPIC.Revoked, "0x" + "11".repeat(32)], blockNumber: "not-hex", logIndex: "0x0", data: "0x" }),
    /log\.blockNumber must be a 0x-hex integer/
  );
  assert.throws(
    () => decodeLog({
      topics: [TOPIC.EnrollmentOffered, "0x" + "11".repeat(32), "0x" + "0".repeat(24) + "aa".repeat(20)],
      blockNumber: "0x1",
      logIndex: "0x0",
      data: "0x" + "0".repeat(63) + "1" + "f".repeat(64) + "0".repeat(63) + "1"
    }),
    /exceeds safe integer range/
  );
  assert.throws(() => replayRegistryEvents(null), /events must be an array/);
  assert.throws(() => replayRegistryEvents([], { nowSec: Number.NaN }), /nowSec must be a non-negative finite number/);
  assert.throws(() => replayRegistryEvents([], { nowSec: -1 }), /nowSec must be a non-negative finite number/);
});

test("replayRegistryEvents tracks 2-step ownership, expired/suspended offer acceptability, exact no-op renewal, and multi-epoch rotation", () => {
  const owner1 = "0x5555555555555555555555555555555555555555";
  const owner2 = "0x6666666666666666666666666666666666666666";
  const mkOffer = (tx, bn, id, ctrl, kindCode, validUntil, epoch) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.EnrollmentOffered, id, addrTopic(ctrl)],
    data: dataWords(kindCode, validUntil, epoch)
  }, bn * 10);
  const mkReg = (tx, bn, id, ctrl, kindCode, validUntil, epoch) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.Registered, id, addrTopic(ctrl)],
    data: dataWords(kindCode, validUntil, epoch)
  }, bn * 10);
  const mkSusp = (tx, bn, id) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.Suspended, id], data: "0x"
  }, bn * 10);
  const mkRot = (tx, bn, next, epoch) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.IssuerChanged, addrTopic(next)],
    data: dataWords(epoch)
  }, bn * 10);
  const mkOwnStart = (tx, bn, prev, next) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.OwnershipTransferStarted, addrTopic(prev), addrTopic(next)],
    data: "0x"
  }, bn * 10);
  const mkOwnDone = (tx, bn, prev, next) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.OwnershipTransferred, addrTopic(prev), addrTopic(next)],
    data: "0x"
  }, bn * 10);

  const idExpiredWithOffer = b32(91);
  const idSuspWithShorterOffer = b32(92);
  const idNoopRenewal = b32(93);
  const idEpoch1Offer = b32(94);
  const idEpoch2Offer = b32(95);
  const idEpoch3Offer = b32(96);

  const preTransfer = replayRegistryEvents([
    mkOwnStart("0xf0", 1, owner1, owner2)
  ], { nowSec: 100, initialIssuer: ISSUER_1 });
  assert.equal(preTransfer.state.owner, null);
  assert.equal(preTransfer.state.pendingOwner, owner2);

  const events = [
    mkOwnStart("0xf1", 1, owner1, owner2),
    mkOwnDone("0xf2", 2, owner1, owner2),
    // Expired record (validUntil=500 <= nowSec=1000) with future renewal offer (validUntil=2000)
    mkReg("0xf3", 3, idExpiredWithOffer, HUMAN_CTRL, 1, 500, 1),
    mkOffer("0xf4", 4, idExpiredWithOffer, HUMAN_CTRL, 1, 2000, 1),
    // Suspended record (validUntil=5000) with shorter reinstatement offer (validUntil=2500 > nowSec=1000)
    mkReg("0xf5", 5, idSuspWithShorterOffer, ENT_CTRL, 2, 5000, 1),
    mkSusp("0xf6", 6, idSuspWithShorterOffer),
    mkOffer("0xf7", 7, idSuspWithShorterOffer, ENT_CTRL, 2, 2500, 1),
    // Active record (validUntil=3000) with exact equal validUntil=3000 offer (non_extending_renewal)
    mkReg("0xf8", 8, idNoopRenewal, HUMAN_CTRL, 1, 3000, 1),
    mkOffer("0xf9", 9, idNoopRenewal, HUMAN_CTRL, 1, 3000, 1),
    // Multi-epoch issuer rotation: epoch 1 & 2 offers invalidated, epoch 3 offer survives
    mkOffer("0xfa", 10, idEpoch1Offer, HUMAN_CTRL, 1, 4000, 1),
    mkRot("0xfb", 11, ISSUER_2, 2),
    mkOffer("0xfc", 12, idEpoch2Offer, ENT_CTRL, 2, 4000, 2),
    mkRot("0xfd", 13, ISSUER_1, 3),
    mkOffer("0xfe", 14, idEpoch3Offer, HUMAN_CTRL, 1, 4000, 3)
  ];

  // Evaluate before expiry of idExpiredWithOffer? No, evaluate at nowSec=1000 after epoch 3 rotation.
  // Note: offers at epoch 1 (idExpiredWithOffer, idSuspWithShorterOffer, idNoopRenewal, idEpoch1Offer) were
  // invalidated by epoch 2 rotation; re-verify with epoch-3 offers for expired/suspended/no-op cases too.
  const res = replayRegistryEvents([
    ...events,
    mkOffer("0xff1", 15, idExpiredWithOffer, HUMAN_CTRL, 1, 2000, 3),
    mkOffer("0xff2", 16, idSuspWithShorterOffer, ENT_CTRL, 2, 2500, 3),
    mkOffer("0xff3", 17, idNoopRenewal, HUMAN_CTRL, 1, 3000, 3)
  ], { nowSec: 1000, initialIssuer: ISSUER_1 });

  assert.equal(res.state.owner, owner2);
  assert.equal(res.state.pendingOwner, null);
  assert.equal(res.state.issuer, ISSUER_1);
  assert.equal(res.state.issuerEpoch, 3);
  assert.equal(res.counts.issuerRotations, 2);
  assert.equal(res.counts.expiredRecords, 1);
  assert.equal(res.counts.suspendedRecords, 1);
  assert.equal(res.counts.activeRecords, 1);
  assert.equal(res.counts.pendingAcceptableOffers, 3); // idEpoch3Offer, idExpiredWithOffer, idSuspWithShorterOffer
  assert.deepEqual(
    res.pendingAcceptableOffers.map(o => o.id).sort(),
    [idExpiredWithOffer, idSuspWithShorterOffer, idEpoch3Offer].sort()
  );
  assert.equal(res.counts.unacceptableStoredOffers, 1);
  assert.equal(res.unacceptableOffers[0].id, idNoopRenewal);
  assert.equal(res.unacceptableOffers[0].invalidReason, "non_extending_renewal");
  assert.equal(res.diagnostics.silentOfferInvalidationsByReason.issuer_rotated, 5);
});

test("rpc enforces http(s) URLs fail-closed and redacts secrets across message, stack, and cause", async () => {
  let fetchCalled = 0;
  await assert.rejects(
    () => rpc("file:///etc/passwd", "eth_chainId", [], { tries: 3, backoffMs: 1 }, async () => {
      fetchCalled++;
      return { ok: true, json: async () => ({ result: "0x1" }) };
    }),
    /unsupported RPC URL protocol/
  );
  await assert.rejects(
    () => rpc("", "eth_chainId", [], { tries: 3, backoffMs: 1 }, async () => {
      fetchCalled++;
      return { ok: true, json: async () => ({ result: "0x1" }) };
    }),
    /non-empty http\(s\) URL/
  );
  assert.equal(fetchCalled, 0);

  const secretUrl = "https://user:topsecret@rpc.example.com/v2/liveapikey?key=val";
  const innerCause = new Error(`connect ECONNREFUSED ${secretUrl} (auth user:topsecret@rpc.example.com)`);
  innerCause.stack = `Error: connect ECONNREFUSED ${secretUrl}\n    at socket (net.js:1:1)`;
  const outerErr = new TypeError(`fetch failed for ${secretUrl}`, { cause: innerCause });
  outerErr.stack = `TypeError: fetch failed for ${secretUrl}\n    at fetch (undici.js:1:1)`;

  await assert.rejects(
    () => rpc(secretUrl, "eth_chainId", [], { tries: 1, backoffMs: 1 }, async () => {
      throw outerErr;
    }),
    err => {
      assert.doesNotMatch(err.message, /topsecret|liveapikey|key=val/);
      assert.doesNotMatch(err.stack ?? "", /topsecret|liveapikey|key=val/);
      assert.match(err.message, /https:\/\/\*\*\*@rpc\.example\.com\/v2\/\*\*\*\?key=\*\*\*/);
      assert.ok(err.cause instanceof Error);
      assert.doesNotMatch(err.cause.message, /topsecret|liveapikey|key=val/);
      assert.doesNotMatch(err.cause.stack ?? "", /topsecret|liveapikey|key=val/);
      assert.match(err.cause.message, /\*\*\*@rpc\.example\.com/);
      return true;
    }
  );

  const timeoutCause = Object.assign(new Error(`aborted ${secretUrl}`), { name: "TimeoutError" });
  await assert.rejects(
    () => rpc(secretUrl, "eth_blockNumber", [], { tries: 1, timeoutMs: 25, backoffMs: 1 }, async () => {
      throw timeoutCause;
    }),
    err => {
      assert.match(err.message, /RPC timeout after 25ms for eth_blockNumber/);
      assert.ok(err.cause instanceof Error);
      assert.doesNotMatch(err.cause.message, /topsecret|liveapikey|key=val/);
      return true;
    }
  );
});

test("replayRegistryEvents and rpc handle null options, HTTP 408 retry, HTTP 401 fail-fast, and --out write failure", async () => {
  // 1) replayRegistryEvents rejects null/non-object entries, non-string initialIssuer, and accepts null opts
  assert.throws(() => replayRegistryEvents([null]), /event entry must be an object/);
  assert.throws(() => replayRegistryEvents(["bad"]), /event entry must be an object/);
  assert.throws(() => replayRegistryEvents([], { initialIssuer: 123 }), /initialIssuer must be a string or null/);
  const emptyReplay = replayRegistryEvents([], null);
  assert.equal(emptyReplay.counts.totalEvents, 0);

  // 2) rpc handles null opts cleanly
  const okRes = await rpc("https://rpc.example.com", "eth_chainId", [], null, async () => ({
    ok: true,
    json: async () => ({ jsonrpc: "2.0", id: 1, result: "0x38" })
  }));
  assert.equal(okRes, "0x38");

  // 3) rpc retries transient HTTP 408 Request Timeout and recovers
  let attempts408 = 0;
  const recovered = await rpc("https://rpc.example.com", "eth_blockNumber", [], { tries: 3, backoffMs: 1 }, async () => {
    attempts408++;
    if (attempts408 === 1) {
      return { ok: false, status: 408, text: async () => "request timeout" };
    }
    return { ok: true, json: async () => ({ jsonrpc: "2.0", id: 2, result: "0x10" }) };
  });
  assert.equal(recovered, "0x10");
  assert.equal(attempts408, 2);

  // 4) rpc fails fast on HTTP 401 (unauthorized/permission denied) without retrying
  let attempts401 = 0;
  await assert.rejects(
    () => rpc("https://rpc.example.com", "eth_chainId", [], { tries: 3, backoffMs: 1 }, async () => {
      attempts401++;
      return { ok: false, status: 401, text: async () => "unauthorized" };
    }),
    err => err.httpStatus === 401 && err.nonRetryable === true && /RPC HTTP 401 for eth_chainId/.test(err.message)
  );
  assert.equal(attempts401, 1);

  // 5) File output failures should explain how to retry without reporting success.
  await withMockRpc((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    if (req.method === "eth_chainId") return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: "0x38" }));
    if (req.method === "eth_blockNumber") return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: "0x0" }));
    if (req.method === "eth_getBlockByNumber") return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { timestamp: "0x64" } }));
    if (req.method === "eth_call") {
      const data = req.params[0]?.data;
      if (data === SEL.issuerEpoch) return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: "0x" + "0".repeat(63) + "1" }));
      return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: addrTopic(ISSUER_1) }));
    }
    if (req.method === "eth_getLogs") return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: [] }));
    res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: null }));
  }, async url => {
    for (const [path, hint] of [
      ["/nonexistent_bnp_dir/out.json", /ENOENT.*parent directory/],
      [tmpdir(), /EISDIR.*file name/]
    ]) {
      await assert.rejects(
        runCli(["--contract", CONTRACT, "--rpc", url, "--from-block", "0", "--to-block", "0", "--out", path]),
        err => {
          assert.equal(err.code, 1);
          assert.equal(err.stdout, "");
          assert.match(err.stderr, /^FAILED: Could not write report to --out/);
          assert.match(err.stderr, hint);
          assert.doesNotMatch(err.stderr, /active=|Run with --help/);
          return true;
        }
      );
    }
  });
});

test("replayRegistryEvents reports accurate unacceptable offer reasons and CLI usage errors hint --help", async () => {
  const report = replayRegistryEvents(
    [
      { event: "EnrollmentOffered", id: b32(101), controller: HUMAN_CTRL, kind: "Human", kindCode: 1, validUntil: 2000, epoch: 1, blockNumber: 10, txHash: "0x1" }
    ],
    { nowSec: 1000, initialIssuer: ISSUER_1, onChainEpoch: 2 }
  );
  const offerWarning = report.diagnostics.warnings.find(w => w.includes("stored offer(s) cannot be accepted"));
  assert.ok(offerWarning, "expected unacceptable offer warning");
  assert.match(offerWarning, /\(issuer_rotated\)/);
  assert.doesNotMatch(offerWarning, /non-extending renewal/);

  await assert.rejects(
    runCli([]),
    err => err.code === 1 && /FAILED: --contract/.test(err.stderr) && /Run with --help for usage\./.test(err.stderr)
  );
  await assert.rejects(
    runCli(["--unknown"]),
    err => err.code === 1 && /FAILED: unknown option: --unknown/.test(err.stderr) && /Run with --help for usage\./.test(err.stderr)
  );
});

test("replayRegistryEvents preserves status/offer precedence past expiry and accepts strict extension offers", () => {
  const mkOffer = (tx, bn, id, ctrl, kindCode, validUntil, epoch) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.EnrollmentOffered, id, addrTopic(ctrl)],
    data: dataWords(kindCode, validUntil, epoch)
  }, bn * 10);
  const mkReg = (tx, bn, id, ctrl, kindCode, validUntil, epoch) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.Registered, id, addrTopic(ctrl)],
    data: dataWords(kindCode, validUntil, epoch)
  }, bn * 10);
  const mkSusp = (tx, bn, id) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.Suspended, id], data: "0x"
  }, bn * 10);
  const mkRev = (tx, bn, id) => decodeLog({
    transactionHash: tx, blockNumber: hex(bn), logIndex: "0x0",
    topics: [TOPIC.Revoked, id], data: "0x"
  }, bn * 10);

  const idRevExpired = b32(111);
  const idSuspExpired = b32(112);
  const idStrictRenewOffer = b32(113);
  const idRotAndExpiredOffer = b32(114);
  const idExpAndNonExtOffer = b32(115);

  const events = [
    // Revoked record whose validUntil has also elapsed must remain "revoked"
    mkReg("0xd1", 1, idRevExpired, HUMAN_CTRL, 1, 500, 1),
    mkRev("0xd2", 2, idRevExpired),
    // Suspended record whose validUntil has also elapsed must remain "suspended"
    mkReg("0xd3", 3, idSuspExpired, ENT_CTRL, 2, 500, 1),
    mkSusp("0xd4", 4, idSuspExpired),
    // Active record with an unaccepted strictly extending renewal offer
    mkReg("0xd5", 5, idStrictRenewOffer, HUMAN_CTRL, 1, 2000, 1),
    mkOffer("0xd6", 6, idStrictRenewOffer, HUMAN_CTRL, 1, 3000, 1),
    // Active record with an offer that is both expired and non-extending -> "expired" takes precedence
    mkReg("0xd7", 7, idExpAndNonExtOffer, ENT_CTRL, 2, 2000, 1),
    mkOffer("0xd8", 8, idExpAndNonExtOffer, ENT_CTRL, 2, 900, 1),
    // Offer that is both stale-epoch (after onChainEpoch=2) and expired -> "issuer_rotated" takes precedence
    mkOffer("0xd9", 9, idRotAndExpiredOffer, HUMAN_CTRL, 1, 900, 1)
  ];

  // Evaluate with onChainEpoch=2 so epoch-1 offers are checked for issuer_rotated precedence
  const res = replayRegistryEvents(events, {
    nowSec: 1000,
    initialIssuer: ISSUER_1,
    onChainEpoch: 2
  });

  assert.equal(res.counts.revokedRecords, 1);
  assert.equal(res.counts.suspendedRecords, 1);
  assert.equal(res.counts.expiredRecords, 0);
  assert.equal(res.counts.activeRecords, 2);
  assert.equal(res.records.find(r => r.id === idRevExpired)?.status, "revoked");
  assert.equal(res.records.find(r => r.id === idSuspExpired)?.status, "suspended");

  const rotReason = res.unacceptableOffers.find(o => o.id === idRotAndExpiredOffer)?.invalidReason;
  assert.equal(rotReason, "issuer_rotated");

  // Re-run without onChainEpoch so epoch=1 offers are evaluated on expiry & renewal
  const epoch1Res = replayRegistryEvents(events, {
    nowSec: 1000,
    initialIssuer: ISSUER_1
  });
  assert.deepEqual(epoch1Res.pendingAcceptableOffers.map(o => o.id), [idStrictRenewOffer]);
  assert.equal(
    epoch1Res.unacceptableOffers.find(o => o.id === idExpAndNonExtOffer)?.invalidReason,
    "expired"
  );
});

test("CLI deduplicates duplicate (blockNumber, logIndex) logs returned by RPC", async () => {
  const idDup = b32(120);
  const dupLog = {
    address: CONTRACT,
    transactionHash: "0xdup1",
    blockNumber: "0x5",
    logIndex: "0x0",
    topics: [TOPIC.Registered, idDup, addrTopic(HUMAN_CTRL)],
    data: dataWords(1, 5000, 1)
  };
  await withMockRpc((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    if (req.method === "eth_chainId") return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: "0x38" }));
    if (req.method === "eth_blockNumber") return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: "0xa" }));
    if (req.method === "eth_getBlockByNumber") return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { timestamp: hex(1000) } }));
    if (req.method === "eth_call") {
      const data = req.params[0]?.data;
      if (data === SEL.issuerEpoch) return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: "0x" + "0".repeat(63) + "1" }));
      return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: addrTopic(ISSUER_1) }));
    }
    if (req.method === "eth_getLogs") return res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: [
      { ...dupLog, removed: true }, dupLog, dupLog, { ...dupLog, removed: true }
    ] }));
    res.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: null }));
  }, async url => {
    const res = await runCli(["--contract", CONTRACT, "--rpc", url, "--from-block", "0", "--to-block", "10"]);
    const report = JSON.parse(res.stdout);
    assert.match(res.stderr, /rawLogs=4 removedLogs=2 duplicateLogs=1\b/);
    assert.equal(report.counts.totalEvents, 1);
    assert.equal(report.counts.registeredEvents, 1);
    assert.equal(report.counts.activeRecords, 1);
  });
});

test("security boundaries: rpc redacts normalized URLs, path/query fragments, and AggregateError.errors; parseArgs & replayRegistryEvents validate inputs", async () => {
  // 1) Normalized URL (:443), path/query fragments, and AggregateError.errors redaction
  const rawUrlWithPort = "https://user:topsecret@RPC.EXAMPLE.COM:443/v2/liveapikey?token=secretval";
  const aggInner1 = new Error("connect ECONNREFUSED 127.0.0.1:443 for https://user:topsecret@rpc.example.com/v2/liveapikey?token=secretval");
  const aggInner2 = new Error("request path /v2/liveapikey?token=secretval failed");
  const aggErr = new AggregateError([aggInner1, aggInner2], `fetch failed for ${rawUrlWithPort}`);
  const outerCauseErr = new TypeError("fetch failed", { cause: aggErr });

  await assert.rejects(
    () => rpc(rawUrlWithPort, "eth_chainId", [], { tries: 1, backoffMs: 1 }, async () => {
      throw outerCauseErr;
    }),
    err => {
      assert.doesNotMatch(err.cause.message, /topsecret|liveapikey|secretval/);
      assert.doesNotMatch(err.cause.errors[0].message, /topsecret|liveapikey|secretval/);
      assert.doesNotMatch(err.cause.errors[1].message, /liveapikey|secretval/);
      assert.match(err.cause.errors[1].message, /\/v2\/\*\*\*\?token=\*\*\*/);
      return true;
    }
  );

  // 1b) Username-only basic-auth token without password colon
  await assert.rejects(
    () => rpc("https://onlytoken@rpc.example.com/v2/mykey", "eth_chainId", [], { tries: 1, backoffMs: 1 }, async () => {
      throw new Error("dial onlytoken@rpc.example.com failed");
    }),
    err => {
      assert.doesNotMatch(err.message, /onlytoken|mykey/);
      assert.match(err.message, /\*\*\*@rpc\.example\.com/);
      return true;
    }
  );

  // 2) parseArgs rejects duplicate flags fail-closed
  assert.throws(
    () => parseArgs(["--contract", CONTRACT, "--contract", ISSUER_1]),
    /duplicate option: --contract/
  );

  // 3) replayRegistryEvents rejects missing or empty event id
  for (const evName of ["EnrollmentOffered", "Registered", "Revoked", "Suspended"]) {
    assert.throws(
      () => replayRegistryEvents([{ event: evName, epoch: 1, validUntil: 2000 }], { nowSec: 1000 }),
      new RegExp(`${evName} event missing valid id`)
    );
    assert.throws(
      () => replayRegistryEvents([{ event: evName, id: "   ", epoch: 1, validUntil: 2000 }], { nowSec: 1000 }),
      new RegExp(`${evName} event missing valid id`)
    );
  }
});

test("replayRegistryEvents tracks partial-range Revoked/Suspended without prior Registered and normalizes hex case", () => {
  const idPartialRev = "0x" + "AA".repeat(32);
  const idPartialSusp = "0x" + "BB".repeat(32);
  const idPartialReinstate = "0x" + "CC".repeat(32);
  const mixedIssuer = "0x" + ISSUER_2.slice(2).toUpperCase();
  const mixedCtrl = "0x" + HUMAN_CTRL.slice(2).toUpperCase();
  const mixedOwner = "0x" + "AbCd".repeat(10);

  const summary = replayRegistryEvents([
    { event: "OwnershipTransferStarted", newOwner: mixedOwner },
    { event: "OwnershipTransferred", newOwner: mixedOwner },
    { event: "IssuerChanged", issuer: mixedIssuer, epoch: 2, blockNumber: 10, txHash: "0x1" },
    { event: "Revoked", id: idPartialRev, blockNumber: 11, txHash: "0x2" },
    { event: "Suspended", id: idPartialSusp, blockNumber: 12, txHash: "0x3" },
    { event: "Suspended", id: idPartialReinstate, blockNumber: 13, txHash: "0x4" },
    {
      event: "EnrollmentOffered",
      id: idPartialReinstate.toLowerCase(),
      controller: mixedCtrl,
      kind: "Human",
      kindCode: 1,
      validUntil: 5000,
      epoch: 2,
      blockNumber: 14,
      txHash: "0x5"
    },
    {
      event: "Registered",
      id: idPartialReinstate,
      controller: mixedCtrl,
      kind: "Human",
      kindCode: 1,
      validUntil: 5000,
      epoch: 2,
      blockNumber: 15,
      txHash: "0x6"
    }
  ], { nowSec: 1000, initialIssuer: ISSUER_1 });

  assert.equal(summary.state.owner, mixedOwner.toLowerCase());
  assert.equal(summary.state.pendingOwner, null);
  assert.equal(summary.state.issuer, ISSUER_2);
  assert.equal(summary.counts.totalRecords, 3);
  assert.equal(summary.counts.revokedRecords, 1);
  assert.equal(summary.counts.suspendedRecords, 1);
  assert.equal(summary.counts.activeRecords, 1);
  assert.equal(summary.counts.activeHuman, 1);

  const revRec = summary.records.find(r => r.id === idPartialRev.toLowerCase());
  assert.equal(revRec?.status, "revoked");
  assert.equal(revRec?.revoked, true);
  assert.equal(revRec?.suspended, false);

  const suspRec = summary.records.find(r => r.id === idPartialSusp.toLowerCase());
  assert.equal(suspRec?.status, "suspended");
  assert.equal(suspRec?.suspended, true);

  const reinstatedRec = summary.records.find(r => r.id === idPartialReinstate.toLowerCase());
  assert.equal(reinstatedRec?.status, "active");
  assert.equal(reinstatedRec?.controller, HUMAN_CTRL);
});

test("getLogsAdaptive counts prior windows and both halves against one maxLogs limit", async () => {
  const prior = { blockNumber: "0x0" };
  const out = [prior];
  const ranges = [];
  const rpcFn = async (_url, _method, [{ fromBlock, toBlock }]) => {
    ranges.push([fromBlock, toBlock]);
    if (fromBlock === "0x1" && toBlock === "0x4") {
      throw Object.assign(new Error("range too wide"), { httpStatus: 413 });
    }
    return [{ blockNumber: fromBlock }, { blockNumber: toBlock }];
  };
  const scan = maxLogs => getLogsAdaptive("http://localhost", CONTRACT, 1, 4, out, { rpcFn, maxLogs });

  // Each half fits alone. The second half exceeds the cumulative limit by one.
  await assert.rejects(scan(4), { message: "eth_getLogs exceeded maxLogs limit (4)", nonRetryable: true });
  assert.deepEqual(ranges, [["0x1", "0x4"], ["0x1", "0x2"], ["0x3", "0x4"]]);
  assert.deepEqual(out, [prior]);

  await scan(5);
  assert.deepEqual(out.map(log => log.blockNumber), ["0x0", "0x1", "0x2", "0x3", "0x4"]);
});

test("getLogsAdaptive rolls back nested partial results on failure and permits a clean retry", async () => {
  const existing = { blockNumber: "0x0" };
  const out = [existing];
  const denied = Object.assign(new Error("forbidden"), { httpStatus: 403 });
  let fail = true;
  const rpcFn = async (_url, _method, [{ fromBlock, toBlock }]) => {
    if (fromBlock !== toBlock) {
      throw Object.assign(new Error("range too wide"), { httpStatus: 413 });
    }
    if (fail && fromBlock === "0x4") throw denied;
    return [{ blockNumber: fromBlock }];
  };
  const scan = () => getLogsAdaptive("http://localhost", ISSUER_1, 1, 4, out, { rpcFn, maxLogs: 5 });

  await assert.rejects(scan, err => err === denied);
  assert.deepEqual(out, [existing]);

  fail = false;
  await scan();
  assert.deepEqual(out.map(log => log.blockNumber), ["0x0", "0x1", "0x2", "0x3", "0x4"]);
});

test("CLI replays registration and suspension across the 10,000-block scan boundary", async () => {
  const id = b32(121);
  const base = { address: CONTRACT, logIndex: "0x0" };
  const logs = [
    { ...base, blockNumber: hex(10006), blockTimestamp: hex(1000),
      topics: [TOPIC.Registered, id, addrTopic(HUMAN_CTRL)], data: dataWords(1, 5000, 1) },
    { ...base, blockNumber: hex(10007), topics: [TOPIC.Suspended, id], data: "0x" }
  ];
  const ranges = [];
  await withMockRpc(({ method, params, id }, res) => {
    const reply = result => res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
    if (method === "eth_chainId") return reply("0x38");
    if (method === "eth_blockNumber") return reply(hex(10007));
    if (method === "eth_getBlockByNumber") return reply({ timestamp: hex(1001) });
    if (method === "eth_call") return reply(params[0].data === SEL.issuerEpoch ? b32(1) : addrTopic(ISSUER_1));
    if (method === "eth_getLogs") {
      const from = Number(params[0].fromBlock);
      const to = Number(params[0].toBlock);
      ranges.push([from, to]);
      return reply(logs.filter(log => from <= Number(log.blockNumber) && Number(log.blockNumber) <= to));
    }
    return reply(null);
  }, async url => {
    const { stdout, stderr } = await runCli(["--contract", CONTRACT, "--rpc", url, "--from-block", "7"]);
    assert.match(stderr, /rawLogs=2 removedLogs=0 duplicateLogs=0\b/);
    const report = JSON.parse(stdout);
    // Check requests too, since replay deduplication would hide overlapping windows.
    assert.deepEqual(ranges, [[7, 10006], [10007, 10007]]);
    assert.deepEqual(report.scannedBlocks, { from: 7, to: 10007 });
    assert.equal(report.counts.totalEvents, 2);
    assert.equal(report.counts.registeredEvents, 1);
    assert.equal(report.counts.suspendedRecords, 1);
    assert.equal(report.counts.activeRecords, 0);
  });
});

test("buildStatsReport validates and copies only v1 snapshot fields", () => {
  const build = onChainSnapshot => buildStatsReport({
    rpcUrl: "https://rpc.example", chainId: 56, contract: CONTRACT,
    fromBlock: 0, toBlock: 10, events: [], nowSec: 300, onChainSnapshot
  });
  const valid = { owner: OWNER, issuer: ISSUER_2, issuerEpoch: 2 };
  assert.throws(() => build([]), /onChainSnapshot must be an object/);
  for (const field of ["owner", "issuer"]) {
    for (const value of [undefined, null, "0x1234", [valid[field]]]) {
      assert.throws(() => build({ ...valid, [field]: value }),
        { message: `onChainSnapshot.${field} must be a 0x40-hex address` });
    }
  }
  for (const issuerEpoch of [undefined, "2", 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => build({ ...valid, issuerEpoch }), /onChainSnapshot\.issuerEpoch must be a positive safe integer/);
  }

  const input = { ...valid, metadata: 1n };
  const report = build(input);
  input.issuerEpoch = 3;
  assert.deepEqual(JSON.parse(JSON.stringify(report)).onChainSnapshot, valid);
});

test("replayRegistryEvents handles expired-record renewal, pendingOwner overwrite, suspended-offer revocation, and invalid IssuerChanged epoch", () => {
  const owner2 = "0x5555555555555555555555555555555555555555";
  const owner3 = "0x6666666666666666666666666666666666666666";
  const idExpiredRenew = b32(121);
  const idSuspRevWithOffer = b32(122);

  assert.throws(
    () => replayRegistryEvents([{ event: "IssuerChanged", issuer: ISSUER_2 }], { nowSec: 100 }),
    /IssuerChanged event missing valid epoch/
  );
  assert.throws(
    () => replayRegistryEvents([{ event: "IssuerChanged", issuer: ISSUER_2, epoch: 0 }], { nowSec: 100 }),
    /IssuerChanged event missing valid epoch/
  );

  const events = [
    { event: "OwnershipTransferStarted", newOwner: owner2 },
    { event: "OwnershipTransferStarted", newOwner: owner3 },
    { event: "OwnershipTransferred", newOwner: owner3 },
    // Expired record renewed via EnrollmentOffered + Registered -> active again
    { event: "Registered", id: idExpiredRenew, controller: HUMAN_CTRL, kind: "Human", kindCode: 1, validUntil: 500, epoch: 1, blockNumber: 1, txHash: "0x1" },
    { event: "EnrollmentOffered", id: idExpiredRenew, controller: HUMAN_CTRL, kind: "Human", kindCode: 1, validUntil: 2000, epoch: 1, blockNumber: 2, txHash: "0x2" },
    { event: "Registered", id: idExpiredRenew, controller: HUMAN_CTRL, kind: "Human", kindCode: 1, validUntil: 2000, epoch: 1, blockNumber: 3, txHash: "0x3" },
    // Suspended record with a pending reinstatement offer, then revoked -> revoked + offer dropped
    { event: "Registered", id: idSuspRevWithOffer, controller: ENT_CTRL, kind: "Enterprise", kindCode: 2, validUntil: 5000, epoch: 1, blockNumber: 4, txHash: "0x4" },
    { event: "Suspended", id: idSuspRevWithOffer, blockNumber: 5, txHash: "0x5" },
    { event: "EnrollmentOffered", id: idSuspRevWithOffer, controller: ENT_CTRL, kind: "Enterprise", kindCode: 2, validUntil: 6000, epoch: 1, blockNumber: 6, txHash: "0x6" },
    { event: "Revoked", id: idSuspRevWithOffer, blockNumber: 7, txHash: "0x7" }
  ];

  const res = replayRegistryEvents(events, { nowSec: 1000, initialIssuer: ISSUER_1 });
  assert.equal(res.state.owner, owner3);
  assert.equal(res.state.pendingOwner, null);
  assert.equal(res.counts.activeRecords, 1);
  assert.equal(res.counts.activeHuman, 1);
  assert.equal(res.counts.expiredRecords, 0);
  assert.equal(res.counts.suspendedRecords, 0);
  assert.equal(res.counts.revokedRecords, 1);
  assert.equal(res.counts.pendingAcceptableOffers, 0);
  assert.equal(res.diagnostics.silentOfferInvalidationsByReason.revoked, 1);
  assert.equal(res.records.find(r => r.id === idExpiredRenew)?.validUntil, 2000);
  assert.equal(res.records.find(r => r.id === idExpiredRenew)?.status, "active");
  assert.equal(res.records.find(r => r.id === idSuspRevWithOffer)?.status, "revoked");
  assert.equal(res.records.find(r => r.id === idSuspRevWithOffer)?.suspended, false);
});

test("security boundaries: replayRegistryEvents, buildStatsReport, CLI parsers, and rpc enforce fail-closed validation and redact error.url", async () => {
  // 1) replayRegistryEvents rejects missing/invalid validUntil and epoch on EnrollmentOffered / Registered (no fail-open active/acceptable)
  for (const evName of ["EnrollmentOffered", "Registered"]) {
    assert.throws(
      () => replayRegistryEvents([{ event: evName, id: b32(201), epoch: 1 }], { nowSec: 100 }),
      new RegExp(`${evName} event validUntil must be a safe integer >= 0`)
    );
    assert.throws(
      () => replayRegistryEvents([{ event: evName, id: b32(201), validUntil: -1, epoch: 1 }], { nowSec: 100 }),
      new RegExp(`${evName} event validUntil must be a safe integer >= 0`)
    );
    assert.throws(
      () => replayRegistryEvents([{ event: evName, id: b32(201), validUntil: 1000, epoch: 0 }], { nowSec: 100 }),
      new RegExp(`${evName} event epoch must be a safe integer >= 1`)
    );
    assert.throws(
      () => replayRegistryEvents([{ event: evName, id: b32(201), validUntil: 1000, epoch: "1" }], { nowSec: 100 }),
      new RegExp(`${evName} event epoch must be a safe integer >= 1`)
    );
  }

  // 2) buildStatsReport validates all required report parameters fail-closed
  const baseReport = {
    rpcUrl: "https://rpc.example",
    chainId: 56,
    contract: CONTRACT,
    fromBlock: 0,
    toBlock: 10,
    onChainSnapshot: { owner: OWNER, issuer: ISSUER_1, issuerEpoch: 1 },
    events: [],
    nowSec: 100
  };
  assert.throws(() => buildStatsReport(null), /params must be an object/);
  assert.throws(() => buildStatsReport([]), /params must be an object/);
  assert.throws(() => buildStatsReport({ ...baseReport, chainId: -1 }), /chainId must be a non-negative safe integer/);
  assert.throws(() => buildStatsReport({ ...baseReport, contract: "0x1234" }), /contract must be a 0x40-hex address/);
  assert.throws(() => buildStatsReport({ ...baseReport, fromBlock: -1 }), /fromBlock must be a non-negative safe integer/);
  assert.throws(() => buildStatsReport({ ...baseReport, fromBlock: 10, toBlock: 5 }), /toBlock must be a safe integer >= fromBlock/);
  assert.throws(() => buildStatsReport({ ...baseReport, initialIssuer: "bad" }), /initialIssuer must be a 0x40-hex address or null/);
  assert.throws(() => buildStatsReport({ ...baseReport, generatedAt: "  " }), /generatedAt must be a non-empty string/);

  // 3) parseCliArgs and parseArgs reject non-array argv and handle null env
  assert.throws(() => parseCliArgs("not-array"), /argv must be an array/);
  assert.throws(() => parseArgs("not-array"), /argv must be an array/);
  assert.equal(parseCliArgs(["--contract", CONTRACT], null).contract, CONTRACT.toLowerCase());
  assert.equal(parseArgs(["--contract", CONTRACT], undefined).contract, CONTRACT.toLowerCase());

  // 4) rpc validates retry/timeout options and redacts secrets in err.url
  await assert.rejects(
    () => rpc("https://rpc.example", "eth_chainId", [], { tries: Number.NaN }, async () => ({ ok: true })),
    /rpc tries must be a positive safe integer/
  );
  await assert.rejects(
    () => rpc("https://rpc.example", "eth_chainId", [], { tries: 0 }, async () => ({ ok: true })),
    /rpc tries must be a positive safe integer/
  );
  await assert.rejects(
    () => rpc("https://rpc.example", "eth_chainId", [], { timeoutMs: 0 }, async () => ({ ok: true })),
    /rpc timeoutMs must be a positive finite number/
  );
  await assert.rejects(
    () => rpc("https://rpc.example", "eth_chainId", [], { backoffMs: -1 }, async () => ({ ok: true })),
    /rpc backoffMs must be a non-negative finite number/
  );

  const secretUrl = "https://user:topsecret@rpc.example.com/v2/mysecretkey?api_key=secret123";
  await assert.rejects(
    () => rpc(secretUrl, "eth_chainId", [], { tries: 1 }, async () => {
      throw Object.assign(new Error("network failure"), { url: secretUrl });
    }),
    err => {
      assert.doesNotMatch(err.url ?? "", /topsecret|mysecretkey|secret123/);
      assert.match(err.url ?? "", /^https:\/\/\*\*\*@rpc\.example\.com\/v2\/\*\*\*\?api_key=\*\*\*$/);
      return true;
    }
  );
});

test("rpc & sanitizeRpcUrl handle malformed URLs, frozen errors, and non-object JSON-RPC responses", async () => {
  assert.equal(
    sanitizeRpcUrl("http://user:secret@[invalid/v2/key?apiKey=123#frag"),
    "http://***@[invalid/v2/key"
  );

  await assert.rejects(
    () => rpc("http://[invalid", "eth_chainId", [], { tries: 1 }),
    /invalid RPC URL/
  );

  await assert.rejects(
    () => rpc(
      "https://rpc.example/v2/secretKey",
      "eth_chainId",
      [],
      { tries: 1 },
      async () => ({ ok: true, json: async () => null })
    ),
    /Invalid JSON-RPC response for eth_chainId/
  );

  const cause = Object.freeze(new Error("inner https://rpc.example/v2/secretKey?token=abc"));
  const frozenErr = Object.assign(new Error("boom https://rpc.example/v2/secretKey?token=abc", { cause }), {
    httpStatus: 403,
    nonRetryable: true
  });
  Object.defineProperty(frozenErr, "message", { value: frozenErr.message, writable: false, configurable: false });
  Object.freeze(frozenErr);

  const caught = await rpc(
    "https://rpc.example/v2/secretKey?token=abc",
    "eth_chainId",
    [],
    { tries: 1 },
    async () => { throw frozenErr; }
  ).catch(e => e);

  assert.equal(caught.httpStatus, 403);
  assert.equal(caught.nonRetryable, true);
  assert.ok(!caught.message.includes("secretKey"));
  assert.ok(!caught.message.includes("token=abc"));
  assert.ok(caught.cause === cause);
});

test("CLI rejects --from-block exceeding target block and unsafe hex integers", async () => {
  await withMockRpc(({ method, id }, res) => {
    const reply = result => res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
    if (method === "eth_chainId") return reply("0x38");
    if (method === "eth_blockNumber") return reply("0x10");
    return reply(null);
  }, async url => {
    for (const [args, retryBlock] of [[[], 17], [["--to-block", "25"], 25]]) {
      await assert.rejects(
        runCli(["--contract", CONTRACT, "--rpc", url, "--from-block", "17", ...args]),
        err => {
          assert.equal(err.code, 1);
          assert.equal(err.stdout, "");
          assert.match(err.stderr, /--from-block \(17\) exceeds target block \(16\)/);
          assert.ok(err.stderr.includes("The node's latest block is 16."));
          assert.ok(err.stderr.includes(`Retry when the node reaches block ${retryBlock}.`));
          return true;
        }
      );
    }
  });

  await withMockRpc(({ method, id }, res) => {
    const reply = result => res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
    if (method === "eth_chainId") return reply("0x20000000000000"); // 2^53 (unsafe integer)
    return reply(null);
  }, async url => {
    await assert.rejects(
      runCli(["--contract", CONTRACT, "--rpc", url]),
      err => err.code === 1 && /eth_chainId exceeds safe integer range/.test(err.stderr)
    );
  });
});

test("CLI rejects logs outside the effective scan before fetching their timestamps", async () => {
  let blockNumber;
  const lookups = [];
  await withMockRpc(({ method, params, id }, res) => {
    let result;
    if (method === "eth_chainId") result = "0x38";
    if (method === "eth_blockNumber") result = "0x5";
    if (method === "eth_getBlockByNumber") {
      lookups.push(params[0]);
      result = { timestamp: "0x64" };
    }
    if (method === "eth_call") result = params[0].data === SEL.issuerEpoch ? b32(1) : addrTopic(ISSUER_1);
    if (method === "eth_getLogs") result = [{
      address: CONTRACT, blockNumber: hex(blockNumber), logIndex: "0x0",
      topics: [TOPIC.Registered, b32(1), addrTopic(HUMAN_CTRL)],
      data: dataWords(1, 500, 1)
    }];
    res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
  }, async url => {
    // The requested upper bound is clipped to the node's latest block (5).
    for (blockNumber of [2, 6]) {
      await assert.rejects(
        runCli(["--contract", CONTRACT, "--rpc", url, "--from-block", "3", "--to-block", "9"]),
        err => err.code === 1 && err.stdout === "" &&
          err.stderr.includes(`eth_getLogs returned block ${blockNumber} outside scan range [3, 5]`)
      );
    }
    assert.deepEqual(lookups, ["0x5", "0x5"]);
  });
});

test("getLogsAdaptive splits adjacent high safe integers without repeating the parent request", async () => {
  const from = Number.MAX_SAFE_INTEGER - 2;
  const to = from + 1;
  const calls = [];
  const out = [];
  const rpcFn = async (_url, _method, [{ fromBlock, toBlock }]) => {
    calls.push([fromBlock, toBlock]);
    assert.ok(calls.length <= 3, "two blocks require at most one split");
    if (fromBlock !== toBlock) {
      throw Object.assign(new Error("range too wide"), { httpStatus: 413 });
    }
    return [{ blockNumber: fromBlock }];
  };

  await getLogsAdaptive("http://localhost", CONTRACT, from, to, out, { rpcFn });
  assert.deepEqual(calls, [
    [hex(from), hex(to)],
    [hex(from), hex(from)],
    [hex(to), hex(to)]
  ]);
  assert.deepEqual(out.map(log => log.blockNumber), [hex(from), hex(to)]);
});

test("CLI replays out-of-order logs within a block by numeric logIndex", async () => {
  const member = b32(122);
  const base = { address: CONTRACT, blockNumber: "0x5" };
  // Both arrival order and string sorting put 0x10 before 0x2, undoing the suspension.
  const logs = [
    { ...base, logIndex: "0x10", topics: [TOPIC.Suspended, member], data: "0x" },
    { ...base, logIndex: "0x2", topics: [TOPIC.Registered, member, addrTopic(HUMAN_CTRL)],
      data: dataWords(1, 5000, 1) }
  ];
  await withMockRpc(({ method, params, id }, res) => {
    const reply = result => res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
    if (method === "eth_chainId") return reply("0x38");
    if (method === "eth_blockNumber") return reply(base.blockNumber);
    if (method === "eth_getBlockByNumber") return reply({ timestamp: hex(1000) });
    if (method === "eth_call") return reply(params[0].data === SEL.issuerEpoch ? b32(1) : addrTopic(ISSUER_1));
    if (method === "eth_getLogs") return reply(logs);
    return reply(null);
  }, async url => {
    const { stdout } = await runCli(["--contract", CONTRACT, "--rpc", url]);
    const { counts } = JSON.parse(stdout);
    assert.equal(counts.registeredEvents, 1);
    assert.equal(counts.suspendedEvents, 1);
    assert.equal(counts.suspendedRecords, 1);
    assert.equal(counts.activeRecords, 0);
  });
});

test("CLI checks returned block numbers before using target or historical timestamps", async () => {
  let wrongBlock, failedBlock;
  await withMockRpc(({ method, params, id }, res) => {
    const reply = result => res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
    if (method === "eth_chainId") return reply("0x38");
    if (method === "eth_blockNumber") return reply("0xa");
    if (method === "eth_getBlockByNumber") {
      if (params[0] === failedBlock) {
        return res.end(JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32001, message: "block unavailable" } }));
      }
      const number = params[0] === wrongBlock ? "0xb" : params[0];
      return reply({ number, timestamp: "0x64" });
    }
    if (method === "eth_call") return reply(params[0].data === SEL.issuerEpoch ? b32(1) : addrTopic(ISSUER_1));
    if (method === "eth_getLogs") return reply([{
      address: CONTRACT, blockNumber: "0x4", logIndex: "0x0",
      topics: [TOPIC.Registered, b32(1), addrTopic(HUMAN_CTRL)], data: dataWords(1, 500, 1)
    }]);
    return reply(null);
  }, async url => {
    const scan = () => runCli(["--contract", CONTRACT, "--rpc", url]);
    assert.equal(JSON.parse((await scan()).stdout).counts.activeRecords, 1);
    for (failedBlock of ["0xa", "0x4"]) {
      await assert.rejects(scan(), err => {
        assert.equal(err.code, 1);
        assert.equal(err.stdout, "");
        assert.equal(err.stderr.trim(),
          `FAILED: block ${Number(failedBlock)}: RPC eth_getBlockByNumber error (-32001): block unavailable`);
        return true;
      });
    }
    failedBlock = undefined;
    for (wrongBlock of ["0xa", "0x4"]) {
      await assert.rejects(scan(), err => err.code === 1 && err.stdout === "" &&
        err.stderr.includes(`eth_getBlockByNumber(${Number(wrongBlock)}) returned block 11`));
    }
  });
});

test("CLI identifies the failing block and log index without dumping the event", async () => {
  const member = b32(123);
  const base = { address: CONTRACT, blockNumber: "0xa", topics: [TOPIC.Registered, member, addrTopic(HUMAN_CTRL)] };
  await withMockRpc(({ method, params, id }, res) => {
    const reply = result => res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
    if (method === "eth_chainId") return reply("0x38");
    if (method === "eth_blockNumber") return reply("0xa");
    if (method === "eth_getBlockByNumber") return reply({ timestamp: "0x64" });
    if (method === "eth_call") return reply(params[0].data === SEL.issuerEpoch ? b32(1) : addrTopic(ISSUER_1));
    if (method === "eth_getLogs") return reply([
      { ...base, logIndex: "0x10", data: dataWords(1, 500) },
      { ...base, logIndex: "0x2", data: dataWords(1, 500, 1) }
    ]);
    return reply(null);
  }, async url => {
    await assert.rejects(runCli(["--contract", CONTRACT, "--rpc", url]), err => {
      assert.equal(err.code, 1);
      assert.equal(err.stdout, "");
      assert.match(err.stderr, /FAILED: Cannot decode log at block 10, logIndex 16: invalid or short log data at word 2/);
      assert.ok(!err.stderr.includes(member));
      return true;
    });
  });
});

test("CLI keeps the latest offer when a batch arrives in reverse block order with reused log indices", async () => {
  const member = b32(124);
  const base = {
    address: CONTRACT, logIndex: "0x0",
    topics: [TOPIC.EnrollmentOffered, member, addrTopic(HUMAN_CTRL)]
  };
  // Sorting hex strings or trusting response order would restore the older offer.
  const latest = { ...base, blockNumber: "0x10", data: dataWords(1, 6000, 1) };
  const older = { ...base, blockNumber: "0x2", blockTimestamp: hex(900), data: dataWords(1, 5000, 1) };
  await withMockRpc(({ method, params, id }, res) => {
    const reply = result => res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
    if (method === "eth_chainId") return reply("0x38");
    if (method === "eth_blockNumber") return reply(latest.blockNumber);
    if (method === "eth_getBlockByNumber") return reply({ timestamp: hex(1000) });
    if (method === "eth_call") return reply(params[0].data === SEL.issuerEpoch ? b32(1) : addrTopic(ISSUER_1));
    if (method === "eth_getLogs") return reply([latest, older, latest]);
    return reply(null);
  }, async url => {
    const { stdout, stderr } = await runCli(["--contract", CONTRACT, "--rpc", url]);
    const report = JSON.parse(stdout);
    assert.match(stderr, /rawLogs=3 removedLogs=0 duplicateLogs=1\b/);
    assert.equal(report.counts.offersEmitted, 2);
    assert.equal(report.diagnostics.silentOfferInvalidationsByReason.replaced, 1);
    assert.deepEqual(report.pendingAcceptableOffers.map(o => [o.id, o.blockNumber, o.validUntil]),
      [[member, 16, 6000]]);
  });
});

test("CLI refuses conflicting logs at one position before replaying either version", async () => {
  const log = {
    address: CONTRACT, blockNumber: "0xa", logIndex: "0xf",
    blockHash: b32(101), transactionHash: b32(102),
    topics: [TOPIC.Registered, b32(125), addrTopic(HUMAN_CTRL)],
    data: dataWords(1, 5000, 1)
  };
  let batch;
  await withMockRpc(({ method, params, id }, res) => {
    const reply = result => res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
    if (method === "eth_chainId") return reply("0x38");
    if (method === "eth_blockNumber") return reply("0xa");
    if (method === "eth_getBlockByNumber") return reply({ timestamp: hex(1000) });
    if (method === "eth_call") return reply(params[0].data === SEL.issuerEpoch ? b32(1) : addrTopic(ISSUER_1));
    if (method === "eth_getLogs") return reply(batch);
    return reply(null);
  }, async url => {
    const args = ["--contract", CONTRACT, "--rpc", url];
    const changed = { ...log, data: dataWords(1, 500, 1) };
    for (batch of [
      [log, changed], [changed, log],
      [log, { ...log, topics: [TOPIC.Registered, b32(126), addrTopic(HUMAN_CTRL)] }],
      [log, { ...log, blockHash: b32(103) }],
      [log, { ...log, transactionHash: b32(104) }]
    ]) {
      await assert.rejects(runCli(args), err => {
        assert.equal(err.code, 1);
        assert.equal(err.stdout, "");
        assert.match(err.stderr, /conflicting logs at block 10, logIndex 15/);
        assert.ok(!err.stderr.includes(log.topics[1]));
        return true;
      });
    }
    const upperHex = value => "0x" + value.slice(2).toUpperCase();
    batch = [log, { ...log, topics: log.topics.map(upperHex), data: upperHex(log.data) }];
    const { stdout, stderr } = await runCli(args);
    assert.equal(JSON.parse(stdout).counts.activeRecords, 1);
    assert.match(stderr, /duplicateLogs=1\b/);
  });
});

test("CLI validates removed and address types when present, even on duplicate logs", async () => {
  const log = {
    address: CONTRACT, blockNumber: "0xa", logIndex: "0x0", transactionHash: b32(102),
    topics: [TOPIC.Registered, b32(125), addrTopic(HUMAN_CTRL)],
    data: dataWords(1, 5000, 1)
  };
  let batch;
  await withMockRpc(({ method, params, id }, res) => {
    const reply = result => res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
    if (method === "eth_chainId") return reply("0x38");
    if (method === "eth_blockNumber") return reply("0xa");
    if (method === "eth_getBlockByNumber") return reply({ timestamp: hex(1000) });
    if (method === "eth_call") return reply(params[0].data === SEL.issuerEpoch ? b32(1) : addrTopic(ISSUER_1));
    if (method === "eth_getLogs") return reply(batch);
    return reply(null);
  }, async url => {
    const args = ["--contract", CONTRACT, "--rpc", url];
    for (batch of [[{ ...log, removed: "true" }], [log, { ...log, removed: 1 }], [{ ...log, removed: null }]]) {
      await assert.rejects(runCli(args), err => {
        assert.equal(err.code, 1);
        assert.equal(err.stdout, "");
        assert.match(err.stderr, /log\.removed must be a boolean/);
        return true;
      });
    }
    for (batch of [[{ ...log, address: [CONTRACT] }], [log, { ...log, address: null }]]) {
      await assert.rejects(runCli(args), err => {
        assert.equal(err.code, 1);
        assert.equal(err.stdout, "");
        assert.match(err.stderr, /log\.address must be a string/);
        return true;
      });
    }
    batch = [{ ...log, removed: true }, { ...log, removed: false }, log];
    const { stdout, stderr } = await runCli(args);
    assert.equal(JSON.parse(stdout).counts.activeRecords, 1);
    assert.match(stderr, /rawLogs=3 removedLogs=1 duplicateLogs=1\b/);
  });
});

test("CLI reports only the failing eth_getLogs subrange after nested splits", async () => {
  const ranges = [];
  await withMockRpc(({ method, params, id }, res) => {
    const reply = (result, error) => res.end(JSON.stringify({ jsonrpc: "2.0", id, result, error }));
    if (method === "eth_chainId") return reply("0x38");
    if (method === "eth_blockNumber") return reply("0x11");
    if (method === "eth_getBlockByNumber") return reply({ timestamp: "0x64" });
    if (method === "eth_call") return reply(params[0].data === SEL.issuerEpoch ? b32(1) : addrTopic(ISSUER_1));
    if (method === "eth_getLogs") {
      const from = Number(params[0].fromBlock);
      const to = Number(params[0].toBlock);
      ranges.push([from, to]);
      if (to - from > 1) return reply(null, { code: -32005, message: "range too wide" });
      if (from === 14) return reply(null, { code: -32601, message: "history unavailable" });
      return reply([]);
    }
    return reply(null);
  }, async url => {
    await assert.rejects(runCli(["--contract", CONTRACT, "--rpc", url, "--from-block", "10"]), err => {
      assert.equal(err.code, 1);
      assert.equal(err.stdout, "");
      assert.equal(err.stderr.trim(), "FAILED: blocks [14, 15]: RPC eth_getLogs error (-32601): history unavailable");
      return true;
    });
    assert.deepEqual(ranges, [[10, 17], [10, 13], [10, 11], [12, 13], [14, 17], [14, 15]]);
  });
});

test("CLI rejects conflicting block timestamps before replay and recovers with consistent logs", async () => {
  const log = {
    address: CONTRACT, blockNumber: "0x9", logIndex: "0x0", blockTimestamp: hex(900),
    topics: [TOPIC.Registered, b32(127), addrTopic(HUMAN_CTRL)], data: dataWords(1, 5000, 1)
  };
  let batch;
  await withMockRpc(({ method, params, id }, res) => {
    const reply = result => res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
    if (method === "eth_chainId") return reply("0x38");
    if (method === "eth_blockNumber") return reply("0xa");
    if (method === "eth_getBlockByNumber") return reply(params[0] === "0xa" ? { timestamp: hex(1000) } : null);
    if (method === "eth_call") return reply(params[0].data === SEL.issuerEpoch ? b32(1) : addrTopic(ISSUER_1));
    if (method === "eth_getLogs") return reply(batch);
    return reply(null);
  }, async url => {
    const args = ["--contract", CONTRACT, "--rpc", url];
    const changed = { ...log, blockTimestamp: hex(901) };
    for (const [logs, expected] of [
      [[log, { ...changed, logIndex: "0x1" }], /conflicting timestamps at block 9, logIndex 1/],
      [[changed, log], /conflicting timestamps at block 9, logIndex 0/],
      [[{ ...log, blockNumber: "0xa" }], /conflicting timestamps at block 10, logIndex 0/],
      [[log, { ...log, blockTimestamp: "invalid" }], /log.blockTimestamp@9/]
    ]) {
      batch = logs;
      await assert.rejects(runCli(args), err => {
        assert.equal(err.code, 1);
        assert.equal(err.stdout, "");
        assert.match(err.stderr, expected);
        return true;
      });
    }
    batch = [{ ...log, blockTimestamp: null }, log, log];
    const { stdout, stderr } = await runCli(args);
    assert.equal(JSON.parse(stdout).counts.activeRecords, 1);
    assert.match(stderr, /duplicateLogs=2\b/);
  });
});

test("getLogsAdaptive stops on provider throttling and retries the full range after recovery", async () => {
  for (const error of [
    { code: -32005, message: "Rate limit exceeded" },
    { code: -32000, message: "Too many requests" },
    { code: 429, message: "Limit exceeded" },
    { code: -32005, message: "Daily quota exceeded" }
  ]) {
    const ranges = [];
    let throttled = true;
    await withMockRpc((req, res) => {
      const [{ fromBlock, toBlock }] = req.params;
      ranges.push([fromBlock, toBlock]);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        jsonrpc: "2.0", id: req.id,
        ...(throttled ? { error } : { result: [{ blockNumber: "0x8" }] })
      }));
    }, async url => {
      const out = [{ blockNumber: "0x1" }];
      const scan = () => getLogsAdaptive(url, ISSUER_1, 2, 15, out);
      await assert.rejects(scan, { rpcError: error });
      assert.deepEqual(ranges, [["0x2", "0xf"]], error.message);
      assert.deepEqual(out, [{ blockNumber: "0x1" }]);
      throttled = false;
      await scan();
      assert.deepEqual(ranges, [["0x2", "0xf"], ["0x2", "0xf"]]);
      assert.deepEqual(out, [{ blockNumber: "0x1" }, { blockNumber: "0x8" }]);
    });
  }
});

test("CLI identifies the failed snapshot getter and effective block before scanning logs", async () => {
  let failedField;
  let logRequests = 0;
  await withMockRpc(({ method, params, id }, res) => {
    const reply = result => res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
    if (method === "eth_chainId") return reply("0x38");
    if (method === "eth_blockNumber") return reply("0xa");
    if (method === "eth_getBlockByNumber") return reply({ timestamp: "0x64" });
    if (method === "eth_call") {
      if (params[0].data === SEL[failedField]) {
        return res.end(JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32001, message: "state unavailable" } }));
      }
      return reply(params[0].data === SEL.issuerEpoch ? b32(1) : addrTopic(ISSUER_1));
    }
    if (method === "eth_getLogs") logRequests++;
    return reply([]);
  }, async url => {
    for (failedField of ["owner", "issuer", "issuerEpoch"]) {
      await assert.rejects(runCli(["--contract", CONTRACT, "--rpc", url, "--to-block", "12"]), err => {
        assert.equal(err.code, 1);
        assert.equal(err.stdout, "");
        assert.equal(err.stderr.trim(),
          `FAILED: block 10, ${failedField}(): RPC eth_call error (-32001): state unavailable`);
        return true;
      });
    }
    assert.equal(logRequests, 0);
  });
});

test("ownership transfer cancellation clears the nominee without changing the owner", () => {
  const zero = "0x" + "0".repeat(40);
  const transfer = (topic, from, to) => decodeLog({
    topics: [topic, addrTopic(from), addrTopic(to)], data: "0x"
  });
  const events = [
    transfer(TOPIC.OwnershipTransferred, zero, HUMAN_CTRL),
    transfer(TOPIC.OwnershipTransferStarted, HUMAN_CTRL, ENT_CTRL),
    transfer(TOPIC.OwnershipTransferStarted, HUMAN_CTRL, zero)
  ];
  const cancelled = replayRegistryEvents(events, { nowSec: 100 });
  assert.equal(cancelled.state.owner, HUMAN_CTRL);
  assert.equal(cancelled.state.pendingOwner, null);
  assert.equal(cancelled.counts.ownershipTransferStartedEvents, 2);
  assert.equal(cancelled.counts.ownershipTransferredEvents, 1);

  events.push(transfer(TOPIC.OwnershipTransferStarted, HUMAN_CTRL, ISSUER_2));
  const restarted = replayRegistryEvents(events, { nowSec: 100 });
  assert.equal(restarted.state.pendingOwner, ISSUER_2);
  assert.equal(restarted.state.owner, HUMAN_CTRL);
});

test("getLogsAdaptive rejects logs from a sibling range before appending a batch", async () => {
  const prior = { blockNumber: "0x0" };
  const out = [prior];
  let misplaced = "0x3";
  const rpcFn = async (_url, _method, [{ fromBlock, toBlock }]) => {
    if (fromBlock === "0x1" && toBlock === "0x4") {
      throw Object.assign(new Error("range too wide"), { httpStatus: 413 });
    }
    return [{ blockNumber: fromBlock }, { blockNumber: misplaced ?? toBlock }];
  };
  const scan = () => getLogsAdaptive("http://localhost", CONTRACT, 1, 4, out, { rpcFn });
  await assert.rejects(scan(), {
    logRange: { from: 1, to: 2 },
    message: "eth_getLogs returned block 3 outside scan range [1, 2]"
  });
  assert.deepEqual(out, [prior]);

  misplaced = "0x2";
  await assert.rejects(scan(), {
    logRange: { from: 3, to: 4 },
    message: "eth_getLogs returned block 2 outside scan range [3, 4]"
  });
  assert.deepEqual(out, [prior]);

  misplaced = null;
  await scan();
  assert.deepEqual(out.map(log => log.blockNumber), ["0x0", "0x1", "0x2", "0x3", "0x4"]);
});

test("getLogsAdaptive splits HTTP 504 ranges immediately but retries transient single-block timeouts", async () => {
  const ranges = [];
  let retryFirstBlock = true;
  await withMockRpc(({ params, id }, res) => {
    const { fromBlock, toBlock } = params[0];
    ranges.push([Number(fromBlock), Number(toBlock)]);
    if (fromBlock !== toBlock || retryFirstBlock) {
      if (fromBlock === toBlock) retryFirstBlock = false;
      res.writeHead(504);
      return res.end("gateway timeout");
    }
    res.end(JSON.stringify({ jsonrpc: "2.0", id, result: [{ blockNumber: fromBlock }] }));
  }, async url => {
    const out = [];
    await getLogsAdaptive(url, CONTRACT, 1, 4, out, { backoffMs: 0 });
    assert.deepEqual(out.map(log => log.blockNumber), ["0x1", "0x2", "0x3", "0x4"]);
    assert.deepEqual(ranges, [
      [1, 4], [1, 2], [1, 1], [1, 1], [2, 2], [3, 4], [3, 3], [4, 4]
    ]);
  });
});

test("CLI locates malformed snapshot results at the effective block without printing the response", async () => {
  let field, value;
  let logRequests = 0;
  await withMockRpc(({ method, params, id }, res) => {
    const reply = result => res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
    if (method === "eth_chainId") return reply("0x38");
    if (method === "eth_blockNumber") return reply("0xa");
    if (method === "eth_getBlockByNumber") return reply({ timestamp: "0x64" });
    if (method === "eth_call") {
      if (params[0].data === SEL[field]) return reply(value);
      return reply(params[0].data === SEL.issuerEpoch ? b32(1) : addrTopic(ISSUER_1));
    }
    if (method === "eth_getLogs") logRequests++;
    return reply([]);
  }, async url => {
    let reason;
    for ([field, value, reason] of [
      ["owner", "invalid\nprovider payload", "empty or invalid word"],
      ["issuer", "0x" + "f".repeat(64), "invalid address padding"],
      ["issuerEpoch", "0x" + "f".repeat(64), "exceeds safe integer range"]
    ]) {
      await assert.rejects(runCli(["--contract", CONTRACT, "--rpc", url, "--to-block", "12"]), err => {
        assert.equal(err.code, 1);
        assert.equal(err.stdout, "");
        assert.ok(err.stderr.startsWith(`FAILED: block 10, ${field}(): `), err.stderr);
        assert.ok(err.stderr.includes(reason));
        assert.doesNotMatch(err.stderr, /provider payload/);
        return true;
      });
    }
    assert.equal(logRequests, 0);
  });
});

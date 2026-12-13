import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { TOPIC, SEL, decodeLog, replayRegistryEvents, sanitizeRpcUrl, parseCliArgs, parseArgs, buildStatsReport, rpc, getLogsAdaptive } from "../scripts/bnp-registry-stats.mjs";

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

test("sanitizeRpcUrl redacts credentials, paths, and queries and rejects unsafe protocols", () => {
  assert.equal(sanitizeRpcUrl("https://bsc-rpc.publicnode.com"), "https://bsc-rpc.publicnode.com");
  assert.equal(sanitizeRpcUrl("https://bsc-rpc.publicnode.com/"), "https://bsc-rpc.publicnode.com");
  assert.equal(
    sanitizeRpcUrl("https://user:secret@eth.example.com/v2/my-api-key?apikey=123"),
    "https://eth.example.com/***"
  );
  assert.equal(sanitizeRpcUrl("http://127.0.0.1:8545/?token=abc"), "http://127.0.0.1:8545");

  for (const bad of ["", "   ", "not-a-url", "file:///etc/passwd", "ftp://example.com", "javascript:alert(1)"]) {
    assert.throws(() => sanitizeRpcUrl(bad));
  }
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
  assert.throws(() => decodeLog({ topics: [TOPIC.IssuerChanged, addrTopic(ISSUER_1)], data: "0x" + "zz".repeat(32) }, 10), /invalid log data/);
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
  let ethGetLogsCalls = 0;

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
        const sel = params[0]?.data;
        if (sel === SEL.owner) return reply(addrTopic(OWNER));
        if (sel === SEL.issuer) return reply(addrTopic(ISSUER_1));
        if (sel === SEL.issuerEpoch) return reply(dataWords(1));
      }
      if (method === "eth_getLogs") {
        ethGetLogsCalls++;
        const from = Number(BigInt(params[0].fromBlock));
        const to = Number(BigInt(params[0].toBlock));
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
    assert.equal(report.rpc, `http://127.0.0.1:${port}/***`);
    assert.equal(report.chainId, 56);
    assert.equal(report.contract, CONTRACT);
    assert.deepEqual(report.scannedBlocks, { from: 0, to: 25 });
    assert.deepEqual(report.onChainSnapshot, { owner: OWNER, issuer: ISSUER_1, issuerEpoch: 1 });
    assert.equal(report.diagnostics.issuerKnown, true);
    assert.equal(report.state.issuer, ISSUER_1);
    assert.deepEqual(report.diagnostics.warnings, []);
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

#!/usr/bin/env node
// Scripted demo, designed to be recorded. Part 1 reads real BNB Chain mainnet (read-only).
// Part 2 uses clearly-labelled SIMULATED fixtures for paths that have no real mainnet example yet.
import { verifyAgent } from "../src/verify.mjs";
import { createGate } from "../src/gate.mjs";
import { renderVerdict, paint } from "../src/format.mjs";
import { SCENARIOS } from "../sim/scenarios.mjs";
import { createMockFetch } from "../sim/mock-world.mjs";

const args = process.argv.slice(2);
const pace = Number((args.find(a => a.startsWith("--pace="))?.split("=")[1]) ?? (args.includes("--pace") ? 600 : 0));
const only = args.find(a => a.startsWith("--only="))?.split("=")[1];
const color = !args.includes("--no-color") && (process.stdout.isTTY || !!process.env.FORCE_COLOR);
const c = paint(color);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const say = async (text = "") => { console.log(text); if (pace) await sleep(pace); };
const rule = title => say(`\n${c("cyan", "━━ " + title + " " + "━".repeat(Math.max(2, 74 - title.length)))}`);
const run = async (cmd, fn) => { await say(`${c("bold", "$")} ${cmd}`); const out = await fn(); await say(out); };

await say(c("bold", "xHuman × Binance Agent ID — third-party agent verification demo"));
await say("A third-party agent asks: \"is the agent I am talking to backed by a verified human?\"");
await say("It checks xHuman's public JSON AND re-verifies everything itself on BNB Chain. Chain wins.");

if (only !== "simulated") {
  await rule("PART 1 · LIVE · BNB Chain mainnet, read-only, real data");
  await say(`binder   0x041EE45770F954419cd1040598ebb64A0a777fb0  (XHumanAgentBinder v1.1)`);
  await say(`registry 0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F  (Binance Agent ID)`);
  await say();
  await run("verify twin3.ai   # a real Agent ID — has it been bound to a verified human?", async () => renderVerdict(await verifyAgent("twin3.ai"), { color }));
  await say();
  await run("verify no-such-agent-zz9   # name that is not registered", async () => renderVerdict(await verifyAgent("no-such-agent-zz9"), { color }));
  await say();
  const gate = createGate();
  await run("gate twin3.ai   # access-control decision for the same real Agent ID", async () => {
    const out = await gate.authorize("twin3.ai");
    return `${out.granted ? c("green", "ACCESS GRANTED") : c("red", "ACCESS DENIED")} (HTTP ${out.httpStatus}) - ${out.reason}`;
  });
  await say(c("dim", "\nNote: at recording time no Agent ID had bound on mainnet yet, so the live run shows the real \"not bound\" path."));
}

if (only !== "live") {
  await rule("PART 2 · SIMULATED · mock chain + mock xHuman (NOT production data)");
  await say(c("yellow", "Everything below runs the SAME verifier against in-memory fixtures (sim/). It demonstrates the"));
  await say(c("yellow", "bound / revoked / mismatch / outage paths; none of it is real chain data or a real binding."));
  await say();
  for (const sc of SCENARIOS.filter(s => !["verified-by-address", "revoked-by-agent", "xhuman-503-chain-only", "invalid-input", "not-bound", "unknown-agent-id"].includes(s.id))) {
    await say(c("bold", `# [SIMULATED] ${sc.title}`));
    const v = await verifyAgent(sc.input, { fetchImpl: createMockFetch(sc.build()), rpcUrls: ["https://sim-rpc.invalid"], xhumanUrl: "https://sim.xhuman.invalid", timeoutMs: 500 });
    await say(`  ${v.valid ? c("green", "✔") : c("red", "✘")} status=${c("bold", v.status)} valid=${v.valid} trust=${v.trust}`);
    await say(c("dim", `    ${v.reasons[0]}`));
  }

  await rule("PART 3 · SIMULATED · access control: a gated service that needs a verified human");
  const sims = ["verified", "not-bound", "mismatch-json-says-verified", "rpc-down"].map(id => SCENARIOS.find(s => s.id === id));
  for (const sc of sims) {
    const gate = createGate({ verifyOptions: { fetchImpl: createMockFetch(sc.build()), rpcUrls: ["https://sim-rpc.invalid"], xhumanUrl: "https://sim.xhuman.invalid", timeoutMs: 500 } });
    await new Promise(r => gate.server.listen(0, "127.0.0.1", r));
    const url = `http://127.0.0.1:${gate.server.address().port}/premium-data`;
    await say(`${c("bold", "$")} curl -H 'X-Agent-Id: ${sc.input}' ${url.replace(/:\d+/, ":PORT")}   ${c("dim", "# [SIMULATED: " + sc.id + "]")}`);
    const res = await fetch(url, { headers: { "x-agent-id": sc.input } });
    const body = await res.json();
    await say(`  HTTP ${res.status === 200 ? c("green", res.status) : c("red", res.status)} ${JSON.stringify(body)}`);
    gate.server.close();
  }
}
await say(c("dim", "\nRun it yourself: cd examples/third-party-agent && npm test && node src/cli.mjs verify <name>.ai"));

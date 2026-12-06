#!/usr/bin/env node
import { DEFAULTS } from "./config.mjs";
import { verifyAgent } from "./verify.mjs";
import { createGate } from "./gate.mjs";
import { renderVerdict } from "./format.mjs";

const USAGE = `Usage:
  node src/cli.mjs verify <name|name.ai|0xADDRESS> [--json] [--no-xhuman] [--no-history]
                         [--xhuman-url URL] [--rpc URL[,URL...]]
  node src/cli.mjs gate   <name|0xADDRESS>   one-shot access decision (exit 0 = granted)
  node src/cli.mjs serve  [--port 8787]      mock gated service: GET /premium-data  (X-Agent-Id header or ?agent=)
Exit codes: 0 valid / granted, 1 not valid / denied, 2 verification unavailable or bad usage.`;

export function parseArgs(argv) {
  const out = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      if (["json", "no-xhuman", "no-history", "require-xhuman"].includes(key)) out.flags[key] = true;
      else out.flags[key] = argv[++i];
    } else out._.push(a);
  }
  return out;
}

export const optionsFrom = flags => ({
  ...(flags.rpc ? { rpcUrls: flags.rpc.split(",").map(s => s.trim()).filter(Boolean) } : {}),
  ...(flags["xhuman-url"] ? { xhumanUrl: flags["xhuman-url"] } : {}),
  ...(flags["no-xhuman"] ? { useXhuman: false } : {}),
  ...(flags["no-history"] ? { withHistory: false } : {})
});

async function main() {
  const { _: [cmd, ref], flags } = parseArgs(process.argv.slice(2));
  const color = process.stdout.isTTY || !!process.env.FORCE_COLOR;
  if (cmd === "verify" && ref) {
    const verdict = await verifyAgent(ref, optionsFrom(flags));
    console.log(flags.json ? JSON.stringify(verdict, null, 2) : renderVerdict(verdict, { color }));
    process.exit(verdict.valid ? 0 : verdict.status === "unavailable" || verdict.status === "invalid_input" ? 2 : 1);
  } else if (cmd === "gate" && ref) {
    const gate = createGate({ verifyOptions: optionsFrom(flags), policy: { allowChainOnly: !flags["require-xhuman"] } });
    const out = await gate.authorize(ref);
    console.log(`${out.granted ? "ACCESS GRANTED" : "ACCESS DENIED"} (HTTP ${out.httpStatus}) - ${out.reason}`);
    process.exit(out.granted ? 0 : out.httpStatus === 503 ? 2 : 1);
  } else if (cmd === "serve") {
    const gate = createGate({ verifyOptions: optionsFrom(flags), policy: { allowChainOnly: !flags["require-xhuman"] } });
    const port = Number(flags.port ?? 8787);
    gate.server.listen(port, "127.0.0.1", () => console.log(`gated demo service on http://127.0.0.1:${port}/premium-data?agent=<name>  (binder ${DEFAULTS.binder})`));
  } else {
    console.error(USAGE);
    process.exit(2);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) main().catch(err => { console.error(err.message); process.exit(2); });

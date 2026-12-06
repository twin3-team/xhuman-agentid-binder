const COLORS = { green: 32, red: 31, yellow: 33, cyan: 36, dim: 2, bold: 1 };
export const paint = (on) => (name, text) => (on ? `\x1b[${COLORS[name]}m${text}\x1b[0m` : text);

export function renderVerdict(v, { color = false } = {}) {
  const c = paint(color);
  const head = v.valid ? c("green", "✔ VERIFIED HUMAN") : c("red", "✘ NOT VERIFIED");
  const lines = [
    `${head}  ${c("bold", v.agent?.name ?? v.input)}  status=${v.status}  trust=${v.trust}`,
    ...(v.agent?.address ? [`  wallet   ${v.agent.address}`] : []),
    `  chain    BNB Chain (56)  binder ${v.chain.binder}${v.chain.blockNumber ? `  @block ${v.chain.blockNumber}` : ""}`,
    `  xHuman   ${v.xhuman.consulted ? (v.xhuman.available ? `JSON state=${v.xhuman.state}` : `unavailable (${v.xhuman.error})`) : "not consulted"}`,
    ...v.checks.map(k => `  ${k.ok === true ? c("green", "✓") : k.ok === false ? c("red", "✗") : c("yellow", "·")} ${k.id.padEnd(26)} ${c("dim", k.detail)}`),
    ...v.reasons.map(r => `  → ${r}`)
  ];
  return lines.join("\n");
}

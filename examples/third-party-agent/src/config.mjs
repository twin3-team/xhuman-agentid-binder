// Public, read-only configuration. No secrets: everything here is a public BNB Chain address or URL.
export const BSC_CHAIN_ID = 56;

export const DEFAULTS = Object.freeze({
  chainId: BSC_CHAIN_ID,
  // XHumanAgentBinder v1.1 (verified on BscScan / Sourcify)
  binder: "0x041EE45770F954419cd1040598ebb64A0a777fb0",
  // Binance Agent ID registry (SPACE ID "AI" ERC-721 collection)
  registry: "0x60B9262456dE011F7d15a54CdD8c48bAaa8B022F",
  // xHuman / Twin3 Human SBT (soulbound ERC-721), an immutable of the binder
  humanSbt: "0xE3ec133e29adDfbBA26a412c38ed5De37195156f",
  // Block of the binder deployment tx 0xeb11df8a...0707ea; history scans start here.
  deployBlock: 137684681,
  xhumanUrl: "https://xhuman.id",
  rpcUrls: ["https://bsc-rpc.publicnode.com", "https://bsc-dataseed.binance.org"],
  timeoutMs: 8000,
  // Public RPCs cap eth_getLogs ranges (publicnode: 50 000 blocks).
  logChunk: 40000
});

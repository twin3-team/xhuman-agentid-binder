import { createMockFetch } from "../sim/mock-world.mjs";
export const fastOptions = (world, extra = {}) => ({
  fetchImpl: createMockFetch(world),
  rpcUrls: ["https://rpc-a.invalid", "https://rpc-b.invalid"],
  xhumanUrl: "https://xhuman.test",
  now: () => new Date("2026-12-07T00:00:00Z"),
  timeoutMs: 500,
  ...extra
});

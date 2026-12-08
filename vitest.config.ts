import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["packages/*/test/**/*.test.ts", "range/test/**/*.test.ts", "tools/test/**/*.test.ts"],
    environment: "node",
    // Attack tests spin up worker threads and run proof-of-work loops.
    testTimeout: 30_000,
    hookTimeout: 30_000,
  },
});

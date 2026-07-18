import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";

// Runs the suite INSIDE the real workerd runtime (the same engine `wrangler dev`
// and production use), via Miniflare. Outbound fetch is intercepted in-runtime
// with `fetchMock`, so we can verify upstream key injection on workerd without
// any external network access.
export default defineWorkersConfig({
  test: {
    include: ["test/**/*.workers.test.ts"],
    poolOptions: {
      workers: {
        main: "./src/index.ts",
        miniflare: {
          compatibilityDate: "2024-09-23",
          compatibilityFlags: ["nodejs_compat"],
          bindings: {
            SEAL_SECRET: "test-seal-secret-please-change",
          },
        },
      },
    },
  },
});

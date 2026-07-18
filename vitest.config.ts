import { defineConfig } from "vitest/config";

// Default (Node) suite: fast handler + integration tests. The workerd-native
// suite runs separately via vitest.workers.config.ts (npm run test:workers).
export default defineConfig({
  test: {
    exclude: ["**/node_modules/**", "**/dist/**", "**/*.workers.test.ts"],
  },
});

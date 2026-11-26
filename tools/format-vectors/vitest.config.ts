import { fileURLToPath } from "node:url";
import { defineProject } from "vitest/config";

export default defineProject({
  resolve: {
    // Test against core's source, so no build step is needed first.
    alias: {
      "@nautilus/core": fileURLToPath(new URL("../../packages/core/src/index.ts", import.meta.url)),
    },
  },
  test: {
    name: "format-vectors",
    include: ["test/**/*.test.ts"],
    testTimeout: 60_000,
  },
});

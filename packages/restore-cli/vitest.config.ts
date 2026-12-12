import { fileURLToPath } from "node:url";
import { defineProject } from "vitest/config";

export default defineProject({
  resolve: {
    // Core is used only by the differential tests, as the other side of the comparison.
    alias: {
      "@nautilus/core": fileURLToPath(new URL("../core/src/index.ts", import.meta.url)),
    },
  },
  test: {
    name: "restore-cli",
    include: ["test/**/*.test.ts"],
    testTimeout: 60_000,
  },
});

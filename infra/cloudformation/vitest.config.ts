import { fileURLToPath } from "node:url";
import { defineProject } from "vitest/config";

export default defineProject({
  resolve: {
    alias: {
      "@nautilus/core": fileURLToPath(new URL("../../packages/core/src/index.ts", import.meta.url)),
    },
  },
  test: {
    name: "infra",
    include: ["test/**/*.test.ts"],
    // The deploy test waits on CloudFormation and IAM propagation.
    testTimeout: 600_000,
    hookTimeout: 900_000,
  },
});

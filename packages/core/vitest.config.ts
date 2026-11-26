import { fileURLToPath } from "node:url";
import { defineProject } from "vitest/config";

export default defineProject({
  resolve: {
    // fuzz/targets.ts imports the package by name; test it against the source, not dist.
    alias: { "@nautilus/core": fileURLToPath(new URL("./src/index.ts", import.meta.url)) },
  },
  test: {
    name: "core",
    include: ["test/**/*.test.ts"],
    setupFiles: ["test/properties/setup.ts"],
  },
});

import { defineProject } from "vitest/config";

export default defineProject({
  test: {
    name: "desktop",
    include: ["test/**/*.test.ts"],
    testTimeout: 120_000,
    hookTimeout: 60_000,
    // One Electron at a time: the tests share the display and the keyring.
    fileParallelism: false,
  },
});

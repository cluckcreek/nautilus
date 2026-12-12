import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  {
    ignores: [
      "**/dist/**",
      "**/out/**",
      "**/release/**",
      "**/node_modules/**",
      "**/*.tsbuildinfo",
      "x.claude.json",
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["packages/core/**/*.ts"],
    rules: {
      // @nautilus/core is a plain Node library: the CLI, tests and app all share it.
      "no-restricted-imports": [
        "error",
        { paths: [{ name: "electron", message: "@nautilus/core must not depend on Electron." }] },
      ],
    },
  },
  {
    files: ["packages/restore-cli/src/**/*.ts"],
    rules: {
      // The independent reader exists to check core: sharing core's code would defeat it.
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              // testkit and the app depend on core, so every workspace package is out.
              group: ["@nautilus/*", "**/core/src/**", "**/core/dist/**", "**/packages/core/**"],
              message: "The independent reader is written from docs/format/v1.md, not from core.",
            },
          ],
        },
      ],
    },
  },
);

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
);

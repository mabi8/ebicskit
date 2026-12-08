// @ts-check
import js from "@eslint/js";
import tseslint from "typescript-eslint";

const nodeGlobals = {
  process: "readonly",
  console: "readonly",
  Buffer: "readonly",
  URL: "readonly",
  setTimeout: "readonly",
  clearTimeout: "readonly",
  TextEncoder: "readonly",
  TextDecoder: "readonly",
  fetch: "readonly",
};

export default tseslint.config(
  { ignores: ["dist/**", "coverage/**", "node_modules/**", ".changeset/**", "test/vectors/**", "test/fixtures/**"] },
  js.configs.recommended,
  {
    files: ["src/**/*.ts", "test/**/*.ts", "vitest.config.ts"],
    extends: [...tseslint.configs.strictTypeChecked, ...tseslint.configs.stylisticTypeChecked],
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    rules: {
      // `import("x").T` annotations are allowed (the contract file uses them to avoid cycles).
      "@typescript-eslint/consistent-type-imports": ["error", { disallowTypeAnnotations: false }],
      // `return add(...)` early-outs in validators are idiomatic here.
      "@typescript-eslint/no-confusing-void-expression": "off",
      "@typescript-eslint/no-floating-promises": "error",
      "@typescript-eslint/no-explicit-any": "error",
      "@typescript-eslint/no-non-null-assertion": "error",
      "@typescript-eslint/restrict-template-expressions": ["error", { allowNumber: true }],
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
      "no-console": "error",
      // Keys and secrets never go through eval-like or dynamic-code paths.
      "no-eval": "error",
      "no-new-func": "error",
    },
  },
  {
    // Declaration-only contract files legitimately use empty and type-only shapes.
    files: ["**/*.d.ts", "**/*.test-d.ts"],
    rules: { "@typescript-eslint/no-empty-object-type": "off", "@typescript-eslint/no-unused-vars": "off" },
  },
  {
    // Runtime guards on values the type system says cannot occur (untrusted keyring blobs).
    files: ["src/internal/contracts.ts"],
    rules: { "@typescript-eslint/no-unnecessary-condition": "off" },
  },
  {
    // Tests may poke at unknowns and use non-null assertions on fixtures.
    files: ["test/**/*.ts"],
    rules: {
      "@typescript-eslint/no-non-null-assertion": "off",
      "@typescript-eslint/no-unnecessary-condition": "off",
      // Tests read JSON fixtures and probe type-level behaviour through `unknown` and `any`.
      "@typescript-eslint/no-unsafe-member-access": "off",
      "@typescript-eslint/no-unsafe-assignment": "off",
      "@typescript-eslint/no-unsafe-argument": "off",
      "@typescript-eslint/no-unsafe-return": "off",
      "@typescript-eslint/no-unsafe-call": "off",
      "@typescript-eslint/no-meaningless-void-operator": "off",
      "@typescript-eslint/no-unnecessary-type-assertion": "off",
      "@typescript-eslint/no-duplicate-type-constituents": "off",
      "@typescript-eslint/require-await": "off",
      "@typescript-eslint/dot-notation": "off",
    },
  },
  {
    // Plain Node scripts, config files.
    files: ["scripts/**/*.mjs", "*.config.js", "*.config.mjs"],
    languageOptions: { globals: nodeGlobals },
    rules: { "no-console": "off" },
  },
);

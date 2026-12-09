// @ts-check
import tseslint from "typescript-eslint";

/**
 * Package boundaries are enforced here, not by convention.
 *
 *   contracts   imports nothing from this repo
 *   core        imports contracts only
 *   mod-*       imports contracts only (a module never sees the policy, the engine or another module)
 *   range       imports any package, through its entry point
 *
 * A boundary that can be walked around by a dynamic `import()`, a `require()`
 * or a relative path out of the package is not a boundary, so those are
 * restricted too.
 */

/** Anything under @novavey/ except the contracts package's own entry point. */
const NOT_CONTRACTS = {
  regex: "^@novavey/(?!cm-contracts$)",
  message: "Only @novavey/cm-contracts may be imported from here. A package's other dependencies would break the layering.",
};

const ANY_WORKSPACE_PACKAGE = {
  regex: "^@novavey/",
  message: "contracts is the bottom layer: it imports nothing from this repo.",
};

const DEEP_WORKSPACE_IMPORT = {
  regex: "^@novavey/[^/]+/",
  message: "Import a workspace package through its entry point, not its internals.",
};

const CLIMBS_OUT = {
  regex: "^\\.\\./\\.\\./",
  message: "Do not reach into another package by relative path. Packages are flat: ../ is as far up as an import may go.",
};

/**
 * The systems mod-agent wraps. It reaches them through ports (docs/adr/0008-mod-agent-ports.md), so it can be
 * tested without them and an adapter can be swapped; an adapter lives outside the package.
 */
const SIBLING_SYSTEMS = {
  regex: "^(?:taint-tracked-tool-broker|principal-graph|@adc/)",
  message:
    "mod-agent reaches the taint broker, the delegation chain and the principal graph through ports (docs/adr/0008-mod-agent-ports.md). Write an adapter outside this package instead of importing them.",
};

/** The ways of loading code that a static import check cannot see. */
const HIDDEN_LOADING = [
  { selector: "ImportExpression", message: "Dynamic import() hides dependencies from the boundary check. Use a static import." },
  { selector: "CallExpression[callee.name='require']", message: "require() hides dependencies from the boundary check. Use a static import." },
  { selector: "TSImportType", message: "Inline import() types hide dependencies from the boundary check. Use `import type`." },
  {
    selector: "TSImportEqualsDeclaration[moduleReference.type='TSExternalModuleReference']",
    message: "`import x = require()` hides dependencies from the boundary check. Use a static import.",
  },
];

/** @param {unknown[]} patterns */
const restrictImports = (patterns) => ({ "no-restricted-imports": ["error", { patterns }] });

export default tseslint.config(
  { ignores: ["**/node_modules/**", "**/dist/**", "**/coverage/**", "range/out/**"] },

  {
    files: ["**/*.ts"],
    languageOptions: {
      parser: tseslint.parser,
      parserOptions: { sourceType: "module" },
    },
    plugins: { "@typescript-eslint": tseslint.plugin },
    rules: {
      // Code that builds code from strings has no place in a security toolkit.
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      eqeqeq: ["error", "always"],
      "no-var": "error",
      "prefer-const": "error",
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_", caughtErrorsIgnorePattern: "^_" }],
    },
  },

  // --- boundaries ---------------------------------------------------------------

  {
    files: ["packages/contracts/**/*.ts"],
    rules: {
      ...restrictImports([ANY_WORKSPACE_PACKAGE, CLIMBS_OUT]),
      "no-restricted-syntax": ["error", ...HIDDEN_LOADING],
    },
  },
  {
    files: ["packages/core/**/*.ts"],
    rules: {
      ...restrictImports([NOT_CONTRACTS, CLIMBS_OUT]),
      "no-restricted-syntax": ["error", ...HIDDEN_LOADING],
    },
  },
  {
    files: ["packages/mod-*/**/*.ts"],
    rules: {
      ...restrictImports([NOT_CONTRACTS, CLIMBS_OUT]),
      "no-restricted-syntax": ["error", ...HIDDEN_LOADING],
    },
  },
  // A later block replaces an earlier one's options, so this one repeats the rules above and adds its own.
  {
    files: ["packages/mod-agent/**/*.ts"],
    rules: {
      ...restrictImports([NOT_CONTRACTS, CLIMBS_OUT, SIBLING_SYSTEMS]),
      "no-restricted-syntax": ["error", ...HIDDEN_LOADING],
    },
  },
  {
    files: ["range/**/*.ts", "tools/**/*.ts"],
    rules: restrictImports([DEEP_WORKSPACE_IMPORT]),
  },
);

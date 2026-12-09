import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { ESLint } from "eslint";
import { describe, expect, it } from "vitest";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const eslint = new ESLint({ cwd: ROOT });

const BOUNDARY_RULES = new Set(["no-restricted-imports", "no-restricted-syntax"]);

/** The boundary violations ESLint finds in `code` if it lived at `filePath`. */
async function violations(filePath: string, code: string): Promise<string[]> {
  const [result] = await eslint.lintText(code, { filePath: join(ROOT, filePath) });
  return (result?.messages ?? []).filter((message) => message.ruleId !== null && BOUNDARY_RULES.has(message.ruleId)).map((message) => message.message);
}

describe("a module may import contracts and nothing else from this repo", () => {
  const where = "packages/mod-complexity/src/example.ts";

  it.each([
    ["the engine", 'import { Engine } from "@novavey/cm-core";'],
    ["the engine, as a type", 'import type { Policy } from "@novavey/cm-core";'],
    ["the engine, re-exported", 'export { evaluate } from "@novavey/cm-core";'],
    ["the engine, re-exported wholesale", 'export * from "@novavey/cm-core";'],
    ["the range, for its side effects", 'import "@novavey/cm-range";'],
    ["another module", 'import { thing } from "@novavey/cm-mod-abuse";'],
    ["a contracts internal", 'import { thing } from "@novavey/cm-contracts/src/signal";'],
    ["another package by relative path", 'import { thing } from "../../core/src/index";'],
    ["a package further up by relative path", 'import { thing } from "../../../range/src/index";'],
  ])("rejects %s", async (_name, code) => {
    expect(await violations(where, code)).not.toEqual([]);
  });

  it.each([
    ["a dynamic import", 'const loaded = await import("@novavey/cm-core");'],
    ["a dynamic import of a computed name", 'const name = "@novavey/cm-" + "core"; const loaded = await import(name);'],
    ["require", 'const loaded = require("@novavey/cm-core");'],
    ["an inline import type", 'type T = import("@novavey/cm-core").Policy;'],
    ["an import-equals require", 'import core = require("@novavey/cm-core");'],
  ])("rejects ways around the check: %s", async (_name, code) => {
    expect(await violations(where, code)).not.toEqual([]);
  });

  it.each([
    ["contracts", 'import { makeSignal } from "@novavey/cm-contracts"; void makeSignal;'],
    ["contracts, as a type", 'import type { Signal } from "@novavey/cm-contracts"; export type S = Signal;'],
    ["a third-party package", 'import { z } from "zod"; void z;'],
    ["a Node built-in", 'import { createHmac } from "node:crypto"; void createHmac;'],
    ["a file in the same directory", 'import { thing } from "./local"; void thing;'],
    ["the source, from a test", 'import { thing } from "../src/module"; void thing;'],
  ])("allows %s", async (_name, code) => {
    expect(await violations(where, code)).toEqual([]);
  });

  it("applies to a module's tests as much as to its source", async () => {
    expect(await violations("packages/mod-complexity/test/example.test.ts", 'import { Engine } from "@novavey/cm-core";')).not.toEqual([]);
  });

  it("holds for the abuse module as for the complexity module, in both directions", async () => {
    expect(await violations("packages/mod-abuse/src/example.ts", 'import { createComplexityModule } from "@novavey/cm-mod-complexity";')).not.toEqual([]);
    expect(await violations("packages/mod-abuse/src/example.ts", 'import { Engine } from "@novavey/cm-core";')).not.toEqual([]);
    expect(await violations("packages/mod-abuse/test/example.test.ts", 'import { runCli } from "@novavey/cm-range";')).not.toEqual([]);
    expect(await violations("packages/mod-abuse/src/example.ts", 'import { makeSignal } from "@novavey/cm-contracts"; void makeSignal;')).toEqual([]);
  });

  it("holds for the agent module too, and keeps it from importing the systems it wraps", async () => {
    const where = "packages/mod-agent/src/example.ts";
    expect(await violations(where, 'import { createAbuseModule } from "@novavey/cm-mod-abuse";')).not.toEqual([]);
    expect(await violations(where, 'import { Engine } from "@novavey/cm-core";')).not.toEqual([]);
    expect(await violations("packages/mod-agent/test/example.test.ts", 'import { runCli } from "@novavey/cm-range";')).not.toEqual([]);
    expect(await violations(where, 'import { makeSignal } from "@novavey/cm-contracts"; void makeSignal;')).toEqual([]);
    expect(await violations(where, 'import { z } from "zod"; void z;')).toEqual([]);
    for (const name of ["taint-tracked-tool-broker", "@adc/core", "@adc/broker", "principal-graph", "@novavey/contracts"]) {
      expect(await violations(where, `import { thing } from "${name}"; void thing;`), name).not.toEqual([]);
    }
    // The ways of loading code that the import check cannot see are closed here too.
    expect(await violations(where, 'const broker = await import("taint-tracked-tool-broker");')).not.toEqual([]);
    // The tests are held to it as well as the source.
    expect(await violations("packages/mod-agent/test/example.test.ts", 'import { createBroker } from "taint-tracked-tool-broker"; void createBroker;')).not.toEqual([]);
  });

  it("applies to every package named mod-*, including ones that do not exist yet", async () => {
    expect(await violations("packages/mod-anything-new/src/index.ts", 'import { Engine } from "@novavey/cm-core";')).not.toEqual([]);
  });
});

describe("the lower layers", () => {
  it("core may import contracts and third-party packages, not modules or the range", async () => {
    const where = "packages/core/src/example.ts";
    expect(await violations(where, 'import { makeSignal } from "@novavey/cm-contracts"; void makeSignal;')).toEqual([]);
    expect(await violations(where, 'import { parse } from "yaml"; void parse;')).toEqual([]);
    expect(await violations(where, 'import { createComplexityModule } from "@novavey/cm-mod-complexity";')).not.toEqual([]);
    expect(await violations(where, 'import { runCli } from "@novavey/cm-range";')).not.toEqual([]);
    expect(await violations(where, 'const loaded = await import("@novavey/cm-range");')).not.toEqual([]);
  });

  it("contracts imports nothing from this repo", async () => {
    const where = "packages/contracts/src/example.ts";
    expect(await violations(where, 'import { z } from "zod"; void z;')).toEqual([]);
    expect(await violations(where, 'import { Engine } from "@novavey/cm-core";')).not.toEqual([]);
    expect(await violations(where, 'import { thing } from "@novavey/cm-contracts";')).not.toEqual([]);
  });

  it("the range may import every package, but only through its entry point", async () => {
    const where = "range/src/example.ts";
    for (const name of ["cm-contracts", "cm-core", "cm-mod-complexity", "cm-mod-abuse", "cm-mod-agent"]) {
      expect(await violations(where, `import { thing } from "@novavey/${name}"; void thing;`), name).toEqual([]);
    }
    expect(await violations(where, 'import { thing } from "@novavey/cm-core/src/engine"; void thing;')).not.toEqual([]);
  });
});

describe("the repository itself", () => {
  it("passes its own lint", async () => {
    const results = await eslint.lintFiles(["."]);
    const problems = results.flatMap((result) => result.messages.map((message) => `${result.filePath}:${message.line} ${message.ruleId}: ${message.message}`));
    expect(problems).toEqual([]);
  }, 120_000);

  it("has no package outside the three layers the lint rules cover", async () => {
    const names = await readdir(join(ROOT, "packages"));
    for (const name of names) {
      expect(name === "contracts" || name === "core" || name.startsWith("mod-"), `packages/${name} is not covered by any boundary rule`).toBe(true);
    }
  });

  it("declares dependencies that match the layers, not just imports that do", async () => {
    const names = await readdir(join(ROOT, "packages"));
    for (const name of names) {
      const manifest = JSON.parse(await readFile(join(ROOT, "packages", name, "package.json"), "utf8")) as Record<string, Record<string, string> | undefined>;
      const declared = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"].flatMap((field) =>
        Object.keys(manifest[field] ?? {}).filter((dependency) => dependency.startsWith("@novavey/")),
      );
      const allowed = name === "contracts" ? [] : ["@novavey/cm-contracts"];
      expect(declared.filter((dependency) => !allowed.includes(dependency)), `packages/${name}/package.json`).toEqual([]);
    }
  });
});

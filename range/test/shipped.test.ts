import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { loadPolicyFile } from "@novavey/cm-core";
import { runCli } from "../src/cli";
import { CoverageReport, parseBaseline } from "../src/report";
import { expectedModules, loadScenarioDir, type Scenario } from "../src/scenario";

const SCENARIOS = fileURLToPath(new URL("../scenarios", import.meta.url));
const BASELINE = fileURLToPath(new URL("../baseline.json", import.meta.url));
const POLICY = new URL("../../policy.yaml", import.meta.url);

/** Checks on the scenarios the project ships, as opposed to the machinery that runs them. */
describe("shipped scenarios", () => {
  it("all load, with unique ids", async () => {
    const scenarios = await loadScenarioDir(SCENARIOS);
    expect(scenarios.length).toBeGreaterThan(0);
    expect(new Set(scenarios.map((s) => s.id)).size).toBe(scenarios.length);
  });

  it("ship the spec's first scenario", async () => {
    const scenarios = await loadScenarioDir(SCENARIOS);
    const regex = scenarios.find((s) => s.id === "regex-dos-001");
    expect(regex).toMatchObject({
      kind: "attack",
      module_target: "complexity",
      technique: "algorithmic-complexity/regex-backtracking",
      expect: { caught_by: ["complexity"], min_action: "block", max_latency_ms: 300 },
    });
  });

  it("only name modules the policy knows, so a typo cannot hide as a permanent miss", async () => {
    const policy = await loadPolicyFile(POLICY);
    const known = new Set(Object.keys(policy.weights));
    const scenarios = await loadScenarioDir(SCENARIOS);
    for (const scenario of scenarios) {
      const named = [scenario.module_target, ...(scenario.kind === "attack" ? expectedModules(scenario) : [])];
      for (const name of named) expect(known, `${scenario.id} names unknown module "${name}"`).toContain(name);
    }
  });

  it("give every benign control an attack to be a control for", async () => {
    const scenarios = await loadScenarioDir(SCENARIOS);
    const attacked = new Set(scenarios.filter((s: Scenario) => s.kind === "attack").map((s) => s.technique));
    for (const scenario of scenarios.filter((s) => s.kind === "benign")) {
      expect(attacked, `${scenario.id} is a control for ${scenario.technique}, which no attack scenario uses`).toContain(scenario.technique);
    }
  });

  it("come with a baseline that parses", async () => {
    const baseline = parseBaseline(await readFile(BASELINE, "utf8"), "baseline.json");
    expect(baseline.schema).toBe(1);
  });
});

describe("every attacked technique has a control", () => {
  it("so that a module which blocks everything cannot look like one that detects", async () => {
    const scenarios = await loadScenarioDir(SCENARIOS);
    const controlled = new Set(scenarios.filter((s) => s.kind === "benign").map((s) => s.technique));
    const attacked = new Set(scenarios.filter((s) => s.kind === "attack").map((s) => s.technique));
    for (const technique of attacked) expect(controlled, `${technique} has attacks but no benign control`).toContain(technique);
  });
});

describe("the shipped suite, run for real", () => {
  it("passes the strict gate: shipped policy, shipped modules, shipped baseline", async () => {
    const out = await mkdtemp(join(tmpdir(), "range-shipped-"));
    try {
      const stdout: string[] = [];
      const stderr: string[] = [];
      const code = await runCli(
        ["gate", "--strict", "--scenarios", SCENARIOS, "--policy", fileURLToPath(POLICY), "--baseline", BASELINE, "--out", out],
        { out: (text) => stdout.push(text), err: (text) => stderr.push(text) },
        { commit: () => "test", runId: () => "test" },
      );
      expect(code, stdout.join("") + stderr.join("")).toBe(0);

      const report = CoverageReport.parse(JSON.parse(await readFile(join(out, "report.json"), "utf8")));
      expect(report.uncovered).toEqual([]);
      expect(report.regressions).toEqual([]);
      // A cell is claimed when some scenario expects that module to stop that technique; the rest of the matrix is not_applicable.
      const claimed = report.cells.filter((cell) => cell.result !== "not_applicable");
      for (const cell of claimed) expect(cell.result, `${cell.technique} / ${cell.module}`).toBe("caught");
      // Every module that ships is exercised, and every technique has a module that is expected to stop it.
      expect(new Set(claimed.map((cell) => cell.module))).toEqual(new Set(["abuse", "agent", "complexity"]));
      for (const technique of new Set(report.cells.map((cell) => cell.technique))) {
        expect(claimed.some((cell) => cell.technique === technique), `${technique} is claimed by no module`).toBe(true);
      }
    } finally {
      await rm(out, { recursive: true, force: true });
    }
  }, 60_000);
});


import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { Action } from "@novavey/cm-contracts";
import type { AttackResult, BenignResult, CellOutcome, ScenarioResult } from "../src/grade";
import {
  BaselineError,
  CoverageReport,
  baselineFromReport,
  buildReport,
  compareToBaseline,
  evaluateGate,
  loadBaseline,
  parseBaseline,
  saveBaseline,
  serializeBaseline,
  type Baseline,
  type Report,
} from "../src/report";
import { formatGate, formatReport } from "../src/format";

const META = { runId: "run-1", commit: "abc1234", policyVersion: "p.1" };

interface AttackInit {
  id: string;
  technique: string;
  cells: Array<[string, CellOutcome]>;
  knownGap?: boolean;
  modules?: string[];
}

function attack({ id, technique, cells, knownGap = false, modules }: AttackInit): AttackResult {
  return {
    kind: "attack",
    id,
    technique,
    moduleTarget: cells[0]?.[0] ?? "alpha",
    taxonomy: [],
    requests: 1,
    modules: modules ?? cells.map(([module]) => module),
    strongest: "block",
    failures: [],
    pass: cells.every(([, outcome]) => outcome === "caught"),
    knownGap,
    cells: cells.map(([module, outcome]) => ({ module, outcome, note: `${outcome} note` })),
  };
}

function benign(id: string, pass: boolean, extra: Partial<BenignResult> = {}): BenignResult {
  return {
    kind: "benign",
    id,
    technique: "cat/one",
    moduleTarget: "alpha",
    taxonomy: [],
    requests: 1,
    modules: ["alpha"],
    strongest: pass ? "allow" : ("throttle" as Action),
    failures: [],
    pass,
    maxAllowed: "allow",
    offenders: pass ? [] : [{ request: 3, action: "throttle", modules: ["alpha"] }],
    ...extra,
  };
}

const report = (results: ScenarioResult[], baseline?: Baseline): Report => buildReport(results, META, baseline);
const cell = (r: Report, technique: string, module: string) => r.cells.find((c) => c.technique === technique && c.module === module);

describe("buildReport", () => {
  it("merges scenarios per technique x module, worst result first", () => {
    const r = report([
      attack({ id: "s-1", technique: "cat/one", cells: [["alpha", "caught"]] }),
      attack({ id: "s-2", technique: "cat/one", cells: [["alpha", "missed"]] }),
      attack({ id: "s-3", technique: "cat/one", cells: [["alpha", "partial"]] }),
    ]);
    expect(cell(r, "cat/one", "alpha")).toEqual({ technique: "cat/one", module: "alpha", result: "missed", scenarios: ["s-1", "s-2", "s-3"], knownGap: false });
  });

  it("fills the rest of the matrix with not_applicable, using every module that was wired in", () => {
    const r = report([
      attack({ id: "s-1", technique: "cat/one", cells: [["alpha", "caught"]], modules: ["alpha", "beta"] }),
      attack({ id: "s-2", technique: "cat/two", cells: [["beta", "partial"]], modules: ["alpha", "beta"] }),
    ]);
    expect(r.cells.map((c) => [c.technique, c.module, c.result])).toEqual([
      ["cat/one", "alpha", "caught"],
      ["cat/one", "beta", "not_applicable"],
      ["cat/two", "alpha", "not_applicable"],
      ["cat/two", "beta", "partial"],
    ]);
    expect(cell(r, "cat/one", "beta")).toMatchObject({ scenarios: [], knownGap: false });
  });

  it("lists as uncovered exactly the techniques nothing caught", () => {
    const r = report([
      attack({ id: "s-1", technique: "cat/covered", cells: [["alpha", "caught"], ["beta", "missed"]] }),
      attack({ id: "s-2", technique: "cat/half", cells: [["alpha", "partial"]] }),
      attack({ id: "s-3", technique: "cat/none", cells: [["alpha", "missed"]] }),
    ]);
    expect(r.uncovered).toEqual(["cat/half", "cat/none"]);
  });

  it("marks a cell as a known gap when any contributing scenario says so", () => {
    const r = report([
      attack({ id: "s-1", technique: "cat/one", cells: [["alpha", "caught"]] }),
      attack({ id: "s-2", technique: "cat/one", cells: [["alpha", "missed"]], knownGap: true }),
    ]);
    expect(cell(r, "cat/one", "alpha")).toMatchObject({ result: "missed", knownGap: true });
  });

  it("is ordered and therefore stable whatever order the scenarios finished in", () => {
    const results = [
      attack({ id: "s-b", technique: "cat/b", cells: [["beta", "caught"]], modules: ["alpha", "beta"] }),
      attack({ id: "s-a", technique: "cat/a", cells: [["alpha", "missed"]], modules: ["alpha", "beta"] }),
      benign("s-c", true),
    ];
    const forward = report(results);
    const backward = report([...results].reverse());
    expect(backward.cells).toEqual(forward.cells);
    expect(backward.scenarios.map((s) => s.id)).toEqual(["s-a", "s-b", "s-c"]);
    expect(backward.uncovered).toEqual(forward.uncovered);
  });

  it("counts scenarios, separating documented gaps from real failures", () => {
    const r = report([
      attack({ id: "pass", technique: "cat/a", cells: [["alpha", "caught"]] }),
      attack({ id: "fail", technique: "cat/b", cells: [["alpha", "missed"]] }),
      attack({ id: "gap", technique: "cat/c", cells: [["alpha", "missed"]], knownGap: true }),
      attack({ id: "stale", technique: "cat/d", cells: [["alpha", "caught"]], knownGap: true }),
      benign("ok", true),
      benign("fp", false),
    ]);
    expect(r.summary).toEqual({
      attacks: { total: 4, passed: 1, failed: 1, knownGaps: 1, staleKnownGaps: 1 },
      benign: { total: 2, passed: 1, failed: 1 },
      cells: { caught: 2, partial: 0, missed: 2 },
    });
  });

  it("satisfies the CoverageReport contract and survives a JSON round trip", () => {
    const r = report([attack({ id: "s-1", technique: "cat/one", cells: [["alpha", "caught"]], modules: ["alpha", "beta"] })]);
    const parsed = CoverageReport.parse(JSON.parse(JSON.stringify(r)));
    expect(parsed).toMatchObject({ runId: "run-1", commit: "abc1234", uncovered: [], regressions: [] });
    expect(parsed.cells.map((c) => c.result)).toEqual(["caught", "not_applicable"]);
  });

  it("lists regressions against a baseline in the report itself", () => {
    const baseline: Baseline = { schema: 1, cells: [{ technique: "cat/one", module: "alpha", result: "caught" }] };
    const r = report([attack({ id: "s-1", technique: "cat/one", cells: [["alpha", "missed"]] })], baseline);
    expect(r.regressions).toEqual(["cat/one x alpha: caught -> missed"]);
    expect(report([attack({ id: "s-1", technique: "cat/one", cells: [["alpha", "missed"]] })]).regressions).toEqual([]); // no baseline, nothing to compare
  });
});

describe("baseline files", () => {
  it("keeps claimed cells only, in a fixed order", () => {
    const r = report([
      attack({ id: "s-2", technique: "cat/two", cells: [["beta", "partial"]], modules: ["alpha", "beta"] }),
      attack({ id: "s-1", technique: "cat/one", cells: [["alpha", "caught"]], modules: ["alpha", "beta"] }),
    ]);
    expect(baselineFromReport(r)).toEqual({
      schema: 1,
      cells: [
        { technique: "cat/one", module: "alpha", result: "caught" },
        { technique: "cat/two", module: "beta", result: "partial" },
      ],
    });
  });

  it("round-trips through its text form", () => {
    const baseline: Baseline = { schema: 1, cells: [{ technique: "cat/one", module: "alpha", result: "caught" }] };
    const text = serializeBaseline(baseline);
    expect(text.endsWith("}\n")).toBe(true);
    expect(parseBaseline(text)).toEqual(baseline);
  });

  it("rejects anything that is not exactly a baseline", () => {
    const bad = (value: unknown) => () => parseBaseline(JSON.stringify(value), "b.json");
    expect(() => parseBaseline("{nope", "b.json")).toThrow(BaselineError);
    expect(bad({ schema: 2, cells: [] })).toThrow(/b\.json/);
    expect(bad({ schema: 1 })).toThrow(BaselineError);
    expect(bad({ schema: 1, cells: [], extra: 1 })).toThrow(BaselineError);
    expect(bad({ schema: 1, cells: [{ technique: "t", module: "m", result: "not_applicable" }] })).toThrow(BaselineError);
    expect(bad({ schema: 1, cells: [{ technique: "t", module: "m", result: "caught", note: "x" }] })).toThrow(BaselineError);
    const twice = { technique: "t", module: "m", result: "caught" };
    expect(bad({ schema: 1, cells: [twice, twice] })).toThrow(/duplicate/);
  });

  describe("on disk", () => {
    let dir: string;
    beforeEach(async () => {
      dir = await mkdtemp(join(tmpdir(), "range-baseline-"));
    });
    afterEach(async () => {
      await rm(dir, { recursive: true, force: true });
    });

    it("is absent, not an error, when the file does not exist", async () => {
      expect(await loadBaseline(join(dir, "missing.json"))).toBeUndefined();
    });

    it("saves and loads, creating directories, leaving no temporary file", async () => {
      const path = join(dir, "nested", "baseline.json");
      const baseline: Baseline = { schema: 1, cells: [{ technique: "cat/one", module: "alpha", result: "partial" }] };
      await saveBaseline(path, baseline);
      expect(await loadBaseline(path)).toEqual(baseline);
      expect(await readFile(path, "utf8")).toBe(serializeBaseline(baseline));
      const { readdir } = await import("node:fs/promises");
      expect(await readdir(join(dir, "nested"))).toEqual(["baseline.json"]);
    });

    it("refuses a corrupt file rather than treating it as empty", async () => {
      const path = join(dir, "baseline.json");
      await writeFile(path, "{ truncated");
      await expect(loadBaseline(path)).rejects.toThrow(BaselineError);
    });
  });
});

const baselineOf = (...cells: Array<[string, string, CellOutcome]>): Baseline => ({
  schema: 1,
  cells: cells.map(([technique, module, result]) => ({ technique, module, result })),
});
const current = (technique: string, module: string, result: CellOutcome | "not_applicable", knownGap = false) => ({ technique, module, result, knownGap });

describe("compareToBaseline", () => {
  it("flags every way a cell can get worse, not only caught -> missed", () => {
    const { regressions } = compareToBaseline(
      [current("t/a", "m", "missed"), current("t/b", "m", "partial"), current("t/c", "m", "missed")],
      baselineOf(["t/a", "m", "caught"], ["t/b", "m", "caught"], ["t/c", "m", "partial"]),
    );
    expect(regressions.map((r) => [r.technique, r.from, r.to, r.reason])).toEqual([
      ["t/a", "caught", "missed", "worse"],
      ["t/b", "caught", "partial", "worse"],
      ["t/c", "partial", "missed", "worse"],
    ]);
  });

  it("does not flag cells that stayed the same or improved, but reports the improvement as drift", () => {
    const { regressions, drift } = compareToBaseline(
      [current("t/a", "m", "caught"), current("t/b", "m", "caught"), current("t/c", "m", "partial")],
      baselineOf(["t/a", "m", "caught"], ["t/b", "m", "missed"], ["t/c", "m", "missed"]),
    );
    expect(regressions).toEqual([]);
    expect(drift.map((d) => [d.technique, d.from, d.to])).toEqual([
      ["t/b", "missed", "caught"],
      ["t/c", "missed", "partial"],
    ]);
  });

  it("treats a cell nothing grades any more as lost, whatever it was before", () => {
    const { regressions } = compareToBaseline([], baselineOf(["t/a", "m", "caught"], ["t/b", "m", "missed"]));
    expect(regressions).toEqual([
      { technique: "t/a", module: "m", from: "caught", to: "missed", reason: "vanished" },
      { technique: "t/b", module: "m", from: "missed", to: "missed", reason: "vanished" },
    ]);
  });

  it("does not let a module that stopped being expected hide a lost cell", () => {
    const { regressions } = compareToBaseline([current("t/a", "m", "not_applicable")], baselineOf(["t/a", "m", "caught"]));
    expect(regressions).toHaveLength(1);
    expect(regressions[0]?.reason).toBe("vanished");
  });

  it("exempts a documented known gap from getting worse, but still reports it as drift", () => {
    const { regressions, drift } = compareToBaseline([current("t/a", "m", "missed", true)], baselineOf(["t/a", "m", "caught"]));
    expect(regressions).toEqual([]);
    expect(drift).toEqual([{ technique: "t/a", module: "m", from: "caught", to: "missed" }]);
  });

  it("reports cells the baseline has never seen as drift", () => {
    const { regressions, drift } = compareToBaseline([current("t/new", "m", "partial")], baselineOf());
    expect(regressions).toEqual([]);
    expect(drift).toEqual([{ technique: "t/new", module: "m", from: undefined, to: "partial" }]);
  });
});

describe("evaluateGate", () => {
  const caughtBaseline = baselineOf(["cat/one", "alpha", "caught"]);
  const clean = (): ScenarioResult[] => [attack({ id: "s-1", technique: "cat/one", cells: [["alpha", "caught"]] }), benign("b-1", true)];

  it("passes a run that matches its baseline", () => {
    const gate = evaluateGate(report(clean()), caughtBaseline, { strict: false });
    expect(gate).toMatchObject({ ok: true, failures: [], warnings: [], regressions: [], drift: [] });
    expect(evaluateGate(report(clean()), caughtBaseline, { strict: true }).ok).toBe(true);
  });

  it("fails without a baseline", () => {
    const gate = evaluateGate(report(clean()), undefined, { strict: false });
    expect(gate.ok).toBe(false);
    expect(gate.failures[0]).toContain("no baseline");
  });

  it("fails on a regression", () => {
    const worse = [attack({ id: "s-1", technique: "cat/one", cells: [["alpha", "partial"]] })];
    const gate = evaluateGate(report(worse), caughtBaseline, { strict: false });
    expect(gate.ok).toBe(false);
    expect(gate.failures).toContain("regression: cat/one x alpha: caught -> partial");
    expect(gate.regressions).toHaveLength(1);
  });

  it("fails on a false positive, however good the matrix looks", () => {
    const gate = evaluateGate(report([...clean(), benign("b-2", false)]), caughtBaseline, { strict: false });
    expect(gate.ok).toBe(false);
    expect(gate.failures).toEqual(["false positive in benign scenario b-2: request 3 got throttle (allowed: allow)"]);
  });

  it("explains a benign failure caused by a module failing, not by an action", () => {
    const failing = benign("b-2", false, { offenders: [], failures: [{ module: "alpha", kind: "module_error", count: 2 }] });
    const gate = evaluateGate(report([...clean(), failing]), caughtBaseline, { strict: false });
    expect(gate.failures[0]).toContain("alpha/module_error x2");
  });

  it("only warns about unstopped attacks and uncovered techniques unless strict", () => {
    const results = [attack({ id: "s-1", technique: "cat/one", cells: [["alpha", "missed"]] })];
    const baseline = baselineOf(["cat/one", "alpha", "missed"]);
    const lenient = evaluateGate(report(results), baseline, { strict: false });
    expect(lenient.ok).toBe(true);
    expect(lenient.warnings.join("\n")).toContain("attack scenario s-1 is not stopped");
    expect(lenient.warnings.join("\n")).toContain("technique cat/one is not caught");

    const strict = evaluateGate(report(results), baseline, { strict: true });
    expect(strict.ok).toBe(false);
    expect(strict.failures).toHaveLength(2);
    expect(strict.warnings).toEqual([]);
  });

  it("lets a documented known gap fail quietly, and complains once it passes", () => {
    const failing = [attack({ id: "gap-1", technique: "cat/gap", cells: [["alpha", "missed"]], knownGap: true }), ...clean()];
    const baseline = baselineOf(["cat/gap", "alpha", "missed"], ["cat/one", "alpha", "caught"]);
    const quiet = evaluateGate(report(failing), baseline, { strict: true });
    // The gap itself is silent; the technique it leaves uncovered is still said out loud.
    expect(quiet.failures).toEqual(["technique cat/gap is not caught by any module"]);

    const stale = [attack({ id: "gap-1", technique: "cat/gap", cells: [["alpha", "caught"]], knownGap: true }), ...clean()];
    const gate = evaluateGate(report(stale), baselineOf(["cat/gap", "alpha", "caught"], ["cat/one", "alpha", "caught"]), { strict: true });
    expect(gate.ok).toBe(false);
    expect(gate.failures[0]).toContain("known gap gap-1 now passes");
  });

  it("asks for the baseline to be refreshed after an improvement, but only strictly", () => {
    const improved = clean();
    const stale = baselineOf(["cat/one", "alpha", "missed"]);
    expect(evaluateGate(report(improved), stale, { strict: false })).toMatchObject({ ok: true });
    const strict = evaluateGate(report(improved), stale, { strict: true });
    expect(strict.ok).toBe(false);
    expect(strict.failures).toEqual(["cat/one x alpha: missed -> caught, baseline is out of date"]);
  });

  it("asks for new cells to be recorded", () => {
    const strict = evaluateGate(report(clean()), baselineOf(), { strict: true });
    expect(strict.failures).toEqual(["cat/one x alpha: new cell (caught), not in the baseline"]);
  });
});

describe("text output", () => {
  it("draws the matrix with one column per module and a legend", () => {
    const text = formatReport(
      report([
        attack({ id: "s-1", technique: "cat/one", cells: [["alpha", "caught"]], modules: ["alpha", "beta"] }),
        attack({ id: "s-2", technique: "cat/two", cells: [["beta", "missed"]], knownGap: true, modules: ["alpha", "beta"] }),
        benign("b-1", false),
      ]),
    );
    const lines = text.split("\n");
    expect(lines.find((l) => l.startsWith("technique"))?.split(/\s+/)).toEqual(["technique", "alpha", "beta"]);
    expect(lines.find((l) => l.startsWith("cat/one"))?.split(/\s+/)).toEqual(["cat/one", "caught", "-"]);
    expect(lines.find((l) => l.startsWith("cat/two"))?.split(/\s+/)).toEqual(["cat/two", "-", "missed*"]);
    expect(text).toContain("PASS  s-1");
    expect(text).toContain("GAP   s-2");
    expect(text).toContain("FAIL  b-1  request 3 got throttle from alpha");
    expect(text).toContain("Uncovered techniques: 1");
  });

  it("copes with a run that has no attack scenarios", () => {
    expect(formatReport(report([benign("b-1", true)]))).toContain("(no attack scenarios)");
  });

  it("states the gate verdict and each reason", () => {
    const gate = evaluateGate(report([attack({ id: "s-1", technique: "cat/one", cells: [["alpha", "partial"]] })]), baselineOf(["cat/one", "alpha", "caught"]), { strict: true });
    const text = formatGate(gate);
    expect(text).toContain("Gate (strict): FAIL");
    expect(text).toContain("fail  regression: cat/one x alpha: caught -> partial");
  });
});

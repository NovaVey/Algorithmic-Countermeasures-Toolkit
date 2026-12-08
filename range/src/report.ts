import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { z } from "zod";
import { OUTCOME_SEVERITY, type AttackResult, type CellOutcome, type ScenarioResult } from "./grade";

/**
 * The contract for consumers: the cells of the technique x module matrix, the
 * techniques nothing caught, and what got worse since the baseline. Reports
 * carry more than this (see `Report`); readers that only know the contract
 * can still parse them.
 */
export const CoverageReport = z.object({
  runId: z.string(),
  commit: z.string(),
  cells: z.array(
    z.object({
      technique: z.string(),
      module: z.string(),
      result: z.enum(["caught", "partial", "missed", "not_applicable"]),
    }),
  ),
  uncovered: z.array(z.string()),
  regressions: z.array(z.string()),
});
export type CoverageReport = z.infer<typeof CoverageReport>;

export interface ReportCell {
  technique: string;
  module: string;
  /** `not_applicable`: no scenario expects this module to cover this technique. */
  result: CellOutcome | "not_applicable";
  /** Scenarios that graded this cell, merged worst-case. */
  scenarios: string[];
  /** A contributing scenario documents this as a known gap. */
  knownGap: boolean;
}

export interface Summary {
  attacks: {
    total: number;
    passed: number;
    /** Failing attack scenarios that are not documented known gaps. */
    failed: number;
    /** Known-gap scenarios that fail, as documented. */
    knownGaps: number;
    /** Known-gap scenarios that pass: the claim is out of date. */
    staleKnownGaps: number;
  };
  benign: { total: number; passed: number; failed: number };
  /** Claimed cells only (not_applicable excluded). */
  cells: Record<CellOutcome, number>;
}

export interface Report extends CoverageReport {
  policyVersion: string;
  cells: ReportCell[];
  scenarios: ScenarioResult[];
  summary: Summary;
}

export interface ReportMeta {
  runId: string;
  commit: string;
  policyVersion: string;
}

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function worst(a: CellOutcome, b: CellOutcome): CellOutcome {
  return OUTCOME_SEVERITY[b] > OUTCOME_SEVERITY[a] ? b : a;
}

/** Technique and module names can't contain NUL, so this never collides. */
const cellKey = (technique: string, module: string): string => `${technique}\u0000${module}`;

interface Claimed {
  technique: string;
  module: string;
  result: CellOutcome;
  scenarios: string[];
  knownGap: boolean;
}

/**
 * Merge every attack scenario's cells into one cell per technique x module,
 * worst result winning: a technique is only as covered as its hardest scenario.
 */
function mergeClaims(attacks: readonly AttackResult[]): Claimed[] {
  const merged = new Map<string, Claimed>();
  for (const attack of attacks) {
    for (const cell of attack.cells) {
      const key = cellKey(attack.technique, cell.module);
      const existing = merged.get(key);
      if (existing) {
        existing.result = worst(existing.result, cell.outcome);
        existing.scenarios.push(attack.id);
        existing.knownGap ||= attack.knownGap;
      } else {
        merged.set(key, { technique: attack.technique, module: cell.module, result: cell.outcome, scenarios: [attack.id], knownGap: attack.knownGap });
      }
    }
  }
  return [...merged.values()];
}

export function buildReport(results: readonly ScenarioResult[], meta: ReportMeta, baseline?: Baseline): Report {
  const attacks = results.filter((result): result is AttackResult => result.kind === "attack");
  const claimed = mergeClaims(attacks);
  const claims = new Map(claimed.map((claim) => [cellKey(claim.technique, claim.module), claim]));

  const techniques = [...new Set(attacks.map((attack) => attack.technique))].sort(compareCodeUnits);
  const modules = [...new Set([...results.flatMap((result) => result.modules), ...claimed.map((claim) => claim.module)])].sort(compareCodeUnits);

  const cells: ReportCell[] = [];
  for (const technique of techniques) {
    for (const module of modules) {
      const claim = claims.get(cellKey(technique, module));
      cells.push(
        claim
          ? { technique, module, result: claim.result, scenarios: [...claim.scenarios].sort(compareCodeUnits), knownGap: claim.knownGap }
          : { technique, module, result: "not_applicable", scenarios: [], knownGap: false },
      );
    }
  }

  const uncovered = techniques.filter((technique) => !claimed.some((claim) => claim.technique === technique && claim.result === "caught"));
  const regressions = baseline ? compareToBaseline(cells, baseline).regressions.map(describeRegression) : [];

  const scenarios = [...results].sort((a, b) => compareCodeUnits(a.id, b.id));
  return { runId: meta.runId, commit: meta.commit, policyVersion: meta.policyVersion, cells, uncovered, regressions, scenarios, summary: summarise(results, claimed) };
}

function summarise(results: readonly ScenarioResult[], claimed: readonly Claimed[]): Summary {
  const summary: Summary = {
    attacks: { total: 0, passed: 0, failed: 0, knownGaps: 0, staleKnownGaps: 0 },
    benign: { total: 0, passed: 0, failed: 0 },
    cells: { caught: 0, partial: 0, missed: 0 },
  };
  for (const result of results) {
    if (result.kind === "benign") {
      summary.benign.total += 1;
      if (result.pass) summary.benign.passed += 1;
      else summary.benign.failed += 1;
      continue;
    }
    summary.attacks.total += 1;
    if (result.knownGap) {
      if (result.pass) summary.attacks.staleKnownGaps += 1;
      else summary.attacks.knownGaps += 1;
    } else if (result.pass) summary.attacks.passed += 1;
    else summary.attacks.failed += 1;
  }
  for (const claim of claimed) summary.cells[claim.result] += 1;
  return summary;
}

// --- baseline ---------------------------------------------------------------

/** The coverage the project has committed to keep: one result per claimed technique x module. */
export const Baseline = z
  .object({
    schema: z.literal(1),
    cells: z.array(
      z
        .object({
          technique: z.string().min(1),
          module: z.string().min(1),
          result: z.enum(["caught", "partial", "missed"]),
        })
        .strict(),
    ),
  })
  .strict()
  .superRefine((baseline, ctx) => {
    const seen = new Set<string>();
    baseline.cells.forEach((cell, index) => {
      const key = cellKey(cell.technique, cell.module);
      if (seen.has(key)) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["cells", index], message: `duplicate cell ${cell.technique} x ${cell.module}` });
      }
      seen.add(key);
    });
  });
export type Baseline = z.infer<typeof Baseline>;

export class BaselineError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BaselineError";
  }
}

export function baselineFromReport(report: Pick<Report, "cells">): Baseline {
  const cells = report.cells
    .flatMap((cell) => (cell.result === "not_applicable" ? [] : [{ technique: cell.technique, module: cell.module, result: cell.result }]))
    .sort((a, b) => compareCodeUnits(a.technique, b.technique) || compareCodeUnits(a.module, b.module));
  return { schema: 1, cells };
}

export function serializeBaseline(baseline: Baseline): string {
  return `${JSON.stringify(baseline, null, 2)}\n`;
}

export function parseBaseline(text: string, source = "baseline"): Baseline {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (error) {
    throw new BaselineError(`${source}: not valid JSON (${error instanceof Error ? error.message : String(error)})`);
  }
  const parsed = Baseline.safeParse(raw);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((issue) => `${issue.path.join(".") || "(root)"}: ${issue.message}`);
    throw new BaselineError(`${source}: invalid baseline\n  - ${issues.join("\n  - ")}`);
  }
  return parsed.data;
}

/** `undefined` when the file does not exist; any other problem is an error. */
export async function loadBaseline(path: string): Promise<Baseline | undefined> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
  return parseBaseline(text, path);
}

/** Write via a temporary file, so an interrupted run never leaves a half-written baseline. */
export async function saveBaseline(path: string, baseline: Baseline): Promise<void> {
  await mkdir(dirname(path), { recursive: true });
  const temporary = `${path}.${process.pid}.tmp`;
  await writeFile(temporary, serializeBaseline(baseline), "utf8");
  await rename(temporary, path);
}

// --- comparison ---------------------------------------------------------------

export interface Regression {
  technique: string;
  module: string;
  from: CellOutcome;
  to: CellOutcome;
  /** `vanished`: no scenario grades this cell any more. Deleting a scenario must not hide a gap. */
  reason: "worse" | "vanished";
}

/** A cell that differs from the baseline without being a regression: improved, new, or a known gap that moved. */
export interface Drift {
  technique: string;
  module: string;
  from: CellOutcome | undefined;
  to: CellOutcome;
}

export function describeRegression(regression: Regression): string {
  const what = `${regression.technique} x ${regression.module}: ${regression.from} -> ${regression.to}`;
  return regression.reason === "vanished" ? `${what} (no scenario covers it any more)` : what;
}

/**
 * A regression is any cell that got worse than its baseline (caught -> partial,
 * caught -> missed, partial -> missed), or that vanished. That is stricter than
 * "caught -> missed": losing half a defence is also a loss. Cells with a
 * documented known gap are exempt from "worse", as the gap is already disclosed.
 */
export function compareToBaseline(
  cells: readonly Pick<ReportCell, "technique" | "module" | "result" | "knownGap">[],
  baseline: Baseline,
): { regressions: Regression[]; drift: Drift[] } {
  const current = new Map<string, { result: CellOutcome; knownGap: boolean }>();
  for (const cell of cells) {
    if (cell.result !== "not_applicable") current.set(cellKey(cell.technique, cell.module), { result: cell.result, knownGap: cell.knownGap });
  }

  const regressions: Regression[] = [];
  const drift: Drift[] = [];
  const known = new Set<string>();
  for (const base of baseline.cells) {
    const key = cellKey(base.technique, base.module);
    known.add(key);
    const now = current.get(key);
    if (!now) {
      regressions.push({ technique: base.technique, module: base.module, from: base.result, to: "missed", reason: "vanished" });
    } else if (OUTCOME_SEVERITY[now.result] > OUTCOME_SEVERITY[base.result] && !now.knownGap) {
      regressions.push({ technique: base.technique, module: base.module, from: base.result, to: now.result, reason: "worse" });
    } else if (now.result !== base.result) {
      drift.push({ technique: base.technique, module: base.module, from: base.result, to: now.result });
    }
  }
  for (const cell of cells) {
    if (cell.result === "not_applicable" || known.has(cellKey(cell.technique, cell.module))) continue;
    drift.push({ technique: cell.technique, module: cell.module, from: undefined, to: cell.result });
  }

  const order = (a: { technique: string; module: string }, b: { technique: string; module: string }): number =>
    compareCodeUnits(a.technique, b.technique) || compareCodeUnits(a.module, b.module);
  return { regressions: regressions.sort(order), drift: drift.sort(order) };
}

// --- gate -------------------------------------------------------------------------

export interface GateResult {
  ok: boolean;
  strict: boolean;
  /** Reasons the gate failed. */
  failures: string[];
  /** Things worth knowing that did not fail this gate (they do under `--strict`). */
  warnings: string[];
  regressions: Regression[];
  drift: Drift[];
}

function describeDrift(drift: Drift): string {
  return drift.from === undefined
    ? `${drift.technique} x ${drift.module}: new cell (${drift.to}), not in the baseline`
    : `${drift.technique} x ${drift.module}: ${drift.from} -> ${drift.to}, baseline is out of date`;
}

/**
 * Decide whether the run may pass.
 *
 * Always fails on: a missing baseline, any regression, and any benign scenario
 * that was restricted (a false positive). `strict` also fails on attack
 * scenarios that fail without being documented known gaps, techniques nothing
 * catches, known-gap claims that no longer hold, and a baseline that has not
 * caught up with the run. Without `strict` those are warnings.
 */
export function evaluateGate(report: Report, baseline: Baseline | undefined, options: { strict: boolean }): GateResult {
  const failures: string[] = [];
  const advisory: string[] = [];

  if (!baseline) {
    failures.push("no baseline found: run `pnpm range:baseline` once the results are what you want to keep");
  }
  const { regressions, drift } = baseline ? compareToBaseline(report.cells, baseline) : { regressions: [], drift: [] };
  for (const regression of regressions) failures.push(`regression: ${describeRegression(regression)}`);

  for (const result of report.scenarios) {
    if (result.kind === "benign") {
      if (result.pass) continue;
      const detail =
        result.offenders.length > 0
          ? `request ${result.offenders[0]?.request} got ${result.offenders[0]?.action} (allowed: ${result.maxAllowed})`
          : `module failures: ${result.failures.map((failure) => `${failure.module}/${failure.kind} x${failure.count}`).join(", ")}`;
      failures.push(`false positive in benign scenario ${result.id}: ${detail}`);
    } else if (result.knownGap) {
      if (result.pass) advisory.push(`known gap ${result.id} now passes: remove asserts_known_gap and update the baseline`);
    } else if (!result.pass) {
      const why = result.cells.filter((cell) => cell.outcome !== "caught").map((cell) => `${cell.module}: ${cell.outcome} (${cell.note})`);
      advisory.push(`attack scenario ${result.id} is not stopped: ${why.join("; ")}`);
    }
  }
  for (const technique of report.uncovered) advisory.push(`technique ${technique} is not caught by any module`);
  for (const entry of drift) advisory.push(describeDrift(entry));

  const strict = options.strict;
  return {
    ok: failures.length === 0 && (!strict || advisory.length === 0),
    strict,
    failures: strict ? [...failures, ...advisory] : failures,
    warnings: strict ? [] : advisory,
    regressions,
    drift,
  };
}

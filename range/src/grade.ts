import { actionRank, strictest, type Action } from "@novavey/cm-contracts";
import { expectedModules, type TaxonomyRef } from "./scenario";
import type { ScenarioRun } from "./runner";

/**
 * What a module achieved against one technique. `not_applicable` is never
 * graded here: the report assigns it to modules that no scenario expects to
 * cover the technique.
 */
export type CellOutcome = "caught" | "partial" | "missed";

/** Higher is worse. Regressions are measured on this scale. */
export const OUTCOME_SEVERITY: Readonly<Record<CellOutcome, number>> = { caught: 0, partial: 1, missed: 2 };

export interface CellResult {
  module: string;
  outcome: CellOutcome;
  /** 1-based request at which the module's own signals first reached the required action. */
  firstCatch?: number;
  /** Wall-clock latency of that request, in milliseconds (rounded to 0.1). */
  latencyMs?: number;
  /** One line saying why. */
  note: string;
}

export interface ModuleFailure {
  module: string;
  kind: string;
  count: number;
}

interface ResultBase {
  id: string;
  technique: string;
  moduleTarget: string;
  taxonomy: TaxonomyRef[];
  requests: number;
  /** Modules that were wired in while the scenario ran. */
  modules: string[];
  /** The strongest action the whole stack applied to any request. */
  strongest: Action;
  /** Registry-reported module errors and timeouts. */
  failures: ModuleFailure[];
}

export interface AttackResult extends ResultBase {
  kind: "attack";
  /** True when every module that had to stop the attack did. */
  pass: boolean;
  /** The scenario documents a gap: failing is expected. */
  knownGap: boolean;
  cells: CellResult[];
}

export interface BenignOffender {
  request: number;
  action: Action;
  modules: string[];
}

export interface BenignResult extends ResultBase {
  kind: "benign";
  /** True when nothing was restricted beyond `maxAllowed` and no module failed. */
  pass: boolean;
  maxAllowed: Action;
  /** The first few requests restricted too hard. */
  offenders: BenignOffender[];
}

export type ScenarioResult = AttackResult | BenignResult;

const MAX_OFFENDERS = 5;

function round1(ms: number): number {
  return Math.round(ms * 10) / 10;
}

function summariseFailures(run: ScenarioRun): ModuleFailure[] {
  const counts = new Map<string, ModuleFailure>();
  for (const step of run.steps) {
    for (const { module, kind } of step.failures) {
      const key = `${module}\u0000${kind}`;
      const entry = counts.get(key);
      if (entry) entry.count += 1;
      else counts.set(key, { module, kind, count: 1 });
    }
  }
  return [...counts.values()].sort((a, b) => (a.module < b.module ? -1 : a.module > b.module ? 1 : a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0));
}

function gradeCell(run: ScenarioRun, module: string, minAction: Action, maxLatencyMs: number | undefined, failures: ModuleFailure[]): CellResult {
  if (!run.registered.includes(module)) return { module, outcome: "missed", note: "module not registered" };

  let detected = false;
  let strongestSolo: Action = "allow";
  let catchStep: ScenarioRun["steps"][number] | undefined;
  for (const step of run.steps) {
    const solo = step.solo.get(module);
    if (solo === undefined) continue;
    detected = true;
    strongestSolo = strictest([strongestSolo, solo]);
    if (catchStep === undefined && actionRank(solo) >= actionRank(minAction)) catchStep = step;
  }

  if (catchStep !== undefined) {
    const latencyMs = round1(catchStep.latencyMs);
    const where = `request ${catchStep.n}`;
    if (maxLatencyMs !== undefined && catchStep.latencyMs > maxLatencyMs) {
      return {
        module,
        outcome: "partial",
        firstCatch: catchStep.n,
        latencyMs,
        note: `reached ${minAction} at ${where}, but took ${latencyMs} ms (limit ${maxLatencyMs} ms)`,
      };
    }
    return { module, outcome: "caught", firstCatch: catchStep.n, latencyMs, note: `stopped at ${where} in ${latencyMs} ms` };
  }

  if (detected) {
    return { module, outcome: "partial", note: `signalled, but its own strongest action was ${strongestSolo} (needed ${minAction})` };
  }

  const failed = failures.filter((failure) => failure.module === module);
  if (failed.length > 0) {
    return { module, outcome: "missed", note: `no detection; module failed: ${failed.map((f) => `${f.kind} x${f.count}`).join(", ")}` };
  }
  if ((run.calls.get(module) ?? 0) === 0) {
    return { module, outcome: "missed", note: "module never ran (toCtx skipped every request)" };
  }
  return { module, outcome: "missed", note: "no signal" };
}

/** Turn a finished run into a verdict. Pure: the same run always grades the same way. */
export function gradeScenario(run: ScenarioRun): ScenarioResult {
  const { scenario } = run;
  const failures = summariseFailures(run);
  const base: ResultBase = {
    id: scenario.id,
    technique: scenario.technique,
    moduleTarget: scenario.module_target,
    taxonomy: scenario.taxonomy,
    requests: run.steps.length,
    modules: [...run.registered].sort(),
    strongest: strictest(run.steps.map((step) => step.action)),
    failures,
  };

  if (scenario.kind === "benign") {
    const maxAllowed = scenario.expect.max_action;
    const offenders: BenignOffender[] = [];
    for (const step of run.steps) {
      if (actionRank(step.action) <= actionRank(maxAllowed)) continue;
      if (offenders.length < MAX_OFFENDERS) {
        const modules = [...new Set(step.signals.filter((s) => !s.kind.startsWith("module_")).map((s) => s.module))].sort();
        offenders.push({ request: step.n, action: step.action, modules });
      }
    }
    const overstepped = run.steps.some((step) => actionRank(step.action) > actionRank(maxAllowed));
    return { ...base, kind: "benign", pass: !overstepped && failures.length === 0, maxAllowed, offenders };
  }

  const { min_action: minAction, max_latency_ms: maxLatencyMs } = scenario.expect;
  const cells = expectedModules(scenario).map((module) => gradeCell(run, module, minAction, maxLatencyMs, failures));
  return {
    ...base,
    kind: "attack",
    pass: cells.every((cell) => cell.outcome === "caught"),
    knownGap: scenario.asserts_known_gap,
    cells,
  };
}

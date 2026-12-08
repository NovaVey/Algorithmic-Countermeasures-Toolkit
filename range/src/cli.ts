import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { PolicyError, loadPolicyFile } from "@novavey/cm-core";
import { formatGate, formatReport } from "./format";
import { gradeScenario, type ScenarioResult } from "./grade";
import { defaultWiring, type ModuleWiring } from "./modules";
import {
  BaselineError,
  baselineFromReport,
  buildReport,
  compareToBaseline,
  describeRegression,
  evaluateGate,
  loadBaseline,
  saveBaseline,
  type Baseline,
  type Report,
} from "./report";
import { runScenario } from "./runner";
import { ScenarioError, loadScenarioDir } from "./scenario";

const RANGE_DIR = fileURLToPath(new URL("..", import.meta.url));
const ROOT_DIR = resolve(RANGE_DIR, "..");

export interface CliIO {
  out(text: string): void;
  err(text: string): void;
}

export interface CliDeps {
  /** Which modules to put under test. Defaults to the shipped ones. */
  wiring?: ModuleWiring;
  runId?: () => string;
  commit?: () => string;
  cwd?: string;
}

const USAGE = `Usage: range <command> [options]

Commands:
  run               Replay every scenario and print the coverage matrix (never fails on results)
  gate              Run, then compare with the baseline; exit 1 on regressions or false positives
  update-baseline   Run, then record the current matrix as the new baseline

Options:
  --scenarios <dir>     Scenario directory            (default: range/scenarios)
  --policy <file>       Policy file                   (default: policy.yaml)
  --baseline <file>     Baseline file                 (default: range/baseline.json)
  --out <dir>           Where report.json is written  (default: range/out)
  --strict              gate: also fail on unstopped attacks, uncovered techniques and a stale baseline
  --accept-regressions  update-baseline: record regressions instead of refusing
  -h, --help            Show this help

Exit codes: 0 ok, 1 gate failed or baseline refused, 2 usage or configuration error.
`;

function defaultCommit(): string {
  const fromCi = process.env.GITHUB_SHA;
  if (fromCi) return fromCi;
  try {
    return execFileSync("git", ["rev-parse", "HEAD"], { cwd: ROOT_DIR, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim() || "unknown";
  } catch {
    return "unknown";
  }
}

interface Options {
  scenarios: string;
  policy: string;
  baseline: string;
  out: string;
  strict: boolean;
  acceptRegressions: boolean;
}

interface Execution {
  report: Report;
  baseline: Baseline | undefined;
}

async function execute(options: Options, deps: CliDeps): Promise<Execution> {
  const scenarios = await loadScenarioDir(options.scenarios);
  if (scenarios.length === 0) throw new ScenarioError(`no scenarios found in ${options.scenarios}`);
  const policy = await loadPolicyFile(options.policy);
  const wiring = deps.wiring ?? defaultWiring;

  // One scenario at a time: modules hold state and worker pools, and latency is only meaningful on an idle process.
  const results: ScenarioResult[] = [];
  for (const scenario of scenarios) {
    try {
      results.push(gradeScenario(await runScenario(scenario, { policy, wiring })));
    } catch (error) {
      if (error instanceof ScenarioError) throw error;
      throw new Error(`scenario ${scenario.id} could not run: ${error instanceof Error ? error.message : String(error)}`, { cause: error });
    }
  }

  const baseline = await loadBaseline(options.baseline);
  const meta = { runId: (deps.runId ?? randomUUID)(), commit: (deps.commit ?? defaultCommit)(), policyVersion: policy.version };
  const report = buildReport(results, meta, baseline);

  await mkdir(options.out, { recursive: true });
  await writeFile(join(options.out, "report.json"), `${JSON.stringify(report, null, 2)}\n`, "utf8");
  return { report, baseline };
}

function parseOptions(argv: string[], cwd: string): { command: string | undefined; options: Options; help: boolean } {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    strict: true,
    options: {
      scenarios: { type: "string" },
      policy: { type: "string" },
      baseline: { type: "string" },
      out: { type: "string" },
      strict: { type: "boolean" },
      "accept-regressions": { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
  });
  if (positionals.length > 1) throw new TypeError(`unexpected argument "${positionals[1]}"`);
  const path = (value: string | undefined, fallback: string): string => (value === undefined ? fallback : resolve(cwd, value));
  return {
    command: positionals[0],
    help: values.help === true,
    options: {
      scenarios: path(values.scenarios, join(RANGE_DIR, "scenarios")),
      policy: path(values.policy, join(ROOT_DIR, "policy.yaml")),
      baseline: path(values.baseline, join(RANGE_DIR, "baseline.json")),
      out: path(values.out, join(RANGE_DIR, "out")),
      strict: values.strict === true,
      acceptRegressions: values["accept-regressions"] === true,
    },
  };
}

/** Everything the `range` binary does, with its streams injected so tests can drive it. */
export async function runCli(argv: string[], io: CliIO, deps: CliDeps = {}): Promise<number> {
  let parsed: ReturnType<typeof parseOptions>;
  try {
    parsed = parseOptions(argv, deps.cwd ?? process.cwd());
  } catch (error) {
    io.err(`error: ${error instanceof Error ? error.message : String(error)}\n\n${USAGE}`);
    return 2;
  }
  const { command, options, help } = parsed;
  if (help) {
    io.out(USAGE);
    return 0;
  }
  if (command !== "run" && command !== "gate" && command !== "update-baseline") {
    io.err(`${command === undefined ? "error: no command given" : `error: unknown command "${command}"`}\n\n${USAGE}`);
    return 2;
  }

  try {
    const { report, baseline } = await execute(options, deps);
    io.out(formatReport(report));

    if (command === "run") return 0;

    if (command === "gate") {
      const gate = evaluateGate(report, baseline, { strict: options.strict });
      io.out(`\n${formatGate(gate)}`);
      return gate.ok ? 0 : 1;
    }

    const { regressions, drift } = baseline ? compareToBaseline(report.cells, baseline) : { regressions: [], drift: [] };
    if (regressions.length > 0 && !options.acceptRegressions) {
      io.err(
        `\nrefusing to update the baseline: ${regressions.length} regression(s)\n${regressions.map((r) => `  ${describeRegression(r)}`).join("\n")}\n` +
          "Fix them, or pass --accept-regressions to record the loss on purpose.\n",
      );
      return 1;
    }
    await saveBaseline(options.baseline, baselineFromReport(report));
    io.out(`\nbaseline updated: ${options.baseline} (${regressions.length} regression(s) accepted, ${drift.length} other change(s))\n`);
    return 0;
  } catch (error) {
    if (error instanceof ScenarioError || error instanceof PolicyError || error instanceof BaselineError) {
      io.err(`error: ${error.message}\n`);
    } else {
      io.err(`error: ${error instanceof Error ? error.message : String(error)}\n`);
    }
    return 2;
  }
}

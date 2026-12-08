import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { runCli } from "../src/cli";
import { CoverageReport } from "../src/report";
import type { RangeModule } from "../src/target";
import { POLICY_YAML, stub, triggeredBy, wiringOf } from "./helpers";

const ATTACK = `
id: alpha-attack
module_target: alpha
technique: test/technique
setup: { endpoint: /ingest }
attack:
  - send: { body: { x: 1 } }
expect: { min_action: block }
`;

const BENIGN = `
kind: benign
id: alpha-benign
module_target: alpha
technique: test/technique
setup: { endpoint: /ingest }
traffic:
  - send: { body: { x: 2 } }
`;

const caught = (): RangeModule[] => [stub(triggeredBy("alpha"))];
const silent = (): RangeModule[] => [stub({ name: "alpha" })];
/** Fires on every request, benign ones included. */
const trigger = (): RangeModule[] => [stub({ name: "alpha", emit: () => [{ kind: "bad_thing", score: 0.9, severity: "high" }] })];

let dir: string;
let paths: { scenarios: string; policy: string; baseline: string; out: string };

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "range-cli-"));
  paths = { scenarios: join(dir, "scenarios"), policy: join(dir, "policy.yaml"), baseline: join(dir, "baseline.json"), out: join(dir, "out") };
  await mkdir(paths.scenarios);
  await writeFile(join(paths.scenarios, "alpha-attack.yaml"), ATTACK);
  await writeFile(join(paths.scenarios, "alpha-benign.yaml"), BENIGN);
  await writeFile(paths.policy, POLICY_YAML);
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

async function cli(args: string[], build: (() => RangeModule[]) | null = caught, withPaths = true) {
  const out: string[] = [];
  const err: string[] = [];
  const flags = withPaths ? ["--scenarios", paths.scenarios, "--policy", paths.policy, "--baseline", paths.baseline, "--out", paths.out] : [];
  const code = await runCli(
    [...args, ...flags],
    { out: (text) => out.push(text), err: (text) => err.push(text) },
    { ...(build ? { wiring: wiringOf(build) } : {}), runId: () => "run-xyz", commit: () => "deadbeefcafe0000", cwd: dir },
  );
  return { code, stdout: out.join(""), stderr: err.join("") };
}

describe("run", () => {
  it("prints the matrix and writes a report that satisfies the contract", async () => {
    const result = await cli(["run"]);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain("test/technique");
    expect(result.stdout).toContain("PASS  alpha-attack");
    const report = CoverageReport.parse(JSON.parse(await readFile(join(paths.out, "report.json"), "utf8")));
    expect(report).toMatchObject({ runId: "run-xyz", commit: "deadbeefcafe0000", uncovered: [], regressions: [] });
    expect(report.cells).toEqual([{ technique: "test/technique", module: "alpha", result: "caught" }]);
  });

  it("does not fail on poor results: that is the gate's job", async () => {
    const result = await cli(["run"], silent);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain("FAIL  alpha-attack");
    expect(result.stdout).toContain("Uncovered techniques: 1");
  });

  it("lists regressions against an existing baseline without failing", async () => {
    await cli(["update-baseline"]);
    const result = await cli(["run"], silent);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain("test/technique x alpha: caught -> missed");
  });

  it("resolves relative paths against the working directory", async () => {
    const result = await cli(["run", "--scenarios", "scenarios", "--policy", "policy.yaml", "--out", "elsewhere"], caught, false);
    expect(result.code).toBe(0);
    expect(JSON.parse(await readFile(join(dir, "elsewhere", "report.json"), "utf8")).runId).toBe("run-xyz");
  });
});

describe("gate", () => {
  it("fails when there is no baseline to hold the line against", async () => {
    const result = await cli(["gate"]);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain("no baseline found");
  });

  it("passes a run that matches its baseline", async () => {
    expect((await cli(["update-baseline"])).code).toBe(0);
    const result = await cli(["gate"]);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain("Gate: PASS");
    expect((await cli(["gate", "--strict"])).code).toBe(0);
  });

  it("fails when a cell that used to be caught is not", async () => {
    await cli(["update-baseline"], caught);
    const result = await cli(["gate"], silent);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain("regression: test/technique x alpha: caught -> missed");
  });

  it("fails when a scenario disappears, so deleting a hard test cannot make the build green", async () => {
    await cli(["update-baseline"], caught);
    await rm(join(paths.scenarios, "alpha-attack.yaml"));
    const result = await cli(["gate"], caught);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain("no scenario covers it any more");
  });

  it("fails on a false positive even when the baseline is intact", async () => {
    await cli(["update-baseline"], caught);
    const result = await cli(["gate"], trigger);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain("false positive in benign scenario alpha-benign");
  });

  it("treats unstopped attacks as warnings until --strict", async () => {
    await cli(["update-baseline"], silent); // the baseline honestly says: missed
    const lenient = await cli(["gate"], silent);
    expect(lenient.code).toBe(0);
    expect(lenient.stdout).toContain("warn  attack scenario alpha-attack is not stopped");
    const strict = await cli(["gate", "--strict"], silent);
    expect(strict.code).toBe(1);
    expect(strict.stdout).toContain("Gate (strict): FAIL");
  });
});

describe("update-baseline", () => {
  it("records the current matrix", async () => {
    const result = await cli(["update-baseline"]);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain("baseline updated");
    expect(JSON.parse(await readFile(paths.baseline, "utf8"))).toEqual({
      schema: 1,
      cells: [{ technique: "test/technique", module: "alpha", result: "caught" }],
    });
  });

  it("refuses to bake a regression in, and leaves the file alone", async () => {
    await cli(["update-baseline"], caught);
    const before = await readFile(paths.baseline, "utf8");
    const result = await cli(["update-baseline"], silent);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("refusing to update the baseline");
    expect(result.stderr).toContain("caught -> missed");
    expect(await readFile(paths.baseline, "utf8")).toBe(before);
  });

  it("records the loss when told to, so it shows up in the diff", async () => {
    await cli(["update-baseline"], caught);
    const result = await cli(["update-baseline", "--accept-regressions"], silent);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain("1 regression(s) accepted");
    expect(JSON.parse(await readFile(paths.baseline, "utf8")).cells[0].result).toBe("missed");
  });
});

describe("usage errors", () => {
  it("explains itself when asked", async () => {
    const result = await cli(["--help"], caught, false);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain("Usage: range <command>");
    expect(result.stderr).toBe("");
  });

  it.each([
    ["no command", []],
    ["an unknown command", ["bogus"]],
    ["an unknown option", ["run", "--nope"]],
    ["a stray argument", ["run", "extra"]],
    ["an option missing its value", ["run", "--policy"]],
  ])("rejects %s with exit code 2 and the usage text", async (_label, args) => {
    const result = await cli(args, caught, false);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("Usage: range <command>");
    expect(result.stdout).toBe("");
  });
});

describe("configuration errors", () => {
  it("exits 2 when there are no scenarios", async () => {
    await rm(paths.scenarios, { recursive: true });
    await mkdir(paths.scenarios);
    const result = await cli(["run"]);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("no scenarios found");
  });

  it("exits 2 when a scenario is invalid, naming the file", async () => {
    await writeFile(join(paths.scenarios, "bad.yaml"), "id: Bad Id\n");
    const result = await cli(["run"]);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("bad.yaml: invalid scenario");
  });

  it("exits 2 when the policy is missing or invalid", async () => {
    await rm(paths.policy);
    expect((await cli(["run"])).code).toBe(2);
    await writeFile(paths.policy, "version: x\nrules: [{ when: {}, then: block }]\n");
    const result = await cli(["run"]);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("error:");
  });

  it("exits 2 when the baseline is corrupt, rather than pretending there is none", async () => {
    await writeFile(paths.baseline, "{ truncated");
    const result = await cli(["gate"]);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("baseline.json");
  });

  it("exits 2 when a scenario asks for a module config that does not exist", async () => {
    await writeFile(join(paths.scenarios, "alpha-attack.yaml"), ATTACK.replace("{ endpoint: /ingest }", "{ endpoint: /ingest, config: nonesuch }"));
    const result = await cli(["run"], null); // the real wiring
    expect(result.code).toBe(2);
    expect(result.stderr).toContain('unknown module config "nonesuch"');
  });

  it("names the scenario when it cannot run for some other reason", async () => {
    const twin = () => stub({ name: "alpha" });
    const result = await cli(["run"], () => [twin(), twin()]);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("scenario alpha-attack could not run");
    expect(result.stderr).toContain("already registered");
  });
});

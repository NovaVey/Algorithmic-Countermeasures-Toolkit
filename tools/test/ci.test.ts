import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";
import { describe, expect, it } from "vitest";

/**
 * The workflows cannot be run from a developer's machine, so these checks catch
 * the mistakes that can be seen without running them: a script that does not
 * exist, an action with no version, a job that can hang forever.
 */

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const WORKFLOWS = join(ROOT, ".github", "workflows");

interface Step {
  name?: string;
  uses?: string;
  run?: string;
  if?: string;
  with?: Record<string, unknown>;
}
interface Job {
  "runs-on": string;
  "timeout-minutes"?: number;
  strategy?: { matrix?: Record<string, unknown[]> };
  steps: Step[];
}
interface Workflow {
  name: string;
  on: Record<string, unknown>;
  permissions?: Record<string, string>;
  jobs: Record<string, Job>;
}

async function workflows(): Promise<Array<{ file: string; workflow: Workflow }>> {
  const files = (await readdir(WORKFLOWS)).filter((name) => /\.ya?ml$/.test(name)).sort();
  return Promise.all(files.map(async (file) => ({ file, workflow: parse(await readFile(join(WORKFLOWS, file), "utf8")) as Workflow })));
}

const rootManifest = async (): Promise<{ scripts: Record<string, string>; engines: { node: string } }> =>
  JSON.parse(await readFile(join(ROOT, "package.json"), "utf8")) as { scripts: Record<string, string>; engines: { node: string } };

const PNPM_BUILTINS = new Set(["install", "exec", "dlx", "run", "add", "--filter"]);

describe("workflows", () => {
  it("ship a CI workflow and a range workflow", async () => {
    expect((await workflows()).map(({ file }) => file)).toEqual(expect.arrayContaining(["ci.yml", "range.yml"]));
  });

  it("start from least privilege: read-only, declared at the top", async () => {
    for (const { file, workflow } of await workflows()) {
      expect(workflow.permissions, file).toEqual({ contents: "read" });
    }
  });

  it("give every job a timeout, so a hung worker cannot hold a runner for six hours", async () => {
    for (const { file, workflow } of await workflows()) {
      for (const [name, job] of Object.entries(workflow.jobs)) {
        expect(job["timeout-minutes"], `${file} / ${name}`).toBeGreaterThan(0);
      }
    }
  });

  it("only use actions that name a version", async () => {
    for (const { file, workflow } of await workflows()) {
      for (const job of Object.values(workflow.jobs)) {
        for (const step of job.steps) {
          if (step.uses === undefined) continue;
          expect(step.uses, `${file}: ${step.uses}`).toMatch(/^[\w.-]+\/[\w.-]+@(v\d+(\.\d+)*|[0-9a-f]{40})$/);
        }
      }
    }
  });

  it("only run pnpm scripts that exist", async () => {
    const { scripts } = await rootManifest();
    for (const { file, workflow } of await workflows()) {
      for (const job of Object.values(workflow.jobs)) {
        for (const step of job.steps) {
          for (const line of (step.run ?? "").split("\n")) {
            const command = /^\s*pnpm\s+(\S+)/.exec(line)?.[1];
            if (command === undefined || PNPM_BUILTINS.has(command)) continue;
            expect(Object.keys(scripts), `${file}: pnpm ${command}`).toContain(command);
          }
        }
      }
    }
  });

  it("install from the lockfile, so CI tests the dependencies that were reviewed", async () => {
    for (const { file, workflow } of await workflows()) {
      for (const job of Object.values(workflow.jobs)) {
        const installs = job.steps.flatMap((step) => (step.run ?? "").split("\n")).filter((line) => /^\s*pnpm\s+install\b/.test(line));
        expect(installs.length, file).toBeGreaterThan(0);
        for (const line of installs) expect(line, file).toContain("--frozen-lockfile");
      }
    }
  });

  it("run typecheck, lint and tests on Linux and Windows, on versions the project supports", async () => {
    const { workflow } = (await workflows()).find(({ file }) => file === "ci.yml") ?? {};
    const job = workflow?.jobs.check;
    expect(job?.strategy?.matrix?.os).toEqual(expect.arrayContaining(["ubuntu-latest", "windows-latest"]));

    const minimum = Number(/(\d+)/.exec((await rootManifest()).engines.node)?.[1]);
    const versions = (job?.strategy?.matrix?.node ?? []).map((version) => Number(String(version).split(".")[0]));
    expect(versions.length).toBeGreaterThan(0);
    for (const major of versions) expect(major).toBeGreaterThanOrEqual(minimum);

    const commands = (job?.steps ?? []).map((step) => step.run).filter((run): run is string => run !== undefined);
    expect(commands).toEqual(expect.arrayContaining(["pnpm typecheck", "pnpm lint", "pnpm test"]));
  });

  it("gate on the range for every change, and strictly for a release", async () => {
    const { workflow } = (await workflows()).find(({ file }) => file === "range.yml") ?? {};
    const steps = workflow?.jobs.gate?.steps ?? [];
    const gate = steps.find((step) => step.run === "pnpm range:gate");
    const strict = steps.find((step) => step.run === "pnpm range:gate --strict");
    expect(gate?.if).toBe("github.event_name != 'release'");
    expect(strict?.if).toBe("github.event_name == 'release'");
    expect(Object.keys(workflow?.on ?? {})).toEqual(expect.arrayContaining(["push", "pull_request", "release"]));
  });
});

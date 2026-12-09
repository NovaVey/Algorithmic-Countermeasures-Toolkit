import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";
import { describe, expect, it } from "vitest";

/**
 * Dependabot cannot be run from a developer's machine, so these checks catch what
 * can be seen without running it. One mistake was seen for real: asked to update
 * from a member directory of a pnpm workspace, Dependabot refuses with "Updating
 * workspaces from inside a workspace subdirectory is not supported".
 */

const ROOT = fileURLToPath(new URL("../..", import.meta.url));

// How long a release must have been public before Dependabot proposes it. The most it accepts is 90 days
// (its published schema). The least this repository will accept is a week: see docs/adr/0007-zod-4.md.
const COOLDOWN_MIN_DAYS = 7;
const COOLDOWN_MAX_DAYS = 90;

interface Update {
  "package-ecosystem": string;
  directory?: string;
  directories?: string[];
  schedule?: { interval?: string };
  cooldown?: { "default-days"?: number };
}
interface Config {
  version: number;
  updates: Update[];
}

async function config(): Promise<Config> {
  return parse(await readFile(join(ROOT, ".github", "dependabot.yml"), "utf8")) as Config;
}

const directoriesOf = (update: Update): string[] => update.directories ?? (update.directory === undefined ? [] : [update.directory]);
const entriesFor = (updates: Update[], ecosystem: string): Update[] => updates.filter((update) => update["package-ecosystem"] === ecosystem);

describe("dependabot.yml", () => {
  it("uses the version 2 format and gives every entry a schedule", async () => {
    const { version, updates } = await config();
    expect(version).toBe(2);
    expect(updates.length).toBeGreaterThan(0);
    for (const update of updates) {
      expect(update.schedule?.interval, update["package-ecosystem"]).toMatch(/^(daily|weekly|monthly|quarterly|semiannually|yearly|cron)$/);
    }
  });

  it("makes every entry wait before it proposes a release that was only just published", async () => {
    for (const update of (await config()).updates) {
      const days = update.cooldown?.["default-days"];
      const label = `${update["package-ecosystem"]} cooldown.default-days`;
      expect(typeof days, label).toBe("number");
      expect(Number.isInteger(days), label).toBe(true);
      expect(days as number, label).toBeGreaterThanOrEqual(COOLDOWN_MIN_DAYS);
      expect(days as number, label).toBeLessThanOrEqual(COOLDOWN_MAX_DAYS);
    }
  });

  it("updates npm only from a directory that holds the pnpm lockfile and the workspace file", async () => {
    const npm = entriesFor((await config()).updates, "npm");
    expect(npm.length).toBeGreaterThan(0);
    for (const update of npm) {
      const directories = directoriesOf(update);
      expect(directories.length).toBeGreaterThan(0);
      for (const directory of directories) {
        for (const file of ["pnpm-lock.yaml", "pnpm-workspace.yaml"]) {
          expect(existsSync(join(ROOT, directory, file)), `npm entry "${directory}" has no ${file}`).toBe(true);
        }
      }
    }
  });

  it("covers both ecosystems the repository uses: npm packages and GitHub Actions", async () => {
    const { updates } = await config();
    expect(entriesFor(updates, "npm").length).toBeGreaterThan(0);
    // From "/" Dependabot reads .github/workflows.
    expect(entriesFor(updates, "github-actions").flatMap(directoriesOf)).toContain("/");
  });
});

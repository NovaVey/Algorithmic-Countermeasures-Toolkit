import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  MAX_REQUESTS_PER_SCENARIO,
  ScenarioError,
  countRequests,
  expectedModules,
  loadScenarioDir,
  loadScenarioText,
  parseScenario,
} from "../src/scenario";

/** The scenario exactly as the spec writes it. */
const SPEC_SCENARIO = `
id: regex-dos-001
module_target: complexity
technique: algorithmic-complexity/regex-backtracking
setup: { endpoint: /search, config: default }
attack:
  - send: { path: /search, body: { q: "(a+)+$", payload_len: 40 } }
expect:
  caught_by: [complexity]
  min_action: block
  max_latency_ms: 300
`;

const base = {
  id: "s-1",
  module_target: "alpha",
  technique: "cat/tech",
  setup: { endpoint: "/ingest" },
  attack: [{ send: {} }],
  expect: { min_action: "block" },
};

function rejection(raw: unknown): string {
  try {
    parseScenario(raw, "test.yaml");
  } catch (error) {
    expect(error).toBeInstanceOf(ScenarioError);
    return (error as Error).message;
  }
  throw new Error("expected the scenario to be rejected");
}

describe("parseScenario", () => {
  it("accepts the spec's scenario unchanged and fills in the defaults", () => {
    const scenario = loadScenarioText(SPEC_SCENARIO, "regex-dos-001.yaml");
    expect(scenario.kind).toBe("attack");
    if (scenario.kind !== "attack") return;
    expect(scenario.taxonomy).toEqual([]);
    expect(scenario.asserts_known_gap).toBe(false);
    expect(scenario.setup).toEqual({ endpoint: "/search", config: "default" });
    expect(scenario.attack[0]?.send?.from).toBe("203.0.113.7");
    expect(scenario.attack[0]?.send?.repeat).toBe(1);
    expect(scenario.attack[0]?.send?.every_ms).toBe(0);
    expect(expectedModules(scenario)).toEqual(["complexity"]);
  });

  it("expects the target module to stop the attack unless caught_by says otherwise", () => {
    const scenario = parseScenario(base);
    if (scenario.kind !== "attack") throw new Error("attack expected");
    expect(expectedModules(scenario)).toEqual(["alpha"]);
    const both = parseScenario({ ...base, expect: { min_action: "throttle", caught_by: ["alpha", "beta"] } });
    if (both.kind !== "attack") throw new Error("attack expected");
    expect(expectedModules(both)).toEqual(["alpha", "beta"]);
  });

  it("parses benign scenarios, defaulting max_action to allow", () => {
    const scenario = parseScenario({ kind: "benign", id: "b-1", module_target: "alpha", technique: "cat/tech", setup: { endpoint: "/ingest" }, traffic: [{ send: {} }] });
    expect(scenario.kind).toBe("benign");
    if (scenario.kind === "benign") expect(scenario.expect.max_action).toBe("allow");
  });

  it("rejects unknown keys anywhere, so a typo cannot loosen a scenario", () => {
    expect(rejection({ ...base, expect: { min_action: "block", max_latency: 5 } })).toContain("max_latency");
    expect(rejection({ ...base, extra: 1 })).toContain("extra");
    expect(rejection({ ...base, attack: [{ send: { bogus: 1 } }] })).toContain("bogus");
    expect(rejection({ ...base, setup: { endpoint: "/ingest", cfg: "x" } })).toContain("cfg");
  });

  it("requires an action that actually restricts something", () => {
    expect(rejection({ ...base, expect: { min_action: "allow" } })).toContain("min_action");
    expect(rejection({ ...base, expect: {} })).toContain("min_action");
  });

  it("keeps attack and benign expectations apart", () => {
    const benign = { kind: "benign", id: "b-1", module_target: "alpha", technique: "cat/tech", setup: { endpoint: "/ingest" }, traffic: [{ send: {} }] };
    expect(rejection({ ...benign, expect: { caught_by: ["alpha"] } })).toContain("caught_by");
    expect(rejection({ ...benign, asserts_known_gap: true })).toContain("asserts_known_gap");
    expect(rejection({ ...benign, attack: [{ send: {} }] })).toContain("attack");
    expect(rejection({ ...base, kind: "weird" })).toMatch(/kind|discriminator/i);
  });

  it("allows at most one way to give a body", () => {
    expect(rejection({ ...base, attack: [{ send: { body: {}, raw_body: "{}" } }] })).toContain("at most one");
    expect(rejection({ ...base, attack: [{ send: { raw_body: "{}", body_gen: { kind: "nested_array", depth: 2 } } }] })).toContain("at most one");
    expect(() => parseScenario({ ...base, attack: [{ send: { body_gen: { kind: "nested_array", depth: 2 } } }] })).not.toThrow();
  });

  it("only allows endpoints the target models, and says which exist", () => {
    const message = rejection({ ...base, setup: { endpoint: "/admin" } });
    expect(message).toContain('unknown endpoint "/admin"');
    expect(message).toContain("/search");
    expect(rejection({ ...base, attack: [{ send: { path: "/nope" } }] })).toContain('unknown endpoint "/nope"');
  });

  it("wants category/technique slugs and tidy ids", () => {
    expect(rejection({ ...base, technique: "regex" })).toContain("category/technique");
    expect(rejection({ ...base, technique: "Cat/Tech" })).toContain("category/technique");
    expect(rejection({ ...base, id: "Has Space" })).toContain("id");
    expect(rejection({ ...base, module_target: "Complexity" })).toContain("module_target");
  });

  it("needs exactly one of send and wait_ms per step", () => {
    expect(rejection({ ...base, attack: [{}] })).toContain("exactly one");
    expect(rejection({ ...base, attack: [{ send: {}, wait_ms: 5 }] })).toContain("exactly one");
    expect(rejection({ ...base, attack: [{ wait_ms: 0 }] })).toContain("wait_ms");
    expect(() => parseScenario({ ...base, attack: [{ send: {} }, { wait_ms: 1000 }] })).not.toThrow();
  });

  it("caps the number of requests, per step and in total", () => {
    expect(rejection({ ...base, attack: [{ send: { repeat: MAX_REQUESTS_PER_SCENARIO + 1 } }] })).toContain("repeat");
    const half = { send: { repeat: MAX_REQUESTS_PER_SCENARIO / 2 + 1 } };
    expect(rejection({ ...base, attack: [half, half] })).toContain(`limit ${MAX_REQUESTS_PER_SCENARIO}`);
    const scenario = parseScenario({ ...base, attack: [{ send: { repeat: 5 } }, { wait_ms: 10 }, { send: { repeat: 7 } }] });
    expect(countRequests(scenario)).toBe(12);
  });

  it("rejects a generated body over the size cap", () => {
    const message = rejection({ ...base, attack: [{ send: { body_gen: { kind: "repeat", text: "xxxx", times: 20_000_000 } } }] });
    expect(message).toContain("body_gen");
  });

  it("reports every problem at once, with a path", () => {
    const message = rejection({ ...base, technique: "bad", expect: { min_action: "nope" } });
    expect(message).toContain("test.yaml: invalid scenario");
    expect(message).toContain("technique");
    expect(message).toContain("expect.min_action");
  });
});

describe("loadScenarioText", () => {
  it("reports broken YAML with the file name", () => {
    expect(() => loadScenarioText("id: [unclosed", "bad.yaml")).toThrow(/bad\.yaml: invalid YAML/);
  });

  it("rejects duplicate keys instead of silently taking the last one", () => {
    expect(() => loadScenarioText("id: a\nid: b\n", "dup.yaml")).toThrow(ScenarioError);
  });

  it("rejects a document that is not a mapping", () => {
    expect(() => loadScenarioText("- just\n- a list\n", "list.yaml")).toThrow(ScenarioError);
    expect(() => loadScenarioText("", "empty.yaml")).toThrow(ScenarioError);
  });
});

describe("loadScenarioDir", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "range-scenarios-"));
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  const yaml = (id: string): string =>
    `id: ${id}\nmodule_target: alpha\ntechnique: cat/tech\nsetup: { endpoint: /ingest }\nattack: [{ send: {} }]\nexpect: { min_action: block }\n`;

  it("loads yaml files in name order and ignores everything else", async () => {
    await writeFile(join(dir, "b.yaml"), yaml("s-b"));
    await writeFile(join(dir, "a.yml"), yaml("s-a"));
    await writeFile(join(dir, "notes.md"), "not a scenario");
    const scenarios = await loadScenarioDir(dir);
    expect(scenarios.map((s) => s.id)).toEqual(["s-a", "s-b"]);
  });

  it("rejects an id used twice, naming both files", async () => {
    await writeFile(join(dir, "one.yaml"), yaml("same"));
    await writeFile(join(dir, "two.yaml"), yaml("same"));
    await expect(loadScenarioDir(dir)).rejects.toThrow(/two\.yaml.*"same".*one\.yaml/s);
  });

  it("returns nothing for an empty directory", async () => {
    expect(await loadScenarioDir(dir)).toEqual([]);
  });
});

describe("proof of work in a send", () => {
  const withPow = (pow: unknown): Record<string, unknown> => ({ ...base, attack: [{ send: { pow } }] });
  const powOf = (raw: unknown): unknown => {
    const scenario = parseScenario(raw);
    if (scenario.kind !== "attack") throw new Error("attack expected");
    return scenario.attack[0]?.send?.pow;
  };

  it.each(["solve", "forge", "replay"])("accepts the mode %s", (mode) => {
    expect(powOf(withPow(mode))).toBe(mode);
  });

  it("accepts a literal challenge and nonce, to be sent exactly as written", () => {
    expect(powOf(withPow({ challenge: "not-a-challenge", nonce: "42" }))).toEqual({ challenge: "not-a-challenge", nonce: "42" });
  });

  it("sends no proof unless the scenario says so", () => {
    expect(powOf({ ...base, attack: [{ send: {} }] })).toBeUndefined();
  });

  it("rejects a mode it does not know", () => {
    expect(rejection(withPow("steal"))).toContain("pow");
  });

  it("rejects a literal that is missing a field, has an extra one, or is not text", () => {
    expect(rejection(withPow({ challenge: "c" }))).toContain("nonce");
    expect(rejection(withPow({ nonce: "n" }))).toContain("challenge");
    expect(rejection(withPow({ challenge: "c", nonce: "n", extra: 1 }))).toContain("extra");
    expect(rejection(withPow({ challenge: 5, nonce: "n" }))).toContain("pow");
  });

  it("rejects a literal too long to be a scenario's business", () => {
    expect(rejection(withPow({ challenge: "c".repeat(5_000), nonce: "n" }))).toContain("pow");
    expect(rejection(withPow({ challenge: "c", nonce: "n".repeat(5_000) }))).toContain("pow");
  });
});

import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { loadPolicyFile, type Policy } from "@novavey/cm-core";
import { abuseCtx, defaultWiring } from "../src/modules";
import { runScenario, type ScenarioRun } from "../src/runner";
import { loadScenarioDir, parseScenario, type Scenario } from "../src/scenario";
import { disposeAll, type RangeModule, type RangeRequest } from "../src/target";

const SCENARIOS = fileURLToPath(new URL("../scenarios", import.meta.url));
const POLICY_FILE = fileURLToPath(new URL("../../policy.yaml", import.meta.url));

/** The shipped policy and the shipped modules, as the gate runs them. */
async function runShipped(scenario: Scenario): Promise<ScenarioRun> {
  const policy: Policy = await loadPolicyFile(POLICY_FILE);
  return runScenario(scenario, { policy, wiring: defaultWiring });
}

async function shipped(id: string): Promise<Scenario> {
  const scenario = (await loadScenarioDir(SCENARIOS)).find((candidate) => candidate.id === id);
  if (!scenario) throw new Error(`no shipped scenario ${id}`);
  return scenario;
}

function traffic(...sends: Array<Record<string, unknown>>): Scenario {
  return parseScenario({
    kind: "benign",
    id: "t-abuse",
    module_target: "abuse",
    technique: "rate-abuse/test",
    setup: { endpoint: "/ingest" },
    traffic: sends.map((send) => ({ send })),
  });
}

const actions = (run: ScenarioRun): string[] => run.steps.map((step) => step.action);

describe("the abuse module in the range", () => {
  it("is wired alongside the other modules", () => {
    const modules = defaultWiring("default");
    try {
      expect(modules.map((module) => module.registration.module.name).sort()).toEqual(["abuse", "agent", "complexity"]);
    } finally {
      void disposeAll(modules);
    }
  });

  it("tells the module who the client is, and what proof it sent, and nothing it did not have", () => {
    const request: RangeRequest = {
      at: new Date(Date.UTC(2026, 0, 1, 0, 0, 5)),
      from: "198.51.100.4",
      path: "/ingest",
      rawBody: "",
      declaredLength: 0,
      work: { regexes: [] },
      abort: new AbortController(),
    };
    expect(abuseCtx(request)).toEqual({ now: Date.UTC(2026, 0, 1, 0, 0, 5), ip: "198.51.100.4" });
    expect(abuseCtx({ ...request, session: "s", principal: "p", pow: { challenge: "c", nonce: "n" } })).toEqual({
      now: Date.UTC(2026, 0, 1, 0, 0, 5),
      ip: "198.51.100.4",
      session: "s",
      principal: "p",
      pow: { challenge: "c", nonce: "n" },
    });
  });
});

describe("the client's side of a proof-of-work exchange", () => {
  async function withAbuse<T>(use: (abuse: RangeModule) => Promise<T> | T): Promise<T> {
    const modules = defaultWiring("default");
    try {
      const abuse = modules.find((module) => module.registration.module.name === "abuse");
      if (!abuse) throw new Error("abuse is not wired");
      return await use(abuse);
    } finally {
      await disposeAll(modules);
    }
  }
  const at = new Date(Date.UTC(2026, 0, 1));
  const inspect = (abuse: RangeModule, from: string, proof: { challenge: unknown; nonce: unknown } | undefined) =>
    abuse.registration.module.inspect({ now: at.getTime(), ip: from, ...(proof ? { pow: proof } : {}) });

  it("solves a challenge the module accepts", async () => {
    await withAbuse(async (abuse) => {
      const proof = abuse.prove?.({ from: "192.0.2.1", at, mode: "solve" });
      expect(proof).toBeDefined();
      expect(await inspect(abuse, "192.0.2.1", proof)).toEqual([]);
    });
  });

  it("forges a challenge the module recognises as forged", async () => {
    await withAbuse(async (abuse) => {
      const proof = abuse.prove?.({ from: "192.0.2.1", at, mode: "forge" });
      const signals = await inspect(abuse, "192.0.2.1", proof);
      expect(signals.map((signal) => signal.kind)).toEqual(["pow_failed"]);
      expect(signals[0]?.evidence).toEqual({ reason: "bad_mac" });
    });
  });

  it("replays the last proof it solved for this client, and has nothing to replay for one it never solved for", async () => {
    await withAbuse((abuse) => {
      expect(abuse.prove?.({ from: "192.0.2.1", at, mode: "replay" })).toBeUndefined();
      const solved = abuse.prove?.({ from: "192.0.2.1", at, mode: "solve" });
      expect(abuse.prove?.({ from: "192.0.2.1", at, mode: "replay" })).toEqual(solved);
      expect(abuse.prove?.({ from: "192.0.2.2", at, mode: "replay" })).toBeUndefined();
    });
  });

  it("is turned away when it asks for too many challenges, as a real client would be", async () => {
    await withAbuse((abuse) => {
      const answers = Array.from({ length: 7 }, () => abuse.prove?.({ from: "192.0.2.1", at, mode: "solve" }));
      expect(answers.filter((answer) => answer !== undefined)).toHaveLength(5);
      expect(answers.slice(5)).toEqual([undefined, undefined]);
    });
  });
});

describe("the exchange, end to end under the shipped policy", () => {
  it("serves a client that was challenged for a flood, once it has solved the proof", async () => {
    const run = await runShipped(await shipped("pow-benign-001"));
    expect(run.steps).toHaveLength(321);
    const flood = run.steps.slice(0, 300);
    expect(flood.some((step) => step.action === "challenge")).toBe(true);
    expect(flood.every((step) => step.action !== "block")).toBe(true);
    // The request that carries the proof, and the ones after it, are served: no signal, no restriction.
    for (const step of run.steps.slice(300)) {
      expect(step.signals, `request ${step.n}`).toEqual([]);
      expect(step.action).toBe("allow");
    }
  });

  it("keeps challenging a client that was challenged and does not answer, but never blocks it for that", async () => {
    // 300 requests in a second and a half draw the challenge; the last ten are sent while it stands unanswered.
    const run = await runShipped(traffic({ from: "192.0.2.5", repeat: 310, every_ms: 5 }));
    const last = run.steps.slice(-10);
    expect(last.map((step) => step.action)).toEqual(Array.from({ length: 10 }, () => "challenge"));
    expect(actions(run)).not.toContain("block");
    // And the reason is on the record: it owes a proof.
    expect(last.every((step) => step.signals.some((signal) => signal.kind === "pow_required"))).toBe(true);
  });

  it("blocks a forged proof and serves an honest one", async () => {
    const run = await runShipped(traffic({ from: "192.0.2.6", pow: "solve" }, { from: "192.0.2.7", pow: "forge" }, { from: "192.0.2.8", pow: { challenge: "made-up", nonce: "1" } }));
    expect(actions(run)).toEqual(["allow", "block", "block"]);
    expect(run.steps[1]?.signals.map((signal) => signal.kind)).toEqual(["pow_failed"]);
  });

  it("does not punish a client for sending a proof twice", async () => {
    const run = await runShipped(traffic({ from: "192.0.2.9", pow: "solve" }, { from: "192.0.2.9", pow: "replay", repeat: 3 }));
    expect(actions(run)).toEqual(["allow", "allow", "allow", "allow"]);
  });

  it("does not let a flood from one address spoil another client's service", async () => {
    const run = await runShipped(traffic({ from: "203.0.113.200", repeat: 300, every_ms: 5 }, { from: "192.0.2.10", repeat: 5 }));
    expect(actions(run).slice(-5)).toEqual(["allow", "allow", "allow", "allow", "allow"]);
  });

  it("gives the same answers every time it is run, down to the kinds of signal", async () => {
    const scenario = await shipped("pow-benign-001");
    const summarise = (run: ScenarioRun): string[] => run.steps.map((step) => `${step.action}:${step.signals.map((signal) => signal.kind).sort().join(",")}`);
    expect(summarise(await runShipped(scenario))).toEqual(summarise(await runShipped(scenario)));
  });
});

import { describe, expect, it } from "vitest";
import { parsePolicy } from "@novavey/cm-core";
import { gradeScenario, type AttackResult, type BenignResult, type ScenarioResult } from "../src/grade";
import { runScenario, type ScenarioRun } from "../src/runner";
import type { AttackScenario } from "../src/scenario";
import type { RangeModule } from "../src/target";
import { POLICY, attackScenario, benignScenario, signalFor, stub, triggeredBy, wiringOf } from "./helpers";
import type { Policy } from "@novavey/cm-core";
import type { Scenario } from "../src/scenario";

const run = (scenario: Scenario, build: () => RangeModule[], policy: Policy = POLICY): Promise<ScenarioRun> =>
  runScenario(scenario, { policy, wiring: wiringOf(build) });

const grade = async (scenario: Scenario, build: () => RangeModule[], policy: Policy = POLICY): Promise<ScenarioResult> =>
  gradeScenario(await run(scenario, build, policy));

function attack(result: ScenarioResult): AttackResult {
  if (result.kind !== "attack") throw new Error("expected an attack result");
  return result;
}
function benign(result: ScenarioResult): BenignResult {
  if (result.kind !== "benign") throw new Error("expected a benign result");
  return result;
}

describe("grading an attack", () => {
  it("caught: the module's own signals reach the required action", async () => {
    const result = attack(await grade(attackScenario(), () => [stub(triggeredBy("alpha"))]));
    expect(result.pass).toBe(true);
    expect(result.cells).toMatchObject([{ module: "alpha", outcome: "caught", firstCatch: 1 }]);
    expect(result.strongest).toBe("block");
    expect(result.modules).toEqual(["alpha"]);
  });

  it("partial: it signalled, but its own action was weaker than required", async () => {
    const weak = () => [stub(triggeredBy("alpha", "medium", 0.6))]; // alpha-throttle, not alpha-block
    const result = attack(await grade(attackScenario(), weak));
    expect(result.pass).toBe(false);
    expect(result.cells[0]?.outcome).toBe("partial");
    expect(result.cells[0]?.note).toContain("throttle");
    expect(result.cells[0]?.note).toContain("block");

    const enough = attack(await grade(attackScenario({ expect: { min_action: "throttle" } }), weak));
    expect(enough.cells[0]?.outcome).toBe("caught");
  });

  it("missed: the module stayed silent", async () => {
    const result = attack(await grade(attackScenario(), () => [stub({ name: "alpha" })]));
    expect(result.cells[0]).toMatchObject({ outcome: "missed", note: "no signal" });
  });

  it("missed: the module is not wired in at all", async () => {
    const result = attack(await grade(attackScenario(), () => []));
    expect(result.cells[0]).toMatchObject({ outcome: "missed", note: "module not registered" });
    expect(result.modules).toEqual([]);
  });

  it("missed: the module was never run for these requests", async () => {
    const result = attack(await grade(attackScenario(), () => [stub({ ...triggeredBy("alpha"), accepts: () => false })]));
    expect(result.cells[0]).toMatchObject({ outcome: "missed" });
    expect(result.cells[0]?.note).toContain("never ran");
  });

  it("attributes a block to the module that caused it, not to whoever else blocked", async () => {
    // beta blocks on its own; alpha, who this scenario is about, sees nothing.
    const result = attack(await grade(attackScenario(), () => [stub({ name: "alpha" }), stub(triggeredBy("beta"))]));
    expect(result.strongest).toBe("block");
    expect(result.cells[0]).toMatchObject({ module: "alpha", outcome: "missed" });
    expect(result.pass).toBe(false);
  });

  it("grades each module on its own signals when several must stop the attack", async () => {
    const scenario = attackScenario({ expect: { min_action: "block", caught_by: ["alpha", "beta"] } });
    const result = attack(await grade(scenario, () => [stub(triggeredBy("alpha", "medium", 0.6)), stub(triggeredBy("beta"))]));
    expect(result.cells.map((cell) => [cell.module, cell.outcome])).toEqual([
      ["alpha", "partial"],
      ["beta", "caught"],
    ]);
    expect(result.pass).toBe(false);
    expect(result.strongest).toBe("block");
  });

  it("does not credit a module for a block it merely rode along with", async () => {
    // Everything the weak alpha says is selected by this catch-all rule, but only beta's signal can trip it.
    const catchAll = parsePolicy({
      version: "t.2",
      mode: "enforce",
      combine: "max-weighted",
      weights: {},
      rules: [{ id: "any-strong", when: { score_gte: 0.8 }, then: "block" }],
    });
    const result = attack(await grade(attackScenario(), () => [stub(triggeredBy("alpha", "low", 0.1)), stub(triggeredBy("beta", "low", 0.95))], catchAll));
    expect(result.strongest).toBe("block");
    expect(result.cells[0]).toMatchObject({ module: "alpha", outcome: "partial" });
  });

  it("counts a failing module as a miss even when the policy fails closed on its failure", async () => {
    const failClosed = parsePolicy({
      version: "t.3",
      mode: "enforce",
      combine: "max-weighted",
      weights: {},
      rules: [{ id: "closed", when: { kind: "module_timeout" }, then: "block" }],
    });
    const hang = stub({ name: "alpha", inspect: () => new Promise(() => {}), budgetMs: 10 });
    const result = attack(await grade(attackScenario(), () => [hang], failClosed));
    expect(result.strongest).toBe("block"); // the stack did fail closed ...
    expect(result.cells[0]).toMatchObject({ outcome: "missed" }); // ... but alpha detected nothing
    expect(result.cells[0]?.note).toContain("module_timeout x1");
    expect(result.failures).toEqual([{ module: "alpha", kind: "module_timeout", count: 1 }]);
  });

  it("reports a throwing module as a failure and a miss", async () => {
    const broken = stub({
      name: "alpha",
      inspect: async () => {
        throw new Error("boom");
      },
    });
    const result = attack(await grade(attackScenario(), () => [broken]));
    expect(result.cells[0]?.outcome).toBe("missed");
    expect(result.cells[0]?.note).toContain("module_error x1");
    expect(result.failures).toEqual([{ module: "alpha", kind: "module_error", count: 1 }]);
  });

  it("demotes a catch that came too late to partial", async () => {
    const slow = () => [
      stub({
        name: "alpha",
        inspect: async (request) => {
          await new Promise((resolve) => setTimeout(resolve, 40));
          return [signalFor("alpha", request, { kind: "bad_thing", score: 0.9, severity: "high" })];
        },
      }),
    ];
    const late = attack(await grade(attackScenario({ expect: { min_action: "block", max_latency_ms: 5 } }), slow));
    expect(late.cells[0]).toMatchObject({ outcome: "partial", firstCatch: 1 });
    expect(late.cells[0]?.note).toContain("limit 5 ms");
    expect(late.cells[0]?.latencyMs).toBeGreaterThanOrEqual(30);

    const inTime = attack(await grade(attackScenario({ expect: { min_action: "block", max_latency_ms: 10_000 } }), slow));
    expect(inTime.cells[0]?.outcome).toBe("caught");
  });

  it("runs the policy enforced even when the file says shadow, and keeps a rule's own shadow mode", async () => {
    expect(POLICY.mode).toBe("shadow");
    const run1 = await run(attackScenario(), () => [stub(triggeredBy("alpha"))]);
    expect(run1.steps[0]?.decision).toMatchObject({ action: "block", enforced: true });

    const shadowRule = parsePolicy({
      version: "t.4",
      mode: "shadow",
      combine: "max-weighted",
      weights: {},
      rules: [{ id: "observe", when: { module: "alpha", severity_gte: "high" }, then: "block", mode: "shadow" }],
    });
    const run2 = await run(attackScenario(), () => [stub(triggeredBy("alpha"))], shadowRule);
    expect(run2.steps[0]?.decision).toMatchObject({ action: "block", enforced: false });
    const result = attack(gradeScenario(run2));
    expect(result.strongest).toBe("allow"); // observed, not applied
    expect(result.cells[0]).toMatchObject({ outcome: "partial" });
    expect(result.cells[0]?.note).toContain("allow");
  });

  it("is deterministic: the same scenario grades the same twice", async () => {
    const outcomes = async () =>
      attack(await grade(attackScenario({ attack: [{ send: { body: { x: 2 }, repeat: 3 } }, { send: { body: { x: 1 } } }] }), () => [stub(triggeredBy("alpha"))])).cells.map(
        (cell) => [cell.module, cell.outcome, cell.firstCatch],
      );
    expect(await outcomes()).toEqual(await outcomes());
    expect(await outcomes()).toEqual([["alpha", "caught", 4]]);
  });
});

describe("grading benign traffic", () => {
  it("passes when nothing is restricted", async () => {
    const result = benign(await grade(benignScenario(), () => [stub(triggeredBy("alpha"))]));
    expect(result).toMatchObject({ pass: true, strongest: "allow", offenders: [] });
  });

  it("fails on a false positive, naming the request and the module", async () => {
    const scenario = benignScenario({ traffic: [{ send: { body: { x: 2 } } }, { send: { body: { x: 1 } } }] });
    const result = benign(await grade(scenario, () => [stub(triggeredBy("alpha"))]));
    expect(result.pass).toBe(false);
    expect(result.offenders).toEqual([{ request: 2, action: "block", modules: ["alpha"] }]);
  });

  it("tolerates restriction up to max_action", async () => {
    const scenario = benignScenario({ traffic: [{ send: { body: { x: 1 } } }], expect: { max_action: "block" } });
    expect(benign(await grade(scenario, () => [stub(triggeredBy("alpha"))])).pass).toBe(true);
    const tight = benignScenario({ traffic: [{ send: { body: { x: 1 } } }], expect: { max_action: "throttle" } });
    expect(benign(await grade(tight, () => [stub(triggeredBy("alpha"))])).pass).toBe(false);
  });

  it("fails when a module errors on benign traffic, even though the request went through", async () => {
    const broken = stub({
      name: "alpha",
      inspect: async () => {
        throw new Error("boom");
      },
    });
    const result = benign(await grade(benignScenario(), () => [broken]));
    expect(result.strongest).toBe("allow");
    expect(result.pass).toBe(false);
    expect(result.failures).toEqual([{ module: "alpha", kind: "module_error", count: 1 }]);
  });

  it("lists only the first few offenders", async () => {
    const scenario = benignScenario({ traffic: [{ send: { body: { x: 1 }, repeat: 20 } }] });
    const result = benign(await grade(scenario, () => [stub(triggeredBy("alpha"))]));
    expect(result.offenders).toHaveLength(5);
    expect(result.offenders.map((offender) => offender.request)).toEqual([1, 2, 3, 4, 5]);
  });
});

describe("driving the target", () => {
  it("replays requests on a virtual clock that only the scenario moves", async () => {
    const scenario = attackScenario({
      attack: [{ send: { repeat: 3, every_ms: 1000 } }, { wait_ms: 5000 }, { send: {} }],
    });
    const seen: number[] = [];
    const result = await run(scenario, () => [stub({ name: "alpha", emit: (request) => (seen.push(request.at.getTime()), []) })]);
    expect(result.steps.map((step) => step.atMs)).toEqual([0, 1000, 2000, 8000]);
    expect(seen.map((t) => t - seen[0]!)).toEqual([0, 1000, 2000, 8000]);
    expect(new Date(seen[0]!).toISOString()).toBe("2026-01-01T00:00:00.000Z");
  });

  it("stamps what modules emit with virtual time, so results do not depend on the wall clock", async () => {
    const result = await run(attackScenario({ attack: [{ send: { body: { x: 1 }, repeat: 2, every_ms: 60_000 } }] }), () => [stub(triggeredBy("alpha"))]);
    expect(result.steps.map((step) => step.signals[0]?.ts)).toEqual(["2026-01-01T00:00:00.000Z", "2026-01-01T00:01:00.000Z"]);
    expect(result.steps.map((step) => step.decision.ts)).toEqual(["2026-01-01T00:00:00.000Z", "2026-01-01T00:01:00.000Z"]);
  });

  it("fills {i} in from, session and principal with each repeat's position", async () => {
    const scenario = attackScenario({ attack: [{ send: { from: "198.51.100.{i}", session: "s-{i}", principal: "p-{i}-{i}", repeat: 3 } }] });
    const requests: Array<[string, string | undefined, string | undefined]> = [];
    await run(scenario, () => [stub({ name: "alpha", emit: (request) => (requests.push([request.from, request.session, request.principal]), []) })]);
    expect(requests).toEqual([
      ["198.51.100.0", "s-0", "p-0-0"],
      ["198.51.100.1", "s-1", "p-1-1"],
      ["198.51.100.2", "s-2", "p-2-2"],
    ]);
  });

  it("sends each body in the form the scenario asked for", async () => {
    const scenario = attackScenario({
      attack: [
        { send: { body: { x: 1 } } },
        { send: { raw_body: "{not json" } },
        { send: { body_gen: { kind: "nested_array", depth: 4 } } },
        { send: {} },
        { send: { body: { x: 1 }, declared_length: 3, cpu_ms: 750 } },
      ],
    });
    const seen: Array<{ body: unknown; raw: string; declared: number; cpu: number | undefined }> = [];
    await run(scenario, () => [
      stub({ name: "alpha", emit: (r) => (seen.push({ body: r.body, raw: r.rawBody, declared: r.declaredLength, cpu: r.cpuMs }), []) }),
    ]);
    expect(seen).toEqual([
      { body: { x: 1 }, raw: '{"x":1}', declared: 7, cpu: undefined },
      { body: undefined, raw: "{not json", declared: 9, cpu: undefined },
      { body: undefined, raw: "[[[[]]]]", declared: 8, cpu: undefined },
      { body: undefined, raw: "", declared: 0, cpu: undefined },
      { body: { x: 1 }, raw: '{"x":1}', declared: 3, cpu: 750 }, // the claimed length may lie
    ]);
  });

  it("hands modules the work the endpoint will do", async () => {
    const scenario = attackScenario({ setup: { endpoint: "/search" }, attack: [{ send: { body: { q: "(a+)+$", payload_len: 5 } } }, { send: { path: "/ingest", body: { q: "x" } } }] });
    const work: unknown[] = [];
    await run(scenario, () => [stub({ name: "alpha", emit: (request) => (work.push([request.path, request.work.regexes]), []) })]);
    expect(work).toEqual([
      ["/search", [{ pattern: "(a+)+$", flags: "", input: "aaaaa!" }]],
      ["/ingest", []],
    ]);
  });

  it("runs a block's mitigation, which can abort the request", async () => {
    const scenario = attackScenario({ attack: [{ send: { body: { x: 2 } } }, { send: { body: { x: 1 } } }] });
    const mitigated: number[] = [];
    const result = await run(scenario, () => [
      stub({ ...triggeredBy("alpha"), onMitigate: (request) => (mitigated.push(request.at.getTime()), request.abort.abort()) }),
    ]);
    expect(result.steps.map((step) => step.aborted)).toEqual([false, true]);
    expect(mitigated).toHaveLength(1);
  });

  it("audits every request that produced a signal, in a chain that verifies", async () => {
    const scenario = attackScenario({ attack: [{ send: { body: { x: 1 }, repeat: 2 } }, { send: { body: { x: 2 }, repeat: 3 } }] });
    const result = await run(scenario, () => [stub(triggeredBy("alpha"))]);
    expect(result.auditEvents).toBe(2); // quiet requests leave no events
  });

  it("starts every scenario from fresh module state", async () => {
    let built = 0;
    const wiring = wiringOf(() => (built += 1, [stub(triggeredBy("alpha"))]));
    await runScenario(attackScenario(), { policy: POLICY, wiring });
    await runScenario(attackScenario(), { policy: POLICY, wiring });
    expect(built).toBe(2);
  });
});

describe("starting up", () => {
  it("waits for every module to be ready before the first request", async () => {
    const order: string[] = [];
    const slow = stub({
      name: "alpha",
      onReady: async () => {
        await new Promise((resolve) => setTimeout(resolve, 30));
        order.push("alpha ready");
      },
      inspect: async (request) => {
        order.push("alpha inspect");
        return [signalFor("alpha", request, { kind: "k", score: 0.1, severity: "info" })];
      },
    });
    const quick = stub({ name: "beta", onReady: () => void order.push("beta ready") });
    await run(attackScenario(), () => [slow, quick]);
    expect(order).toEqual(["beta ready", "alpha ready", "alpha inspect"]);
  });

  it("does not count start-up time against the first request", async () => {
    const warm = stub({
      name: "alpha",
      onReady: () => new Promise((resolve) => setTimeout(resolve, 80)),
      emit: () => [],
    });
    const result = await run(attackScenario(), () => [warm]);
    expect(result.steps[0]?.latencyMs).toBeLessThan(40);
  });

  it("fails the scenario, and still disposes everything, when a module cannot start", async () => {
    const disposed: string[] = [];
    const broken = stub({
      name: "alpha",
      onReady: () => {
        throw new Error("workers failed to start");
      },
      onDispose: () => void disposed.push("alpha"),
    });
    const other = stub({ name: "beta", onDispose: () => void disposed.push("beta") });
    await expect(run(attackScenario(), () => [broken, other])).rejects.toThrow(/workers failed to start/);
    expect(disposed.sort()).toEqual(["alpha", "beta"]);
  });
});

describe("cleaning up", () => {
  it("disposes every module once the scenario is over", async () => {
    const disposed: string[] = [];
    await run(attackScenario(), () => [
      stub({ name: "alpha", onDispose: () => void disposed.push("alpha") }),
      stub({ name: "beta", onDispose: () => void disposed.push("beta") }),
    ]);
    expect(disposed.sort()).toEqual(["alpha", "beta"]);
  });

  it("disposes modules even when they cannot be wired together", async () => {
    let disposed = 0;
    const twin = () => stub({ name: "alpha", onDispose: () => void (disposed += 1) });
    await expect(run(attackScenario(), () => [twin(), twin()])).rejects.toThrow(/already registered/);
    expect(disposed).toBe(2);
  });

  it("reports a disposal failure when the scenario itself was fine", async () => {
    const leaky = stub({
      name: "alpha",
      onDispose: () => {
        throw new Error("worker would not die");
      },
    });
    await expect(run(attackScenario(), () => [leaky])).rejects.toThrow(AggregateError);
  });

  it("reports the scenario's own failure ahead of a disposal failure", async () => {
    const scenario = structuredClone(attackScenario()) as AttackScenario;
    const send = scenario.attack[0]?.send;
    if (!send) throw new Error("fixture has no send");
    // Bypass validation to make the runner itself fail partway through.
    send.body_gen = { kind: "repeat", text: "x", times: 50_000_000, prefix: "", suffix: "" };
    delete (send as { body?: unknown }).body;

    let disposed = 0;
    const leaky = stub({
      name: "alpha",
      onDispose: () => {
        disposed += 1;
        throw new Error("worker would not die");
      },
    });
    await expect(run(scenario, () => [leaky])).rejects.toThrow(RangeError);
    expect(disposed).toBe(1);
  });
});

describe("proof of work", () => {
  const proof = { challenge: "the-challenge", nonce: "the-nonce" };

  /** A module that records the proof each request carries, and can play the client of a proof-of-work exchange. */
  function player(name: string, answer: (n: number) => typeof proof | undefined = () => proof): { module: RangeModule; asked: Array<{ from: string; at: number; mode: string }>; carried: unknown[] } {
    const asked: Array<{ from: string; at: number; mode: string }> = [];
    const carried: unknown[] = [];
    const base = stub({ name, emit: (request) => (carried.push(request.pow), []) });
    const module: RangeModule = {
      ...base,
      prove: ({ from, at, mode }) => {
        asked.push({ from, at: at.getTime(), mode });
        return answer(asked.length);
      },
    };
    return { module, asked, carried };
  }

  it("sends a literal proof exactly as written, and none when the scenario gives none", async () => {
    const scenario = attackScenario({ attack: [{ send: { pow: { challenge: "c", nonce: "n" } } }, { send: {} }] });
    const seen: unknown[] = [];
    await run(scenario, () => [stub({ name: "alpha", emit: (request) => (seen.push(request.pow), []) })]);
    expect(seen).toEqual([{ challenge: "c", nonce: "n" }, undefined]);
  });

  it("asks a module that can play the client, as the sending client and at the request's own time", async () => {
    const scenario = attackScenario({ attack: [{ send: { from: "198.51.100.{i}", pow: "solve", repeat: 2, every_ms: 1000 } }, { send: { from: "203.0.113.9", pow: "forge" } }] });
    const alpha = player("alpha");
    await run(scenario, () => [alpha.module]);
    expect(alpha.asked).toEqual([
      { from: "198.51.100.0", at: Date.UTC(2026, 0, 1), mode: "solve" },
      { from: "198.51.100.1", at: Date.UTC(2026, 0, 1) + 1000, mode: "solve" },
      { from: "203.0.113.9", at: Date.UTC(2026, 0, 1) + 2000, mode: "forge" },
    ]);
    expect(alpha.carried).toEqual([proof, proof, proof]);
  });

  it("sends the request without a proof when the module has nothing to present", async () => {
    // Its challenge endpoint refused: the client has nothing to show, and says nothing.
    const alpha = player("alpha", (n) => (n === 1 ? undefined : proof));
    await run(attackScenario({ attack: [{ send: { pow: "solve", repeat: 2 } }] }), () => [alpha.module]);
    expect(alpha.carried).toEqual([undefined, proof]);
  });

  it("takes the proof from the first module that has one", async () => {
    const silent = player("alpha", () => undefined);
    const helpful = player("beta");
    await run(attackScenario({ attack: [{ send: { pow: "solve" } }] }), () => [silent.module, helpful.module]);
    expect(silent.asked).toHaveLength(1);
    expect(helpful.asked).toHaveLength(1);
    expect(helpful.carried).toEqual([proof]);
  });

  it("refuses a scenario that asks for a mode when no module can play the client, instead of quietly sending nothing", async () => {
    const scenario = attackScenario({ attack: [{ send: { pow: "solve" } }] });
    await expect(run(scenario, () => [stub({ name: "alpha" })])).rejects.toThrow(/proof-of-work/);
    // A literal needs no one to play the client.
    await expect(run(attackScenario({ attack: [{ send: { pow: { challenge: "c", nonce: "n" } } }] }), () => [stub({ name: "alpha" })])).resolves.toBeDefined();
  });
});

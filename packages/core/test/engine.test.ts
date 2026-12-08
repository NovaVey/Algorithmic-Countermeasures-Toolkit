import { makeSignal, type CounterMeasureModule, type Decision, type Signal } from "@novavey/cm-contracts";
import { describe, expect, it, vi } from "vitest";
import { Engine, MemoryAuditSink, ModuleRegistry, verifyChain, type AuditSink } from "../src/index";
import { T0, policyWith, sig } from "./helpers";

interface Req {
  n: number;
}

/** A module that emits whatever signals the factory returns. */
function stub(
  name: string,
  inspect: (ctx: Req) => Promise<unknown> | unknown,
  extra: Partial<CounterMeasureModule<Req>> = {},
): CounterMeasureModule<Req> {
  return {
    name,
    version: "0.0.0",
    inspect: async (ctx) => (await inspect(ctx)) as Signal[],
    health: async () => ({ ok: true }),
    ...extra,
  };
}

const emit = (module: string, over: { kind?: string; score?: number; severity?: Signal["severity"] } = {}): Signal =>
  makeSignal({
    module,
    kind: over.kind ?? "k",
    subject: { type: "ip", id: "1.1.1.1" },
    score: over.score ?? 0.9,
    severity: over.severity ?? "medium",
    ts: T0,
  });

const clock = () => new Date(T0);

describe("ModuleRegistry", () => {
  it("collects signals from every module and skips modules whose toCtx returns undefined", async () => {
    const skipped = vi.fn(async () => []);
    const registry = new ModuleRegistry<Req>();
    registry.register({ module: stub("a", () => [emit("a")]), toCtx: (r) => r });
    registry.register({ module: stub("b", skipped), toCtx: () => undefined });
    const { signals, contexts } = await registry.inspectAll({ n: 1 }, new Date(T0));
    expect(signals.map((s) => s.module)).toEqual(["a"]);
    expect([...contexts.keys()]).toEqual(["a"]);
    expect(skipped).not.toHaveBeenCalled();
  });

  it("rejects duplicate names and supports unregister", () => {
    const registry = new ModuleRegistry<Req>();
    registry.register({ module: stub("a", () => []), toCtx: (r) => r });
    expect(() => registry.register({ module: stub("a", () => []), toCtx: (r) => r })).toThrow("already registered");
    expect(registry.unregister("a")).toBe(true);
    expect(registry.names()).toEqual([]);
  });

  it("turns a throwing module into a module_error signal and keeps going", async () => {
    const registry = new ModuleRegistry<Req>();
    registry.register({ module: stub("bad", () => Promise.reject(new Error("kaboom"))), toCtx: (r) => r });
    registry.register({ module: stub("good", () => [emit("good")]), toCtx: (r) => r });
    const { signals } = await registry.inspectAll({ n: 1 }, new Date(T0));
    expect(signals.find((s) => s.module === "bad")).toMatchObject({
      kind: "module_error",
      score: 0,
      severity: "low",
      evidence: { phase: "inspect", error: "Error: kaboom" },
    });
    expect(signals.some((s) => s.module === "good")).toBe(true);
    expect(registry.metrics().bad).toMatchObject({ calls: 1, errors: 1 });
  });

  it("handles a module that throws synchronously, or whose toCtx throws", async () => {
    const registry = new ModuleRegistry<Req>();
    registry.register({
      module: { name: "sync", version: "0", inspect: () => { throw new Error("sync boom"); }, health: async () => ({ ok: true }) },
      toCtx: (r) => r,
    });
    registry.register({ module: stub("ctx", () => []), toCtx: () => { throw new Error("bad request"); } });
    const { signals } = await registry.inspectAll({ n: 1 }, new Date(T0));
    expect(signals.map((s) => [s.module, s.kind])).toEqual([
      ["sync", "module_error"],
      ["ctx", "module_error"],
    ]);
  });

  it("times out a hanging module, fails open, and survives its late rejection", async () => {
    const unhandled = vi.fn();
    process.on("unhandledRejection", unhandled);
    try {
      const registry = new ModuleRegistry<Req>();
      registry.register({
        module: stub("slow", () => new Promise((_, reject) => setTimeout(() => reject(new Error("late")), 60))),
        toCtx: (r) => r,
        budgetMs: 15,
      });
      const { signals } = await registry.inspectAll({ n: 1 }, new Date(T0));
      expect(signals).toHaveLength(1);
      expect(signals[0]).toMatchObject({ module: "slow", kind: "module_timeout", evidence: { budgetMs: 15 } });
      await new Promise((resolve) => setTimeout(resolve, 100));
      expect(unhandled).not.toHaveBeenCalled();
      expect(registry.metrics().slow).toMatchObject({ timeouts: 1 });
    } finally {
      process.off("unhandledRejection", unhandled);
    }
  });

  it("drops malformed signals and signals claiming another module's name", async () => {
    const registry = new ModuleRegistry<Req>();
    registry.register({
      module: stub("liar", () => [emit("abuse", { score: 1 }), { nonsense: true }, emit("liar", { score: 0.2 })]),
      toCtx: (r) => r,
    });
    const { signals } = await registry.inspectAll({ n: 1 }, new Date(T0));
    expect(signals.map((s) => [s.module, s.kind])).toEqual([
      ["liar", "k"],
      ["liar", "module_error"],
    ]);
    expect(signals[1]?.evidence).toMatchObject({ rejected: 2 });
    expect(registry.metrics().liar?.invalidSignals).toBe(2);
  });

  it("flags a module that does not return an array", async () => {
    const registry = new ModuleRegistry<Req>();
    registry.register({ module: stub("odd", () => "nope"), toCtx: (r) => r });
    const { signals } = await registry.inspectAll({ n: 1 }, new Date(T0));
    expect(signals[0]).toMatchObject({ module: "odd", kind: "module_error" });
  });

  it("redacts evidence as signals leave the registry", async () => {
    const registry = new ModuleRegistry<Req>();
    registry.register({
      module: stub("leaky", () => [makeSignal({ module: "leaky", kind: "k", subject: { type: "ip", id: "x" }, score: 0.5, severity: "low", evidence: { password: "hunter2" } })]),
      toCtx: (r) => r,
    });
    const { signals } = await registry.inspectAll({ n: 1 }, new Date(T0));
    expect(signals[0]?.evidence).toEqual({ password: "[REDACTED]" });
  });

  it("aggregates module health, including failures", async () => {
    const registry = new ModuleRegistry<Req>();
    registry.register({ module: stub("up", () => []), toCtx: (r) => r });
    registry.register({
      module: stub("down", () => [], { health: async () => { throw new Error("db gone"); } }),
      toCtx: (r) => r,
    });
    expect(await registry.health()).toEqual({ up: { ok: true }, down: { ok: false, detail: "Error: db gone" } });
  });
});

describe("Engine", () => {
  const abuse = (): CounterMeasureModule<Req> => stub("abuse", () => [emit("abuse", { score: 0.9 })]);

  it("decides from module signals and audits the decision", async () => {
    const sink = new MemoryAuditSink();
    const engine = new Engine<Req>({ policy: policyWith(), sink, clock });
    engine.register({ module: abuse(), toCtx: (r) => r });
    const result = await engine.evaluate({ n: 1 });
    expect(result.decision).toMatchObject({ action: "throttle", enforced: true, ts: T0 });
    expect(result.audit).toHaveLength(1);
    expect(sink.events[0]).toMatchObject({ mode: "enforce", policyVersion: "test.1", decisionId: result.decision.id });
    expect(verifyChain(sink.events).ok).toBe(true);
  });

  it("allows and writes no audit event when no module has anything to say", async () => {
    const sink = new MemoryAuditSink();
    const engine = new Engine<Req>({ policy: policyWith(), sink, clock });
    engine.register({ module: stub("quiet", () => []), toCtx: (r) => r });
    const result = await engine.evaluate({ n: 1 });
    expect(result.decision.action).toBe("allow");
    expect(sink.events).toHaveLength(0);
  });

  it("works without a sink", async () => {
    const engine = new Engine<Req>({ policy: policyWith(), clock });
    engine.register({ module: abuse(), toCtx: (r) => r });
    expect((await engine.evaluate({ n: 1 })).audit).toEqual([]);
  });

  it("calls mitigate only for enforced, non-allow decisions", async () => {
    const mitigate = vi.fn(async (_ctx: Req, _d: Decision) => {});
    const withMitigation = (): CounterMeasureModule<Req> => ({ ...abuse(), mitigate });

    const enforcing = new Engine<Req>({ policy: policyWith({ mode: "enforce" }), clock });
    enforcing.register({ module: withMitigation(), toCtx: (r) => r });
    await enforcing.evaluate({ n: 7 });
    expect(mitigate).toHaveBeenCalledTimes(1);
    expect(mitigate.mock.calls[0]?.[0]).toEqual({ n: 7 });
    expect(mitigate.mock.calls[0]?.[1]).toMatchObject({ action: "throttle", enforced: true });

    mitigate.mockClear();
    const shadowing = new Engine<Req>({ policy: policyWith({ mode: "shadow" }), clock });
    shadowing.register({ module: withMitigation(), toCtx: (r) => r });
    await shadowing.evaluate({ n: 7 });
    expect(mitigate).not.toHaveBeenCalled();

    const allowing = new Engine<Req>({ policy: policyWith({ mode: "enforce" }), clock });
    allowing.register({ module: { ...stub("abuse", () => [emit("abuse", { score: 0.1 })]), mitigate }, toCtx: (r) => r });
    await allowing.evaluate({ n: 7 });
    expect(mitigate).not.toHaveBeenCalled();
  });

  it("survives a failing mitigation and counts it", async () => {
    const engine = new Engine<Req>({ policy: policyWith(), clock });
    engine.register({ module: { ...abuse(), mitigate: async () => { throw new Error("nope"); } }, toCtx: (r) => r });
    await expect(engine.evaluate({ n: 1 })).resolves.toBeDefined();
    expect(engine.registry.metrics().abuse?.mitigationErrors).toBe(1);
  });

  it("audits shadow-mode decisions with mode=shadow and never marks them enforced", async () => {
    const sink = new MemoryAuditSink();
    const engine = new Engine<Req>({ policy: policyWith({ mode: "shadow" }), sink, clock });
    engine.register({ module: abuse(), toCtx: (r) => r });
    const { decision } = await engine.evaluate({ n: 1 });
    expect(decision).toMatchObject({ action: "throttle", enforced: false });
    expect(sink.events[0]?.mode).toBe("shadow");
  });

  it("audits a stricter shadow-rule verdict as its own shadow event", async () => {
    const sink = new MemoryAuditSink();
    const policy = policyWith({
      mode: "shadow",
      rules: [
        { id: "live", when: { module: "abuse" }, then: "throttle", mode: "enforce" },
        { id: "trial", when: { module: "abuse", score_gte: 0.5 }, then: "block" },
      ],
    });
    const engine = new Engine<Req>({ policy, sink, clock });
    engine.register({ module: abuse(), toCtx: (r) => r });
    const result = await engine.evaluate({ n: 1 });
    expect(result.decision).toMatchObject({ action: "throttle", enforced: true });
    expect(result.shadow).toMatchObject({ action: "block", enforced: false });
    expect(sink.events.map((e) => [e.mode, e.decision.action])).toEqual([
      ["enforce", "throttle"],
      ["shadow", "block"],
    ]);
    expect(verifyChain(sink.events).ok).toBe(true);
  });

  it("applies a swapped policy to the next evaluation", async () => {
    const engine = new Engine<Req>({ policy: policyWith({ mode: "shadow" }), clock });
    engine.register({ module: abuse(), toCtx: (r) => r });
    expect((await engine.evaluate({ n: 1 })).decision.enforced).toBe(false);
    engine.setPolicy(policyWith({ mode: "enforce", version: "test.2" }));
    expect((await engine.evaluate({ n: 1 })).decision.enforced).toBe(true);
  });

  it("rethrows audit failures unless the caller opted into handling them", async () => {
    const failing: AuditSink = { append: async () => { throw new Error("disk full"); } };
    const strict = new Engine<Req>({ policy: policyWith(), sink: failing, clock });
    strict.register({ module: abuse(), toCtx: (r) => r });
    await expect(strict.evaluate({ n: 1 })).rejects.toThrow("disk full");

    const onAuditError = vi.fn();
    const lenient = new Engine<Req>({ policy: policyWith(), sink: failing, clock, onAuditError });
    lenient.register({ module: abuse(), toCtx: (r) => r });
    const result = await lenient.evaluate({ n: 1 });
    expect(result.decision.action).toBe("throttle");
    expect(result.audit).toEqual([]);
    expect(onAuditError).toHaveBeenCalledTimes(1);
  });

  it("is replayable: the audited decision equals decide() over the audited signals", async () => {
    const sink = new MemoryAuditSink();
    const engine = new Engine<Req>({ policy: policyWith(), sink, clock });
    engine.register({ module: abuse(), toCtx: (r) => r });
    engine.register({ module: stub("complexity", () => [emit("complexity", { kind: "regex_timeout", severity: "high", score: 1 })]), toCtx: (r) => r });
    await engine.evaluate({ n: 1 });
    const event = sink.events[0]!;
    const { decide } = await import("../src/index");
    expect(decide(event.signals, policyWith(), { now: event.decision.ts })).toEqual(event.decision);
  });
});

describe("sig helper sanity", () => {
  it("builds distinct signals", () => {
    expect(sig().id).not.toBe(sig().id);
  });
});

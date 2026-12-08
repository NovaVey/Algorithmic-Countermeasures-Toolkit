import fc from "fast-check";
import { ACTIONS, Decision, SEVERITIES, actionRank, effectiveAction, type Signal } from "@novavey/cm-contracts";
import { describe, expect, it } from "vitest";
import { decide, evaluate, parsePolicy, type Policy } from "../src/index";
import { T0, policyWith, sig, uuid } from "./helpers";

describe("decide: examples", () => {
  it("allows when there are no signals", () => {
    const d = decide([], policyWith(), { now: T0 });
    expect(d).toMatchObject({ action: "allow", enforced: true, reasons: [], ttlSeconds: 0, ts: T0 });
    expect(Decision.safeParse(d).success).toBe(true);
  });

  it("falls back to the epoch with no signals and no clock, and to the latest signal time otherwise", () => {
    expect(decide([], policyWith()).ts).toBe("1970-01-01T00:00:00.000Z");
    const early = sig({ ts: "2026-01-01T00:00:00.000Z", score: 0.1 });
    const late = sig({ ts: "2026-06-01T00:00:00.000Z", score: 0.1 });
    expect(decide([early, late], policyWith()).ts).toBe("2026-06-01T00:00:00.000Z");
  });

  it("blocks a critical signal whatever its score, and cites the rule", () => {
    const critical = sig({ module: "agent", kind: "untrusted_to_privileged", severity: "critical", score: 0.1 });
    const d = decide([critical], policyWith(), { now: T0 });
    expect(d.action).toBe("block");
    expect(d.ttlSeconds).toBe(300);
    expect(d.reasons).toEqual([{ signalId: critical.id, weight: 0.1, rule: "crit" }]);
  });

  it("scales scores by module weight before comparing thresholds", () => {
    // abuse weight 0.8: raw 1.0 -> 0.8 reaches the 0.8 challenge rule; raw 0.99 -> 0.792 does not.
    expect(decide([sig({ score: 1 })], policyWith(), { now: T0 }).action).toBe("challenge");
    expect(decide([sig({ score: 0.99 })], policyWith(), { now: T0 }).action).toBe("throttle");
    expect(decide([sig({ score: 0.6 })], policyWith(), { now: T0 }).action).toBe("allow"); // 0.48 < 0.5
  });

  it("gives modules without a weight a weight of 1", () => {
    expect(decide([sig({ module: "newmod", score: 0.5 })], policyWith(), { now: T0 }).action).toBe("throttle");
  });

  it("does not let a module named like an Object.prototype member borrow a weight", () => {
    const d = decide([sig({ module: "constructor", score: 0.6 })], policyWith(), { now: T0 });
    expect(d.action).toBe("throttle");
    expect(d.reasons[0]?.weight).toBe(0.6);
  });

  it("combines with max-weighted or sum-capped", () => {
    const signals = [sig({ module: "a", score: 0.3 }), sig({ module: "b", score: 0.3 })];
    expect(decide(signals, policyWith({ combine: "max-weighted" }), { now: T0 }).action).toBe("allow");
    expect(decide(signals, policyWith({ combine: "sum-capped" }), { now: T0 }).action).toBe("throttle");
  });

  it("evaluates score_gte over the signals a rule selected, not over everything", () => {
    // An agent signal at 1.0 must not satisfy `module: abuse, score_gte: 0.8`.
    const d = decide([sig({ module: "agent", kind: "x", score: 1 })], policyWith(), { now: T0 });
    expect(d.action).toBe("throttle"); // only the generic rule fires
    expect(d.reasons.map((r) => r.rule)).toEqual(["any"]);
  });

  it("supports kind and severity_gte conditions", () => {
    const policy = parsePolicy({
      version: "k",
      mode: "enforce",
      rules: [
        { id: "k", when: { kind: "pow_required" }, then: "challenge" },
        { id: "s", when: { module: "complexity", severity_gte: "high" }, then: "block" },
      ],
    });
    expect(decide([sig({ kind: "pow_required", score: 0 })], policy, { now: T0 }).action).toBe("challenge");
    expect(decide([sig({ module: "complexity", severity: "medium" })], policy, { now: T0 }).action).toBe("allow");
    expect(decide([sig({ module: "complexity", severity: "high" })], policy, { now: T0 }).action).toBe("block");
    expect(decide([sig({ module: "complexity", severity: "critical" })], policy, { now: T0 }).action).toBe("block");
  });

  it("takes the strictest action among fired rules and cites only the winning rules", () => {
    const critical = sig({ severity: "critical", score: 0.9 });
    const d = decide([critical], policyWith(), { now: T0 });
    // crit (block), abuse-hi (0.72 < 0.8: no) and any (0.72 >= 0.5: throttle) -> block wins
    expect(d.action).toBe("block");
    expect(d.reasons.map((r) => r.rule)).toEqual(["crit"]);
  });

  it("orders reasons by weight, then rule, then signal id", () => {
    const policy = parsePolicy({
      version: "o",
      mode: "enforce",
      rules: [
        { id: "b-rule", when: { kind: "k" }, then: "block" },
        { id: "a-rule", when: { kind: "k" }, then: "block" },
      ],
    });
    const lo = sig({ kind: "k", module: "x", score: 0.2, id: uuid(1) });
    const hi = sig({ kind: "k", module: "x", score: 0.9, id: uuid(2) });
    const d = decide([lo, hi], policy, { now: T0 });
    expect(d.reasons.map((r) => [r.rule, r.signalId])).toEqual([
      ["a-rule", hi.id],
      ["b-rule", hi.id],
      ["a-rule", lo.id],
      ["b-rule", lo.id],
    ]);
  });

  it("uses the policy ttl for the chosen action", () => {
    const policy = policyWith({ ttl: { throttle: 7, challenge: 8, block: 9 } });
    expect(decide([sig({ score: 0.9 })], policy, { now: T0 }).ttlSeconds).toBe(7);
    expect(decide([sig({ score: 1 })], policy, { now: T0 }).ttlSeconds).toBe(8);
    expect(decide([sig({ severity: "critical" })], policy, { now: T0 }).ttlSeconds).toBe(9);
  });
});

describe("decide: shadow mode and promotion", () => {
  it("reports the verdict but marks it unenforced when the policy is in shadow mode", () => {
    const policy = policyWith({ mode: "shadow" });
    const d = decide([sig({ severity: "critical" })], policy, { now: T0 });
    expect(d).toMatchObject({ action: "block", enforced: false });
    expect(effectiveAction(d)).toBe("allow");
  });

  it("is an unenforced allow in shadow mode when nothing fires", () => {
    expect(decide([], policyWith({ mode: "shadow" }), { now: T0 })).toMatchObject({ action: "allow", enforced: false });
  });

  it("promotes a single rule to enforce while the rest stay in shadow", () => {
    const policy = policyWith({
      mode: "shadow",
      rules: [
        { id: "crit", when: { severity: "critical" }, then: "block", mode: "enforce" },
        { id: "any", when: { score_gte: 0.5 }, then: "throttle" },
      ],
    });
    expect(decide([sig({ severity: "critical" })], policy, { now: T0 })).toMatchObject({ action: "block", enforced: true });
    expect(decide([sig({ score: 0.9 })], policy, { now: T0 })).toMatchObject({ action: "throttle", enforced: false });
  });

  it("lets an enforced rule decide and reports a stricter shadow rule separately", () => {
    const policy = parsePolicy({
      version: "m",
      mode: "shadow",
      rules: [
        { id: "live", when: { module: "x" }, then: "throttle", mode: "enforce" },
        { id: "trial", when: { module: "y" }, then: "block" },
      ],
    });
    const result = evaluate([sig({ module: "x", score: 0.1 }), sig({ module: "y", score: 0.1 })], policy, { now: T0 });
    expect(result.decision).toMatchObject({ action: "throttle", enforced: true });
    expect(result.shadow).toMatchObject({ action: "block", enforced: false });
    expect(result.shadow?.id).not.toBe(result.decision.id);
    expect(result.shadow?.reasons.map((r) => r.rule)).toEqual(["trial"]);
  });

  it("reports no separate shadow decision when the shadow rule is not stricter", () => {
    const policy = parsePolicy({
      version: "m",
      mode: "shadow",
      rules: [
        { id: "live", when: { module: "x" }, then: "block", mode: "enforce" },
        { id: "trial", when: { module: "y" }, then: "throttle" },
      ],
    });
    const result = evaluate([sig({ module: "x" }), sig({ module: "y" })], policy, { now: T0 });
    expect(result.decision).toMatchObject({ action: "block", enforced: true });
    expect(result.shadow).toBeUndefined();
  });

  it("explains which rules fired, in policy order", () => {
    const { fired } = evaluate([sig({ severity: "critical", score: 0.9 })], policyWith(), { now: T0 });
    expect(fired.map((f) => f.rule.id)).toEqual(["crit", "any"]);
    expect(fired[1]?.combined).toBeCloseTo(0.72);
  });
});

describe("decide: determinism", () => {
  const signals = [sig({ score: 0.9 }), sig({ module: "complexity", kind: "regex_timeout", severity: "high", score: 1 })];

  it("gives identical decisions, including the id, for the same inputs in any order", () => {
    const policy = policyWith();
    const a = decide(signals, policy, { now: T0 });
    const b = decide([...signals].reverse(), policy, { now: T0 });
    expect(b).toEqual(a);
  });

  it("changes the id with the policy version, the time or the signals", () => {
    const base = decide(signals, policyWith(), { now: T0 });
    expect(decide(signals, policyWith({ version: "other" }), { now: T0 }).id).not.toBe(base.id);
    expect(decide(signals, policyWith(), { now: "2026-12-07T12:00:01.000Z" }).id).not.toBe(base.id);
    expect(decide(signals.slice(0, 1), policyWith(), { now: T0 }).id).not.toBe(base.id);
  });
});

// ---------------------------------------------------------------------------
// Property tests
// ---------------------------------------------------------------------------

const MODULES = ["abuse", "complexity", "agent", "other"] as const;
const KINDS = ["k1", "k2", "k3"] as const;
const arbScore = fc.double({ min: 0, max: 1, noNaN: true });

const arbSignalList = fc
  .array(
    fc.record({
      module: fc.constantFrom(...MODULES),
      kind: fc.constantFrom(...KINDS),
      score: arbScore,
      severity: fc.constantFrom(...SEVERITIES),
    }),
    { maxLength: 8 },
  )
  .map((bodies) => bodies.map((body, i): Signal => sig({ ...body, id: uuid(i + 1) })));

const arbWhen = fc
  .record(
    {
      module: fc.constantFrom(...MODULES),
      kind: fc.constantFrom(...KINDS),
      severity_gte: fc.constantFrom(...SEVERITIES),
      score_gte: arbScore,
    },
    { requiredKeys: [] },
  )
  .filter((when) => Object.keys(when).length > 0);

const arbPolicy: fc.Arbitrary<Policy> = fc
  .record({
    mode: fc.constantFrom("shadow", "enforce"),
    combine: fc.constantFrom("max-weighted", "sum-capped"),
    weights: fc.record({ abuse: arbScore, complexity: arbScore, agent: arbScore }, { requiredKeys: [] }),
    rules: fc.array(
      fc.record(
        { when: arbWhen, then: fc.constantFrom(...ACTIONS), mode: fc.constantFrom("shadow", "enforce") },
        { requiredKeys: ["when", "then"] },
      ),
      { maxLength: 6 },
    ),
  })
  // Explicit ids: two identical generated rules would otherwise derive the same id and be rejected.
  .map((input) =>
    parsePolicy({ version: "prop", ...input, rules: input.rules.map((rule, i) => ({ id: `r${i}`, ...rule })) }),
  );

describe("decide: properties", () => {
  it("is order-insensitive: shuffling the signals never changes the decision", () => {
    fc.assert(
      fc.property(
        arbPolicy,
        arbSignalList.chain((signals) =>
          fc.tuple(fc.constant(signals), fc.shuffledSubarray(signals, { minLength: signals.length, maxLength: signals.length })),
        ),
        (policy, [signals, shuffled]) => {
          expect(decide(shuffled, policy, { now: T0 })).toEqual(decide(signals, policy, { now: T0 }));
        },
      ),
    );
  });

  it("is monotonic: more signals never lower the action that is actually applied", () => {
    fc.assert(
      fc.property(
        arbPolicy,
        arbSignalList.chain((signals) => fc.tuple(fc.constant(signals), fc.integer({ min: 0, max: signals.length }))),
        (policy, [signals, k]) => {
          const before = effectiveAction(decide(signals.slice(0, k), policy, { now: T0 }));
          const after = effectiveAction(decide(signals, policy, { now: T0 }));
          expect(actionRank(after)).toBeGreaterThanOrEqual(actionRank(before));
        },
      ),
    );
  });

  it("always yields a schema-valid decision that only cites input signals, with weights in [0, 1]", () => {
    fc.assert(
      fc.property(arbPolicy, arbSignalList, (policy, signals) => {
        const d = decide(signals, policy, { now: T0 });
        expect(Decision.safeParse(d).success).toBe(true);
        const ids = new Set(signals.map((s) => s.id));
        for (const reason of d.reasons) {
          expect(ids.has(reason.signalId)).toBe(true);
          expect(reason.weight).toBeGreaterThanOrEqual(0);
          expect(reason.weight).toBeLessThanOrEqual(1);
        }
      }),
    );
  });

  it("never enforces anything when every rule is in shadow mode", () => {
    fc.assert(
      fc.property(arbPolicy, arbSignalList, (policy, signals) => {
        const allShadow: Policy = {
          ...policy,
          mode: "shadow",
          rules: policy.rules.map((rule) => ({ ...rule, mode: "shadow" as const })),
        };
        const result = evaluate(signals, allShadow, { now: T0 });
        expect(effectiveAction(result.decision)).toBe("allow");
        expect(result.shadow).toBeUndefined();
      }),
    );
  });

  it("never lowers the action when promoting a rule from shadow to enforce", () => {
    fc.assert(
      fc.property(arbPolicy, arbSignalList, fc.nat(5), (policy, signals, index) => {
        if (policy.rules.length === 0) return;
        const i = index % policy.rules.length;
        const shadowed: Policy = {
          ...policy,
          rules: policy.rules.map((rule, j) => (j === i ? { ...rule, mode: "shadow" as const } : rule)),
        };
        const promoted: Policy = {
          ...policy,
          rules: policy.rules.map((rule, j) => (j === i ? { ...rule, mode: "enforce" as const } : rule)),
        };
        const before = effectiveAction(decide(signals, shadowed, { now: T0 }));
        const after = effectiveAction(decide(signals, promoted, { now: T0 }));
        expect(actionRank(after)).toBeGreaterThanOrEqual(actionRank(before));
      }),
    );
  });
});

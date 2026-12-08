import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  ACTIONS,
  Action,
  AuditEvent,
  Decision,
  GENESIS_HASH,
  SEVERITIES,
  Severity,
  Sha256Hex,
  Signal,
  actionRank,
  effectiveAction,
  makeSignal,
  severityRank,
  strictest,
  type CounterMeasureModule,
} from "../src/index";

const UUID_A = "11111111-1111-4111-8111-111111111111";
const UUID_B = "22222222-2222-4222-8222-222222222222";
const TS = "2026-12-07T12:00:00.000Z";

const validSignal = {
  id: UUID_A,
  module: "abuse",
  kind: "rate_exceeded",
  subject: { type: "ip", id: "203.0.113.7" },
  score: 0.7,
  severity: "medium",
  ts: TS,
};

const validDecision = {
  id: UUID_B,
  action: "throttle",
  enforced: false,
  reasons: [{ signalId: UUID_A, weight: 0.56 }],
  ts: TS,
};

describe("Signal", () => {
  it("accepts a valid signal and defaults evidence to {}", () => {
    const parsed = Signal.parse(validSignal);
    expect(parsed.evidence).toEqual({});
    expect(parsed.score).toBe(0.7);
  });

  it.each([
    ["score above 1", { score: 1.01 }],
    ["score below 0", { score: -0.01 }],
    ["NaN score", { score: Number.NaN }],
    ["infinite score", { score: Number.POSITIVE_INFINITY }],
    ["non-uuid id", { id: "not-a-uuid" }],
    ["non-ISO timestamp", { ts: "yesterday" }],
    ["timestamp with offset", { ts: "2026-12-07T12:00:00+02:00" }],
    ["unknown severity", { severity: "catastrophic" }],
    ["unknown subject type", { subject: { type: "toaster", id: "x" } }],
    ["empty module", { module: "" }],
    ["empty kind", { kind: "" }],
  ])("rejects %s", (_name, patch) => {
    expect(Signal.safeParse({ ...validSignal, ...patch }).success).toBe(false);
  });

  it("keeps arbitrary evidence values", () => {
    const parsed = Signal.parse({ ...validSignal, evidence: { limit: 5, nested: { a: [1, 2] } } });
    expect(parsed.evidence).toEqual({ limit: 5, nested: { a: [1, 2] } });
  });
});

describe("makeSignal", () => {
  const base = {
    module: "complexity",
    kind: "regex_timeout",
    subject: { type: "input", id: "req-1" },
    score: 1,
    severity: "high",
  } as const;

  it("fills id and timestamp, and the result passes the schema", () => {
    const signal = makeSignal(base);
    expect(Signal.safeParse(signal).success).toBe(true);
    expect(signal.evidence).toEqual({});
  });

  it("generates unique ids", () => {
    const ids = new Set(Array.from({ length: 50 }, () => makeSignal(base).id));
    expect(ids.size).toBe(50);
  });

  it("accepts Date and epoch timestamps", () => {
    expect(makeSignal({ ...base, ts: new Date(Date.UTC(2026, 11, 7)) }).ts).toBe("2026-12-07T00:00:00.000Z");
    expect(makeSignal({ ...base, ts: Date.UTC(2026, 11, 7) }).ts).toBe("2026-12-07T00:00:00.000Z");
  });

  it("throws instead of emitting an out-of-range score", () => {
    expect(() => makeSignal({ ...base, score: 1.5 })).toThrow();
    expect(() => makeSignal({ ...base, score: Number.NaN })).toThrow();
  });

  it("round-trips for any in-range input (property)", () => {
    fc.assert(
      fc.property(
        fc.double({ min: 0, max: 1, noNaN: true }),
        fc.constantFrom(...SEVERITIES),
        fc.string({ minLength: 1 }),
        fc.string(),
        (score, severity, kind, subjectId) => {
          const signal = makeSignal({ ...base, kind, score, severity, subject: { type: "ip", id: subjectId } });
          expect(Signal.parse(signal)).toEqual(signal);
        },
      ),
    );
  });

  it("rejects every out-of-range score (property)", () => {
    fc.assert(
      fc.property(
        fc.oneof(
          fc.double({ min: 1.0000001, max: 1e9, noNaN: true }),
          fc.double({ min: -1e9, max: -0.0000001, noNaN: true }),
        ),
        (score) => {
          expect(() => makeSignal({ ...base, score })).toThrow();
        },
      ),
    );
  });
});

describe("ordering helpers", () => {
  it("ranks severities from info to critical", () => {
    expect(SEVERITIES.map(severityRank)).toEqual([0, 1, 2, 3, 4]);
    expect(Severity.options).toEqual([...SEVERITIES]);
  });

  it("ranks actions from allow to block", () => {
    expect(ACTIONS.map(actionRank)).toEqual([0, 1, 2, 3]);
    expect(Action.options).toEqual([...ACTIONS]);
  });

  it("strictest picks the most restrictive and honours the floor", () => {
    expect(strictest(["throttle", "block", "allow"])).toBe("block");
    expect(strictest([])).toBe("allow");
    expect(strictest(["allow"], "challenge")).toBe("challenge");
    expect(strictest(["block"], "challenge")).toBe("block");
  });
});

describe("Decision", () => {
  it("defaults ttlSeconds to 0 and allows an optional rule id on reasons", () => {
    const parsed = Decision.parse(validDecision);
    expect(parsed.ttlSeconds).toBe(0);
    const withRule = Decision.parse({ ...validDecision, reasons: [{ signalId: UUID_A, weight: 1, rule: "r1" }] });
    expect(withRule.reasons[0]?.rule).toBe("r1");
  });

  it.each([
    ["negative ttl", { ttlSeconds: -1 }],
    ["fractional ttl", { ttlSeconds: 1.5 }],
    ["unknown action", { action: "ban" }],
    ["bad reason id", { reasons: [{ signalId: "nope", weight: 1 }] }],
    ["missing enforced flag", { enforced: undefined }],
  ])("rejects %s", (_name, patch) => {
    expect(Decision.safeParse({ ...validDecision, ...patch }).success).toBe(false);
  });

  it("effectiveAction ignores shadow decisions", () => {
    expect(effectiveAction({ action: "block", enforced: false })).toBe("allow");
    expect(effectiveAction({ action: "block", enforced: true })).toBe("block");
  });
});

describe("AuditEvent", () => {
  const validEvent = {
    id: UUID_A,
    decisionId: UUID_B,
    decision: validDecision,
    signals: [validSignal],
    policyVersion: "2026-12-07.1",
    mode: "shadow",
    prevHash: GENESIS_HASH,
    hash: "a".repeat(64),
  };

  it("accepts a valid event", () => {
    expect(AuditEvent.safeParse(validEvent).success).toBe(true);
  });

  it("genesis hash is a valid hash", () => {
    expect(Sha256Hex.safeParse(GENESIS_HASH).success).toBe(true);
  });

  it.each([
    ["short hash", { hash: "abc" }],
    ["uppercase hash", { hash: "A".repeat(64) }],
    ["unknown mode", { mode: "dry-run" }],
    ["invalid embedded signal", { signals: [{ ...validSignal, score: 2 }] }],
  ])("rejects %s", (_name, patch) => {
    expect(AuditEvent.safeParse({ ...validEvent, ...patch }).success).toBe(false);
  });
});

describe("CounterMeasureModule", () => {
  it("can be implemented with only the contracts (type-level conformance)", async () => {
    const mod: CounterMeasureModule<{ n: number }> = {
      name: "example",
      version: "0.0.1",
      async inspect(ctx) {
        return ctx.n > 3
          ? [makeSignal({ module: "example", kind: "too_big", subject: { type: "input", id: "x" }, score: 1, severity: "low" })]
          : [];
      },
      async health() {
        return { ok: true };
      },
    };
    expect(await mod.inspect({ n: 1 })).toEqual([]);
    expect(await mod.inspect({ n: 9 })).toHaveLength(1);
    expect(await mod.health()).toEqual({ ok: true });
  });
});

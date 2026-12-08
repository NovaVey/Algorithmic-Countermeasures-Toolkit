import { describe, expect, it } from "vitest";
import { MemoryAuditSink, decide, parsePolicy, promotionReadiness, shadowStats, type Policy } from "../src/index";
import { sig, uuid } from "./helpers";

const DAY = 86_400_000;
const day0 = Date.UTC(2026, 11, 1);
const at = (days: number): string => new Date(day0 + days * DAY).toISOString();

const policy: Policy = parsePolicy({
  version: "shadow.1",
  mode: "shadow",
  rules: [
    { id: "burst-throttle", when: { module: "abuse", score_gte: 0.5 }, then: "throttle" },
    { id: "other-block", when: { module: "other" }, then: "block" },
  ],
});

async function logOf(hits: Array<{ day: number; module: string }>): Promise<MemoryAuditSink> {
  let i = 0;
  const sink = new MemoryAuditSink(() => uuid(50_000 + i++));
  for (const [n, hit] of hits.entries()) {
    const signal = sig({ id: uuid(n + 1), module: hit.module, score: 0.9, ts: at(hit.day) });
    await sink.append({
      decision: decide([signal], policy, { now: at(hit.day) }),
      signals: [signal],
      policyVersion: policy.version,
      mode: "shadow",
    });
  }
  return sink;
}

describe("shadowStats", () => {
  it("counts hits per rule over shadow events and measures the observation window", async () => {
    const sink = await logOf([
      { day: 0, module: "abuse" },
      { day: 3, module: "abuse" },
      { day: 7, module: "abuse" },
      { day: 2, module: "other" },
    ]);
    const stats = shadowStats(sink.events);
    expect(stats.get("burst-throttle")).toMatchObject({ hits: 3, labeled: 0, fpRate: null, days: 7 });
    expect(stats.get("burst-throttle")?.firstSeen).toBe(at(0));
    expect(stats.get("other-block")).toMatchObject({ hits: 1, days: 0 });
  });

  it("ignores enforce-mode events", async () => {
    const sink = await logOf([{ day: 0, module: "abuse" }]);
    const enforced = { ...sink.events[0]!, mode: "enforce" as const };
    expect(shadowStats([enforced]).size).toBe(0);
  });

  it("computes the false-positive rate over reviewed hits only", async () => {
    const sink = await logOf(Array.from({ length: 10 }, (_, day) => ({ day, module: "abuse" })));
    // Hits 0-3 reviewed: one false positive. Hits 4-9 not reviewed yet.
    const stats = shadowStats(sink.events, {
      isFalsePositive: (event) => {
        const index = sink.events.indexOf(event);
        return index < 4 ? index === 0 : undefined;
      },
    });
    expect(stats.get("burst-throttle")).toMatchObject({ hits: 10, labeled: 4, falsePositives: 1, fpRate: 0.25 });
  });
});

describe("promotionReadiness", () => {
  const criteria = { minDays: 7, minLabeled: 20, maxFpRate: 0.01 };
  const stats = (patch: Partial<NonNullable<ReturnType<ReturnType<typeof shadowStats>["get"]>>>) => ({
    rule: "r",
    hits: 100,
    labeled: 50,
    falsePositives: 0,
    fpRate: 0,
    firstSeen: at(0),
    lastSeen: at(10),
    days: 10,
    ...patch,
  });

  it("is ready when observed long enough, reviewed enough, and accurate enough", () => {
    expect(promotionReadiness(stats({}), criteria)).toEqual({ ready: true, blockers: [] });
  });

  it("explains every blocker", () => {
    const result = promotionReadiness(stats({ days: 2, labeled: 3, falsePositives: 1, fpRate: 0.33 }), criteria);
    expect(result.ready).toBe(false);
    expect(result.blockers).toHaveLength(3);
    expect(result.blockers.join(" ")).toMatch(/2\.0 days.*3 reviewed.*33\.0%/);
  });

  it("is not ready for a rule that never fired", () => {
    expect(promotionReadiness(undefined, criteria)).toEqual({ ready: false, blockers: ["rule has no shadow hits yet"] });
  });
});

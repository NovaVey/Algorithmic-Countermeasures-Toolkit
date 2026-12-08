import { describe, expect, it } from "vitest";
import { AbuseConfig, parseDurationMs } from "../src";

describe("parseDurationMs", () => {
  it.each([
    ["250ms", 250],
    ["30s", 30_000],
    ["5m", 300_000],
    ["1h", 3_600_000],
  ])("reads %s", (text, expected) => {
    expect(parseDurationMs(text)).toBe(expected);
  });

  it.each(["", "5", "m", "5 m", "-5m", "1.5h", "5d", "five minutes", "5M"])("refuses %j", (text) => {
    expect(() => parseDurationMs(text)).toThrow(RangeError);
  });
});

describe("AbuseConfig", () => {
  it("has a working default for everything", () => {
    const config = AbuseConfig.parse({});
    expect(config.buckets).toEqual([{ key: "ip", capacity: 120, refillPerSec: 2 }]);
    expect(config.anomaly).toMatchObject({ window: "5m", method: "ewma-zscore", zThreshold: 3.5, key: "ip" });
    expect(config.pow).toMatchObject({ difficultyBits: 18, ttlSeconds: 120 });
    expect(config.jitter).toBe(0.1);
  });

  it("takes the shape the plan gives", () => {
    const config = AbuseConfig.parse({
      buckets: [
        { key: "ip", capacity: 60, refillPerSec: 1 },
        { key: "session", capacity: 200, refillPerSec: 5 },
      ],
      anomaly: { window: "5m", method: "ewma-zscore", zThreshold: 3.5 },
      pow: { difficultyBits: 20, ttlSeconds: 120 },
    });
    expect(config.buckets).toHaveLength(2);
    expect(config.pow.difficultyBits).toBe(20);
  });

  const refused: Array<[string, unknown]> = [
    ["an unknown key", { bucket: [] }],
    ["an unknown key inside pow", { pow: { difficulty: 5 } }],
    ["an unknown key inside a bucket", { buckets: [{ key: "ip", capacity: 1, refillPerSec: 1, burst: 3 }] }],
    ["no buckets at all", { buckets: [] }],
    ["two buckets for one key", { buckets: [{ key: "ip", capacity: 1, refillPerSec: 1 }, { key: "ip", capacity: 2, refillPerSec: 1 }] }],
    ["a bucket for a key the module does not have", { buckets: [{ key: "agent", capacity: 1, refillPerSec: 1 }] }],
    ["a bucket that holds nothing", { buckets: [{ key: "ip", capacity: 0, refillPerSec: 1 }] }],
    ["a bucket that never refills", { buckets: [{ key: "ip", capacity: 1, refillPerSec: 0 }] }],
    ["a negative capacity", { buckets: [{ key: "ip", capacity: -1, refillPerSec: 1 }] }],
    ["a capacity that is not a number", { buckets: [{ key: "ip", capacity: Number.NaN, refillPerSec: 1 }] }],
    ["a window that is not a duration", { anomaly: { window: "a while" } }],
    ["a window under a second", { anomaly: { window: "500ms" } }],
    ["a method that does not exist", { anomaly: { method: "magic" } }],
    ["a threshold of zero", { anomaly: { zThreshold: 0 } }],
    ["no difficulty", { pow: { difficultyBits: 0 } }],
    ["a difficulty beyond what could ever be solved", { pow: { difficultyBits: 33 } }],
    ["a fractional difficulty", { pow: { difficultyBits: 10.5 } }],
    ["jitter that could make a limit negative", { jitter: 0.6 }],
    ["a table that holds nothing", { maxTrackedSubjects: 0 }],
  ];
  for (const [name, input] of refused) {
    it(`refuses ${name}`, () => {
      expect(AbuseConfig.safeParse(input).success).toBe(false);
    });
  }
});

import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { canTake, costOf, createBucket, deny, penalize, refill, retryAfterMs, take } from "../src";

const HALF_LIFE = 30_000;

describe("token bucket", () => {
  it("starts full and spends tokens", () => {
    const bucket = createBucket(5, 1, 0);
    expect(bucket.tokens).toBe(5);
    take(bucket, 2);
    expect(bucket.tokens).toBe(3);
  });

  it("earns tokens for the time that passed, up to its capacity", () => {
    const bucket = createBucket(10, 2, 0);
    take(bucket, 10);
    refill(bucket, 2_500, HALF_LIFE);
    expect(bucket.tokens).toBeCloseTo(5);
    refill(bucket, 1_000_000, HALF_LIFE);
    expect(bucket.tokens).toBe(10);
  });

  it("earns nothing when time has not moved", () => {
    const bucket = createBucket(10, 2, 1_000);
    take(bucket, 10);
    refill(bucket, 1_000, HALF_LIFE);
    refill(bucket, 500, HALF_LIFE);
    expect(bucket.tokens).toBe(0);
  });

  it("can take exactly what it holds, and no more", () => {
    const bucket = createBucket(3, 1, 0);
    expect(canTake(bucket, 3)).toBe(true);
    take(bucket, 3);
    expect(canTake(bucket, 1)).toBe(false);
    expect(canTake(bucket, 0)).toBe(true);
  });

  it("never asks for more than the whole bucket, or a big request could never be served", () => {
    const bucket = createBucket(3, 1, 0);
    expect(costOf(bucket, 1_000)).toBe(3);
    expect(canTake(bucket, 1_000)).toBe(true);
    take(bucket, 1_000);
    expect(bucket.tokens).toBe(0);
    expect(costOf(bucket, -5)).toBe(0);
  });

  it("remembers recent denials and lets them fade with a half-life", () => {
    const bucket = createBucket(5, 1, 0);
    expect(deny(bucket)).toBe(1);
    expect(deny(bucket)).toBe(2);
    refill(bucket, HALF_LIFE, HALF_LIFE);
    expect(bucket.load).toBeCloseTo(1);
    refill(bucket, HALF_LIFE * 11, HALF_LIFE);
    expect(bucket.load).toBeLessThan(0.001);
  });

  describe("penalty box", () => {
    it("empties the bucket and earns nothing until the freeze ends", () => {
      const bucket = createBucket(10, 2, 0);
      penalize(bucket, 0, 10_000);
      expect(bucket.tokens).toBe(0);
      refill(bucket, 9_000, HALF_LIFE);
      expect(bucket.tokens).toBe(0);
      refill(bucket, 12_000, HALF_LIFE);
      expect(bucket.tokens).toBeCloseTo(4); // two seconds at 2 a second
    });

    it("does not pay out the frozen time when the bucket is next touched long after", () => {
      const bucket = createBucket(100, 1, 0);
      penalize(bucket, 0, 60_000);
      refill(bucket, 70_000, HALF_LIFE);
      expect(bucket.tokens).toBeCloseTo(10); // 10 s of earning, not 70
    });

    it("keeps the longer of two freezes", () => {
      const bucket = createBucket(10, 1, 0);
      penalize(bucket, 0, 60_000);
      penalize(bucket, 1_000, 5_000);
      expect(bucket.frozenUntil).toBe(60_000);
    });
  });

  it("says how long until a request would be served", () => {
    const bucket = createBucket(10, 2, 0);
    take(bucket, 10);
    expect(retryAfterMs(bucket, 1, 0)).toBe(500);
    expect(retryAfterMs(bucket, 4, 0)).toBe(2_000);
    penalize(bucket, 0, 10_000);
    expect(retryAfterMs(bucket, 1, 0)).toBe(10_500);
    expect(retryAfterMs(bucket, 1, 8_000)).toBe(2_500);
    expect(retryAfterMs(createBucket(10, 2, 0), 1, 0)).toBe(0);
  });

  it("holds between nothing and its capacity, and never earns more than its rate allows", () => {
    fc.assert(
      fc.property(
        fc.double({ min: 0.5, max: 50, noNaN: true }),
        fc.double({ min: 0.01, max: 20, noNaN: true }),
        fc.array(fc.tuple(fc.integer({ min: 0, max: 5_000 }), fc.double({ min: 0, max: 10, noNaN: true }), fc.boolean()), { maxLength: 100 }),
        (capacity, rate, steps) => {
          const bucket = createBucket(capacity, rate, 0);
          let now = 0;
          let spent = 0;
          for (const [advance, cost, freeze] of steps) {
            now += advance;
            refill(bucket, now, HALF_LIFE);
            if (freeze) penalize(bucket, now, advance);
            else if (canTake(bucket, cost)) {
              spent += costOf(bucket, cost);
              take(bucket, cost);
            }
            expect(bucket.tokens).toBeGreaterThanOrEqual(0);
            expect(bucket.tokens).toBeLessThanOrEqual(capacity + 1e-9);
          }
          // Conservation: nothing is spent that was neither there at the start nor earned since.
          expect(spent).toBeLessThanOrEqual(capacity + (rate * now) / 1000 + 1e-6);
        },
      ),
    );
  });
});

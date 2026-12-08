import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { CLOCK_STEP_MS, MonotonicClock } from "../src";

const T = Date.parse("2026-01-01T00:00:00Z");

describe("MonotonicClock", () => {
  it("passes time through while it moves forwards", () => {
    const clock = new MonotonicClock();
    expect(clock.tick(T)).toBe(T);
    expect(clock.tick(T + 5)).toBe(T + 5);
  });

  it("takes no time for requests that arrive slightly out of order", () => {
    const clock = new MonotonicClock();
    clock.tick(T + 10_000);
    expect(clock.tick(T + 9_000)).toBe(T + 10_000);
    expect(clock.tick(T)).toBe(T + 10_000);
  });

  it("treats a step back of exactly the allowance as reordering, and one more millisecond as a correction", () => {
    const clock = new MonotonicClock();
    clock.tick(T);
    expect(clock.tick(T - CLOCK_STEP_MS)).toBe(T);
    // Absorbed: from here the host's times are shifted so that time carries on from T.
    expect(clock.tick(T - CLOCK_STEP_MS - 1)).toBe(T);
    expect(clock.tick(T - CLOCK_STEP_MS - 1 + 2_000)).toBe(T + 2_000);
  });

  it("carries on from where it was after the host's clock is stepped back an hour", () => {
    const clock = new MonotonicClock();
    expect(clock.tick(T)).toBe(T);
    const hourAgo = T - 3_600_000;
    expect(clock.tick(hourAgo)).toBe(T);
    expect(clock.tick(hourAgo + 1_000)).toBe(T + 1_000);
    expect(clock.tick(hourAgo + 31_000)).toBe(T + 31_000);
  });

  it("makes no time pass for input that is not a time", () => {
    const clock = new MonotonicClock();
    expect(clock.tick(Number.NaN)).toBe(0);
    clock.tick(T);
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 1e300, -1e300]) expect(clock.tick(bad)).toBe(T);
  });

  it("never goes backwards, whatever the host sends", () => {
    fc.assert(
      fc.property(fc.array(fc.double({ min: 0, max: 4e12, noNaN: true }), { minLength: 1, maxLength: 200 }), (times) => {
        const clock = new MonotonicClock();
        let last = Number.NEGATIVE_INFINITY;
        for (const time of times) {
          const now = clock.tick(time);
          expect(now).toBeGreaterThanOrEqual(last);
          last = now;
        }
      }),
    );
  });
});

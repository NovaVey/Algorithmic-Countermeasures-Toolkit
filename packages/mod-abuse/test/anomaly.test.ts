import { describe, expect, it } from "vitest";
import { BurstDetector, type BurstOptions } from "../src";

const OPTIONS: BurstOptions = { slotMs: 1_000, windowSlots: 30, zThreshold: 3.5, warmupSlots: 6, minRequests: 10, maxTracked: 1_000 };
const detector = (overrides: Partial<BurstOptions> = {}): BurstDetector => new BurstDetector({ ...OPTIONS, ...overrides });
const START = Date.parse("2026-01-01T00:00:00Z");

/** `perSlot` requests in each of `slots` consecutive slots from `from`. Returns the end time and whether any request was flagged. */
function drive(d: BurstDetector, key: string, from: number, slots: number, perSlot: number): { end: number; flagged: number } {
  let flagged = 0;
  for (let slot = 0; slot < slots; slot += 1) {
    let slotFlagged = false;
    for (let i = 0; i < perSlot; i += 1) {
      if (d.observe(key, from + slot * 1_000 + Math.floor((i * 1_000) / perSlot))) slotFlagged = true;
    }
    if (slotFlagged) flagged += 1;
  }
  return { end: from + slots * 1_000, flagged };
}

describe("BurstDetector", () => {
  it("is quiet about a subject that keeps its usual rate", () => {
    const d = detector();
    expect(drive(d, "a", START, 300, 12).flagged).toBe(0);
  });

  it("is quiet about the ordinary variation of a busy subject", () => {
    const d = detector();
    let flagged = 0;
    let t = START;
    // Between 15 and 25 a slot, pseudo-randomly: noise, not a burst.
    for (let slot = 0; slot < 400; slot += 1) {
      const result = drive(d, "a", t, 1, 15 + ((slot * 7919) % 11));
      flagged += result.flagged;
      t = result.end;
    }
    expect(flagged).toBe(0);
  });

  it("flags a subject whose rate jumps far above its own normal", () => {
    const d = detector();
    const { end } = drive(d, "a", START, 60, 1);
    let burst;
    for (let i = 0; i < 40; i += 1) burst = d.observe("a", end + i * 10) ?? burst;
    expect(burst).toBeDefined();
    expect(burst?.z).toBeGreaterThan(3.5);
    expect(burst?.count).toBe(40);
    expect(burst?.mean).toBeCloseTo(1, 0);
  });

  it("does not flag the same rate for a subject that always runs at it", () => {
    const d = detector();
    expect(drive(d, "busy", START, 100, 40).flagged).toBe(0);
  });

  it("never flags a subject it has not watched for long enough to know what is normal", () => {
    const d = detector();
    expect(drive(d, "new", START, 3, 100).flagged).toBe(0);
    const early = detector();
    const { end } = drive(early, "new", START, 5, 1);
    expect(drive(early, "new", end, 1, 100).flagged).toBe(0); // 5 slots known; 6 needed
  });

  it("ignores a slot with fewer requests than the minimum, however quiet the subject usually is", () => {
    const d = detector();
    const { end } = drive(d, "a", START, 60, 0 + 1);
    expect(drive(d, "a", end, 1, 9).flagged).toBe(0);
    expect(drive(d, "a", end + 1_000, 1, 10).flagged).toBe(1);
  });

  it("keeps a sustained flood flagged for a whole window instead of learning it as normal", () => {
    const d = detector();
    const { end } = drive(d, "a", START, 60, 1);
    // 25 of the window's 30 slots at 50 times the usual rate: every one is flagged.
    const flood = drive(d, "a", end, 25, 50);
    expect(flood.flagged).toBe(25);
  });

  it("does take the new rate as normal once it has outlasted the window", () => {
    const d = detector();
    const { end } = drive(d, "a", START, 60, 1);
    const flood = drive(d, "a", end, 200, 50);
    expect(flood.flagged).toBeGreaterThanOrEqual(30);
    expect(flood.flagged).toBeLessThan(80);
    // And what it learned, it has: the same rate is no longer news.
    expect(drive(d, "a", flood.end, 10, 50).flagged).toBe(0);
  });

  it("does not let a flood that stops and starts teach it either", () => {
    const d = detector();
    let t = drive(d, "a", START, 60, 1).end;
    let flagged = 0;
    for (let cycle = 0; cycle < 20; cycle += 1) {
      const flood = drive(d, "a", t, 5, 60);
      flagged += flood.flagged;
      t = drive(d, "a", flood.end, 5, 1).end;
    }
    expect(flagged).toBe(100);
  });

  it("starts again from nothing after the subject has been gone for longer than the window", () => {
    const d = detector();
    const { end } = drive(d, "a", START, 100, 2);
    const returning = end + 40 * 1_000;
    expect(drive(d, "a", returning, 1, 100).flagged).toBe(0);
  });

  it("keeps each subject's baseline apart", () => {
    const d = detector();
    drive(d, "quiet", START, 60, 1);
    drive(d, "loud", START, 60, 100);
    expect(drive(d, "loud", START + 60_000, 1, 100).flagged).toBe(0);
    expect(drive(d, "quiet", START + 60_000, 1, 100).flagged).toBe(1);
  });

  it("holds no more subjects than it was allowed, whatever the keys", () => {
    const d = detector({ maxTracked: 100 });
    for (let i = 0; i < 5_000; i += 1) d.observe(`key-${i}`, START);
    expect(d.tracked).toBe(100);
    expect(d.evictions).toBe(4_900);
  });

  it("copes with a long idle gap in one step", () => {
    const d = detector();
    d.observe("a", START);
    expect(() => d.observe("a", START + 1e12)).not.toThrow();
    expect(d.tracked).toBe(1);
  });
});

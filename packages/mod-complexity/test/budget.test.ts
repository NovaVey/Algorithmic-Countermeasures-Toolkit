import { describe, expect, it } from "vitest";
import { ResourceBudget } from "../src/budget";

describe("ResourceBudget", () => {
  it("counts down from its allowance and never goes negative", () => {
    let now = 1_000;
    const budget = new ResourceBudget(200, () => now);
    expect(budget.totalMs).toBe(200);
    expect(budget.remaining()).toBe(200);
    expect(budget.exhausted()).toBe(false);
    now += 150;
    expect(budget.remaining()).toBe(50);
    expect(budget.exhausted()).toBe(false);
    now += 50;
    expect(budget.remaining()).toBe(0);
    expect(budget.exhausted()).toBe(true);
    now += 500;
    expect(budget.remaining()).toBe(0);
  });

  it("runs on the real clock by default", async () => {
    const budget = new ResourceBudget(10_000);
    const before = budget.remaining();
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(budget.remaining()).toBeLessThan(before);
    expect(budget.exhausted()).toBe(false);
  });

  it("an allowance of zero is spent at once", () => {
    expect(new ResourceBudget(0).exhausted()).toBe(true);
  });
});

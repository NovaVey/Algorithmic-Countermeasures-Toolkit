import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { BoundedMap } from "../src";

describe("BoundedMap", () => {
  it("drops the least recently used entry when it is full", () => {
    const map = new BoundedMap<string, number>(3);
    for (const [index, key] of ["a", "b", "c", "d"].entries()) map.set(key, index);
    expect(map.size).toBe(3);
    expect(map.peek("a")).toBeUndefined();
    expect([...map].map(([key]) => key)).toEqual(["b", "c", "d"]);
    expect(map.evictions).toBe(1);
  });

  it("treats a read as a use: what is read survives, what is not goes", () => {
    const map = new BoundedMap<string, number>(3);
    map.set("a", 1);
    map.set("b", 2);
    map.set("c", 3);
    expect(map.get("a")).toBe(1);
    map.set("d", 4);
    expect(map.peek("b")).toBeUndefined();
    expect(map.peek("a")).toBe(1);
  });

  it("peek leaves the order alone", () => {
    const map = new BoundedMap<string, number>(2);
    map.set("a", 1);
    map.set("b", 2);
    map.peek("a");
    map.set("c", 3);
    expect(map.peek("a")).toBeUndefined();
  });

  it("setting a key that exists refreshes it and does not grow the map", () => {
    const map = new BoundedMap<string, number>(2);
    map.set("a", 1);
    map.set("b", 2);
    map.set("a", 10);
    expect(map.size).toBe(2);
    expect(map.evictions).toBe(0);
    map.set("c", 3);
    expect(map.peek("b")).toBeUndefined();
    expect(map.peek("a")).toBe(10);
  });

  it("deletes", () => {
    const map = new BoundedMap<string, number>(2);
    map.set("a", 1);
    expect(map.delete("a")).toBe(true);
    expect(map.delete("a")).toBe(false);
    expect(map.size).toBe(0);
  });

  it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])("refuses a bound of %s", (bound) => {
    expect(() => new BoundedMap(bound)).toThrow(RangeError);
  });

  it("never holds more than its bound, whatever is done to it", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 8 }),
        fc.array(fc.tuple(fc.constantFrom("set", "get", "delete", "peek"), fc.integer({ min: 0, max: 20 })), { maxLength: 200 }),
        (bound, operations) => {
          const map = new BoundedMap<number, number>(bound);
          for (const [operation, key] of operations) {
            if (operation === "set") map.set(key, key);
            else if (operation === "get") map.get(key);
            else if (operation === "delete") map.delete(key);
            else map.peek(key);
            expect(map.size).toBeLessThanOrEqual(bound);
          }
        },
      ),
    );
  });
});

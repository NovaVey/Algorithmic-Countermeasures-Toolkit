import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { scanJson, type JsonLimits } from "../src/json-scan";

const LIMITS: JsonLimits = { maxDepth: 4, maxArrayLength: 3, maxObjectKeys: 3 };
const scan = (text: string, limits: JsonLimits = LIMITS) => scanJson(text, limits);

describe("within the limits", () => {
  it.each([
    ["nothing", ""],
    ["a scalar", "42"],
    ["a string", '"just text"'],
    ["empty containers", "[]"],
    ["empty object", "{}"],
    ["exactly the depth limit", "[[[[]]]]"],
    ["exactly the array limit", "[1,2,3]"],
    ["exactly the object limit", '{"a":1,"b":2,"c":3}'],
    ["limits applied per container, not summed", "[[1,2],[3,4],[5,6]]"],
    ["siblings do not add depth", "[[[]],[[]],[[]]]"],
  ])("accepts %s", (_name, text) => {
    expect(scan(text).violation).toBeUndefined();
  });
});

describe("violations", () => {
  it("reports the level that broke the depth limit and where", () => {
    expect(scan("[[[[[]]]]]").violation).toEqual({ kind: "depth", depth: 5, offset: 4 });
  });

  it("counts objects and arrays together towards depth", () => {
    expect(scan('[{"a":[{"b":[]}]}]').violation).toMatchObject({ kind: "depth", depth: 5 });
    expect(scan('{"a":{"a":{"a":{"a":{}}}}}').violation).toMatchObject({ kind: "depth", depth: 5 });
  });

  it("reports an array that has one element too many", () => {
    // The offset is the comma that proves the fourth element exists.
    expect(scan("[1,2,3,4]").violation).toEqual({ kind: "array_length", length: 4, offset: 6 });
  });

  it("reports an object that has one member too many", () => {
    expect(scan('{"a":1,"b":2,"c":3,"d":4}').violation).toMatchObject({ kind: "object_members", length: 4 });
  });

  it("measures each container on its own", () => {
    expect(scan("[[1,2,3,4]]").violation).toMatchObject({ kind: "array_length" });
    expect(scan('[{"a":1,"b":2,"c":3,"d":4}]').violation).toMatchObject({ kind: "object_members" });
  });
});

describe("strings", () => {
  it("ignores brackets, braces and commas inside them", () => {
    expect(scan(`{"a":"${"[".repeat(50)}"}`).violation).toBeUndefined();
    expect(scan(`["${",".repeat(50)}"]`).violation).toBeUndefined();
    expect(scan(`["${"{".repeat(50)}","${"]".repeat(50)}"]`).violation).toBeUndefined();
  });

  it("is not fooled by an escaped quote that would end the string early", () => {
    expect(scan('{"a":"say \\"[[[[[[[[[[\\" now"}').violation).toBeUndefined();
  });

  it("is not fooled by an escaped backslash that does end the string", () => {
    // The string is a single backslash; the nine brackets after it are real.
    expect(scan('["\\\\",[[[[[[[[[]]]]]]]]]').violation).toMatchObject({ kind: "depth" });
  });

  it("copes with a string that never ends", () => {
    expect(scan('["unterminated [[[[[[[[[[[[').violation).toBeUndefined();
    expect(scan('["ends in a backslash\\').violation).toBeUndefined();
  });
});

describe("hostile and malformed input", () => {
  it("does not throw on stray closers or commas, and does not go negative", () => {
    expect(scan("]]]]}}}},,,,").violation).toBeUndefined();
    expect(scan("]]][[[[").violation).toBeUndefined(); // depth 4 after the strays: still fine
    expect(scan("]]][[[[[").violation).toMatchObject({ kind: "depth" });
  });

  it("gives up at the first violation, so a million levels cost five characters", () => {
    expect(scan("[".repeat(1_000_000))).toMatchObject({ violation: { kind: "depth" }, scanned: 5 });
    expect(scan('{"a":'.repeat(1_000_000)).scanned).toBeLessThan(40);
  });

  it("gives up early on a huge array too", () => {
    const result = scan(`[${"0,".repeat(1_000_000)}0]`);
    expect(result.violation).toMatchObject({ kind: "array_length" });
    expect(result.scanned).toBeLessThan(10);
  });

  it("stays linear on a large valid document", () => {
    const wide = { maxDepth: 32, maxArrayLength: 100_000, maxObjectKeys: 100_000 };
    const text = JSON.stringify(Array.from({ length: 50_000 }, (_, i) => ({ id: i, tags: ["a", "b"], note: "x".repeat(10) })));
    expect(text.length).toBeGreaterThan(2_000_000);
    const started = performance.now();
    expect(scan(text, wide).violation).toBeUndefined();
    expect(performance.now() - started).toBeLessThan(1_000);
  });

  it("never throws, and never claims to have read more than there is", () => {
    fc.assert(
      fc.property(fc.string({ unit: "binary", maxLength: 300 }), fc.string({ maxLength: 300 }), (a, b) => {
        for (const text of [a, b, `[${a}`, `{"k":${b}`]) {
          const result = scan(text);
          expect(result.scanned).toBeLessThanOrEqual(text.length);
        }
      }),
    );
  });
});

/** The same measurements, taken the slow and obvious way, on a parsed value. */
function measure(value: unknown): { depth: number; widestArray: number; widestObject: number } {
  if (Array.isArray(value)) {
    const children = value.map(measure);
    return {
      depth: 1 + Math.max(0, ...children.map((c) => c.depth)),
      widestArray: Math.max(value.length, ...children.map((c) => c.widestArray)),
      widestObject: Math.max(0, ...children.map((c) => c.widestObject)),
    };
  }
  if (typeof value === "object" && value !== null) {
    const members = Object.values(value);
    const children = members.map(measure);
    return {
      depth: 1 + Math.max(0, ...children.map((c) => c.depth)),
      widestArray: Math.max(0, ...children.map((c) => c.widestArray)),
      widestObject: Math.max(members.length, ...children.map((c) => c.widestObject)),
    };
  }
  return { depth: 0, widestArray: 0, widestObject: 0 };
}

describe("agreement with a real parser", () => {
  it("flags a valid document exactly when some measure exceeds its limit", () => {
    fc.assert(
      fc.property(
        fc.jsonValue({ maxDepth: 6 }),
        fc.integer({ min: 1, max: 7 }),
        fc.integer({ min: 1, max: 6 }),
        fc.integer({ min: 1, max: 6 }),
        (value, maxDepth, maxArrayLength, maxObjectKeys) => {
          const text = JSON.stringify(value);
          if (text === undefined) return;
          const measured = measure(JSON.parse(text));
          const expected = measured.depth > maxDepth || measured.widestArray > maxArrayLength || measured.widestObject > maxObjectKeys;
          expect(scan(text, { maxDepth, maxArrayLength, maxObjectKeys }).violation !== undefined).toBe(expected);
        },
      ),
      { numRuns: 2_000 },
    );
  });
});

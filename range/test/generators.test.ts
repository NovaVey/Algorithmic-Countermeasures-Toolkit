import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { BodyGen, MAX_GENERATED_LENGTH, generateBody, generatedLength } from "../src/generators";

const gen = (input: unknown): BodyGen => BodyGen.parse(input);

describe("generateBody", () => {
  it("builds nested arrays of exactly the requested depth", () => {
    expect(generateBody(gen({ kind: "nested_array", depth: 1 }))).toBe("[]");
    expect(generateBody(gen({ kind: "nested_array", depth: 3 }))).toBe("[[[]]]");
  });

  it("builds nested objects, with a configurable key", () => {
    expect(generateBody(gen({ kind: "nested_object", depth: 2 }))).toBe('{"a":{"a":null}}');
    expect(generateBody(gen({ kind: "nested_object", depth: 1, key: "k_1" }))).toBe('{"k_1":null}');
  });

  it("builds big arrays of scalars", () => {
    expect(generateBody(gen({ kind: "big_array", length: 0 }))).toBe("[]");
    expect(generateBody(gen({ kind: "big_array", length: 1 }))).toBe("[0]");
    expect(generateBody(gen({ kind: "big_array", length: 3, item: '"x"' }))).toBe('["x","x","x"]');
  });

  it("repeats text between a prefix and a suffix", () => {
    expect(generateBody(gen({ kind: "repeat", text: "ab", times: 3, prefix: "<", suffix: ">" }))).toBe("<ababab>");
  });

  it("is iterative: a million levels is instant and never recurses", () => {
    const body = generateBody(gen({ kind: "nested_array", depth: 1_000_000 }));
    expect(body.length).toBe(2_000_000);
    expect(body.startsWith("[[[")).toBe(true);
  });

  it("produces valid JSON for the shapes that are valid JSON", () => {
    fc.assert(
      fc.property(fc.integer({ min: 1, max: 100 }), fc.constantFrom("0", '"x"', "true", "null"), (n, item) => {
        for (const input of [
          { kind: "nested_array", depth: n },
          { kind: "nested_object", depth: n },
          { kind: "big_array", length: n, item },
        ]) {
          expect(() => JSON.parse(generateBody(gen(input)))).not.toThrow();
        }
      }),
    );
  });

  it("predicts its own length exactly", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 0, max: 200 }),
        fc.constantFrom("0", '"abc"', "false"),
        fc.string({ minLength: 1, maxLength: 5 }),
        fc.string({ maxLength: 5 }),
        fc.string({ maxLength: 5 }),
        (n, item, text, prefix, suffix) => {
          const inputs = [
            { kind: "nested_array", depth: Math.max(1, n) },
            { kind: "nested_object", depth: Math.max(1, n), key: "key" },
            { kind: "big_array", length: n, item },
            { kind: "repeat", text, times: Math.max(1, n), prefix, suffix },
          ];
          for (const input of inputs) {
            const parsed = gen(input);
            expect(generateBody(parsed).length).toBe(generatedLength(parsed));
          }
        },
      ),
    );
  });
});

describe("limits", () => {
  it("refuses to build a body over the cap, before allocating it", () => {
    const tooBig = { kind: "repeat", text: "x", times: MAX_GENERATED_LENGTH + 1, prefix: "", suffix: "" } as BodyGen;
    expect(() => generateBody(tooBig)).toThrow(RangeError);
  });

  it("rejects bad parameters at parse time", () => {
    expect(() => gen({ kind: "nested_array", depth: 0 })).toThrow();
    expect(() => gen({ kind: "nested_array", depth: 1.5 })).toThrow();
    expect(() => gen({ kind: "nested_array", depth: MAX_GENERATED_LENGTH + 1 })).toThrow();
    expect(() => gen({ kind: "big_array", length: 2, item: "{}" })).toThrow(); // not a scalar
    expect(() => gen({ kind: "big_array", length: 2, item: "nope" })).toThrow(); // not JSON
    expect(() => gen({ kind: "nested_object", depth: 2, key: 'a"b' })).toThrow();
    expect(() => gen({ kind: "unknown" })).toThrow();
    expect(() => gen({ kind: "nested_array", depth: 2, extra: true })).toThrow(); // strict
  });
});

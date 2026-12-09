import { describe, expect, it } from "vitest";
import { ENDPOINT_PATHS, MAX_PAYLOAD_LEN, isKnownEndpoint, workFor } from "../src/endpoints";

describe("/search", () => {
  it("tests the caller's pattern against payload_len letters and a bang", () => {
    expect(workFor("/search", { q: "(a+)+$", payload_len: 3 })).toEqual({ regexes: [{ pattern: "(a+)+$", flags: "", input: "aaa!" }] });
  });

  it("runs nothing when there is no usable pattern", () => {
    expect(workFor("/search", {}).regexes).toEqual([]);
    expect(workFor("/search", { q: 5 }).regexes).toEqual([]);
    expect(workFor("/search", null).regexes).toEqual([]);
    expect(workFor("/search", ["q"]).regexes).toEqual([]);
    expect(workFor("/search", undefined).regexes).toEqual([]);
  });

  it("treats a missing or malformed payload_len as zero and clamps a huge one", () => {
    expect(workFor("/search", { q: "x" }).regexes[0]?.input).toBe("!");
    expect(workFor("/search", { q: "x", payload_len: -3 }).regexes[0]?.input).toBe("!");
    expect(workFor("/search", { q: "x", payload_len: 2.5 }).regexes[0]?.input).toBe("!");
    expect(workFor("/search", { q: "x", payload_len: "9" }).regexes[0]?.input).toBe("!");
    expect(workFor("/search", { q: "x", payload_len: 1e12 }).regexes[0]?.input.length).toBe(MAX_PAYLOAD_LEN + 1);
  });

  it("ignores inherited properties", () => {
    const inherited = Object.create({ q: "(a+)+$", payload_len: 40 }) as unknown;
    expect(workFor("/search", inherited).regexes).toEqual([]);
  });
});

describe("/ingest and lookup", () => {
  it("runs no regular expressions", () => {
    expect(workFor("/ingest", { q: "(a+)+$", payload_len: 40 })).toEqual({ regexes: [] });
  });

  it("knows exactly its own endpoints", () => {
    expect(ENDPOINT_PATHS).toEqual(["/ingest", "/search", "/tool-call"]);
    expect(isKnownEndpoint("/search")).toBe(true);
    for (const path of ["/nope", "", "__proto__", "constructor", "toString", "hasOwnProperty"]) {
      expect(isKnownEndpoint(path)).toBe(false);
      expect(() => workFor(path, {})).toThrow(/unknown endpoint/);
    }
  });
});

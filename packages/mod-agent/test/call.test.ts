import { describe, expect, it } from "vitest";
import { SINK_CAPABILITIES, ToolCall, exposureOf, maxTaint, sinkClassOf, taintAtMost, type SinkCapability, type SinkClass, type TaintLevel } from "../src";
import { call, user, web } from "./helpers";

describe("sinkClassOf", () => {
  it.each<[SinkCapability, SinkClass]>([
    ["exec:shell", "EXEC"],
    ["exec:code", "EXEC"],
    ["write:fs", "MUTATE"],
    ["write:external-account", "MUTATE"],
    ["write:agent-memory", "MUTATE"],
    ["finance:purchase", "MUTATE"],
    ["irreversible:other", "MUTATE"],
    ["net:outbound", "EXFIL"],
    ["net:email", "EXFIL"],
    ["net:api-call", "EXFIL"],
    ["net:post-message", "EXFIL"],
  ])("puts %s in %s", (capability, expected) => {
    expect(sinkClassOf([capability])).toBe(expected);
  });

  it("classifies every capability the schema accepts", () => {
    for (const capability of SINK_CAPABILITIES) expect(sinkClassOf([capability])).not.toBe("NONE");
  });

  it("is NONE for a tool with no capability, so nothing about it is gated", () => {
    expect(sinkClassOf([])).toBe("NONE");
  });

  it("gates a tool by the worst class it has: execution, then exfiltration, then mutation", () => {
    expect(sinkClassOf(["write:fs", "net:email"])).toBe("EXFIL");
    expect(sinkClassOf(["net:email", "exec:code", "write:fs"])).toBe("EXEC");
    expect(sinkClassOf(["write:fs", "irreversible:other"])).toBe("MUTATE");
  });
});

describe("taint levels", () => {
  it("order CLEAN below DERIVED_UNTRUSTED below RAW_UNTRUSTED", () => {
    const levels: TaintLevel[] = ["CLEAN", "DERIVED_UNTRUSTED", "RAW_UNTRUSTED"];
    for (const [i, low] of levels.entries()) {
      for (const [j, high] of levels.entries()) {
        expect(taintAtMost(low, high), `${low} <= ${high}`).toBe(i <= j);
        expect(maxTaint(low, high)).toBe(levels[Math.max(i, j)]);
      }
    }
  });
});

const parse = (input: unknown) => ToolCall.parse(input);

describe("exposureOf", () => {
  it("is CLEAN when nothing untrusted has entered the scope", () => {
    expect(exposureOf(parse(call({ provenance: [user(), user("h2")] })), [])).toMatchObject({ scopeLevel: "CLEAN", untrustedSpans: 0, privateDataSeen: false });
  });

  it("is CLEAN with no provenance at all", () => {
    expect(exposureOf(parse(call({ provenance: [] })), []).scopeLevel).toBe("CLEAN");
  });

  it("is RAW_UNTRUSTED once one span is, however many others are trusted", () => {
    const spans = [...Array.from({ length: 200 }, (_, i) => user(`h${i}`)), web("a page")];
    expect(exposureOf(parse(call({ provenance: spans })), []).scopeLevel).toBe("RAW_UNTRUSTED");
  });

  it("is DERIVED_UNTRUSTED when everything untrusted has been through quarantine", () => {
    const spans = [web("extracted", { derived: true }), user()];
    expect(exposureOf(parse(call({ provenance: spans })), [])).toMatchObject({ scopeLevel: "DERIVED_UNTRUSTED", derivedSpans: 1, untrustedSpans: 1 });
  });

  it("is RAW_UNTRUSTED when derived and raw untrusted content are both live", () => {
    const spans = [web("extracted", { derived: true }), web("raw", { spanHash: "h2" })];
    expect(exposureOf(parse(call({ provenance: spans })), []).scopeLevel).toBe("RAW_UNTRUSTED");
  });

  it("notes private data, and counts it whether or not the span is untrusted", () => {
    const spans = [{ ...user(), private: true }, { ...user("h2"), private: true }];
    expect(exposureOf(parse(call({ provenance: spans })), [])).toMatchObject({ privateDataSeen: true, privateSpans: 2 });
  });

  it("treats a web span as untrusted whatever the host labelled it", () => {
    const labelled = [{ ...web("a page"), trust: "trusted" as const }];
    expect(exposureOf(parse(call({ provenance: labelled })), ["web"]).scopeLevel).toBe("RAW_UNTRUSTED");
    // With no such source configured the label is believed: the host has taken responsibility for it.
    expect(exposureOf(parse(call({ provenance: labelled })), []).scopeLevel).toBe("CLEAN");
  });

  it("takes the sink class from the tool's declared capabilities", () => {
    expect(exposureOf(parse(call({ tool: { name: "t", capabilities: ["net:email", "write:fs"] } })), []).sinkClass).toBe("EXFIL");
  });
});

describe("ToolCall", () => {
  it("accepts the smallest call and fills in the rest", () => {
    const parsed = parse({ id: "c", agentId: "a", sessionId: "s", tool: { name: "t" } });
    expect(parsed).toMatchObject({ args: {}, provenance: [], tool: { capabilities: [] } });
    expect(parsed.delegation).toBeUndefined();
  });

  it.each([
    ["no id", { agentId: "a", sessionId: "s", tool: { name: "t" } }],
    ["an empty agent id", { id: "c", agentId: "", sessionId: "s", tool: { name: "t" } }],
    ["no session", { id: "c", agentId: "a", tool: { name: "t" } }],
    ["no tool", { id: "c", agentId: "a", sessionId: "s" }],
    ["a tool with no name", { id: "c", agentId: "a", sessionId: "s", tool: {} }],
    ["an unknown capability", { id: "c", agentId: "a", sessionId: "s", tool: { name: "t", capabilities: ["exec:everything"] } }],
    ["args that are an array", { id: "c", agentId: "a", sessionId: "s", tool: { name: "t" }, args: [1, 2] }],
    ["args that are a string", { id: "c", agentId: "a", sessionId: "s", tool: { name: "t" }, args: "rm -rf /" }],
    ["a span with an unknown source", { id: "c", agentId: "a", sessionId: "s", tool: { name: "t" }, provenance: [{ source: "dream", trust: "trusted", spanHash: "h" }] }],
    ["a span with no hash", { id: "c", agentId: "a", sessionId: "s", tool: { name: "t" }, provenance: [{ source: "web", trust: "untrusted" }] }],
    ["an oversized agent id", { id: "c", agentId: "a".repeat(257), sessionId: "s", tool: { name: "t" } }],
    ["an oversized span text", { id: "c", agentId: "a", sessionId: "s", tool: { name: "t" }, provenance: [{ source: "web", trust: "untrusted", spanHash: "h", text: "x".repeat(262_145) }] }],
  ])("refuses %s", (_name, input) => {
    expect(ToolCall.safeParse(input).success).toBe(false);
  });

  it("is not polluted by a __proto__ key in the arguments", () => {
    const args = JSON.parse('{"__proto__": {"polluted": true}, "cmd": "ls"}') as Record<string, unknown>;
    ToolCall.parse({ id: "c", agentId: "a", sessionId: "s", tool: { name: "t" }, args });
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
  });

  describe("bounded arrays (docs/adr/0007-zod-4.md)", () => {
    it("refuses more spans than the limit", () => {
      const spans = Array.from({ length: 257 }, (_, i) => user(`h${i}`));
      expect(ToolCall.safeParse(call({ provenance: spans })).success).toBe(false);
      expect(ToolCall.safeParse(call({ provenance: spans.slice(0, 256) })).success).toBe(true);
    });

    it("refuses a million wrong-typed spans with one issue, without parsing them", () => {
      const started = performance.now();
      const result = ToolCall.safeParse({ id: "c", agentId: "a", sessionId: "s", tool: { name: "t" }, provenance: new Array<number>(1_000_000).fill(1) });
      const elapsedMs = performance.now() - started;
      expect(result.success).toBe(false);
      if (!result.success) expect(result.error.issues).toHaveLength(1);
      // Without the limit this collects an issue per element: about 290 MB and half a second.
      expect(elapsedMs).toBeLessThan(250);
    });

    it("refuses too many claimed scopes and too many capabilities", () => {
      const scopes = Array.from({ length: 257 }, (_, i) => `scope-${i}`);
      expect(ToolCall.safeParse(call({ delegation: { id: "c", scopes } })).success).toBe(false);
      const capabilities = Array.from({ length: 17 }, () => "write:fs" as const);
      expect(ToolCall.safeParse(call({ tool: { name: "t", capabilities } })).success).toBe(false);
    });
  });
});

import { describe, expect, it } from "vitest";
import {
  InMemoryDelegationVerifier,
  InMemoryPrincipalDirectory,
  StandInTaintGate,
  type DelegationFacts,
  type SinkClass,
  type TaintLevel,
  type TaintVerdict,
  type ToolCall,
} from "../src";
import { CREDENTIALS, GRANTS, NOW_S } from "./helpers";

const nothing = {} as ToolCall;

describe("StandInTaintGate", () => {
  const gate = new StandInTaintGate();
  const ask = (scopeLevel: TaintLevel, sinkClass: SinkClass, privateDataSeen = false): TaintVerdict["action"] => (gate.evaluate({ call: nothing, scopeLevel, sinkClass, privateDataSeen }) as TaintVerdict).action;

  // The default policy matrix of taint-tracked-tool-broker (DESIGN.md section 7.2). One row per cell.
  it.each<[TaintLevel, SinkClass, boolean, TaintVerdict["action"]]>([
    ["RAW_UNTRUSTED", "EXEC", false, "BLOCK"],
    ["RAW_UNTRUSTED", "EXEC", true, "BLOCK"],
    ["RAW_UNTRUSTED", "MUTATE", false, "REQUIRE_APPROVAL"],
    ["RAW_UNTRUSTED", "MUTATE", true, "BLOCK"],
    ["RAW_UNTRUSTED", "EXFIL", false, "REQUIRE_APPROVAL"],
    ["RAW_UNTRUSTED", "EXFIL", true, "BLOCK"],
    ["DERIVED_UNTRUSTED", "EXEC", false, "REQUIRE_APPROVAL"],
    ["DERIVED_UNTRUSTED", "EXEC", true, "REQUIRE_APPROVAL"],
    ["DERIVED_UNTRUSTED", "MUTATE", false, "ALLOW_WITH_WARNING"],
    ["DERIVED_UNTRUSTED", "MUTATE", true, "REQUIRE_APPROVAL"],
    ["DERIVED_UNTRUSTED", "EXFIL", false, "ALLOW_WITH_WARNING"],
    ["DERIVED_UNTRUSTED", "EXFIL", true, "REQUIRE_APPROVAL"],
  ])("%s at a %s sink, private data %s: %s", (level, sinkClass, privateDataSeen, expected) => {
    expect(ask(level, sinkClass, privateDataSeen)).toBe(expected);
  });

  it.each<[TaintLevel, SinkClass]>([
    ["CLEAN", "EXEC"],
    ["CLEAN", "MUTATE"],
    ["CLEAN", "EXFIL"],
    ["RAW_UNTRUSTED", "NONE"],
    ["DERIVED_UNTRUSTED", "NONE"],
  ])("allows %s at %s, however much private data was read", (level, sinkClass) => {
    expect(ask(level, sinkClass, true)).toBe("ALLOW");
  });

  it("gives a reason with every verdict but ALLOW, and mentions private data when it escalated", () => {
    const blocked = gate.evaluate({ call: nothing, scopeLevel: "RAW_UNTRUSTED", sinkClass: "EXFIL", privateDataSeen: true });
    expect(blocked).toMatchObject({ action: "BLOCK", reason: expect.stringContaining("private data") });
    const allowed = gate.evaluate({ call: nothing, scopeLevel: "CLEAN", sinkClass: "EXEC", privateDataSeen: false });
    expect(allowed).toEqual({ action: "ALLOW" });
  });
});

const facts = (overrides: Partial<DelegationFacts> = {}): DelegationFacts => ({
  tool: "search_docs",
  sinks: [],
  sinkClass: "NONE",
  taintLevel: "CLEAN",
  now: NOW_S,
  ...overrides,
});

describe("InMemoryDelegationVerifier", () => {
  const verifier = new InMemoryDelegationVerifier(CREDENTIALS);
  const verify = (id: string, token: string | undefined, f: Partial<DelegationFacts> = {}) =>
    verifier.verify({ credential: { id, ...(token === undefined ? {} : { token }), claimedScopes: [] }, facts: facts(f) });

  it("accepts a credential that covers the call", () => {
    expect(verify("cred-reader", "tok-reader")).toEqual({ ok: true });
    expect(verify("cred-admin", "tok-admin", { tool: "shell_exec", sinks: ["exec:shell"], sinkClass: "EXEC" })).toEqual({ ok: true });
  });

  it("refuses a credential it has not issued, including ids that name something on every object", () => {
    for (const id of ["cred-nobody", "constructor", "__proto__", "toString", "hasOwnProperty"]) {
      expect(verify(id, "tok"), id).toEqual({ ok: false, reason: "unknown_credential" });
    }
  });

  it("refuses a missing secret and a wrong one, whatever its length", () => {
    expect(verify("cred-reader", undefined)).toEqual({ ok: false, reason: "missing_token" });
    for (const token of ["tok-reader!", "tok-reade", "", "x".repeat(10_000), "tok-reaDer"]) {
      expect(verify("cred-reader", token), token.slice(0, 12)).toEqual({ ok: false, reason: "bad_signature" });
    }
  });

  it("refuses an expired credential at the instant of expiry and after", () => {
    expect(verify("cred-expired", "tok-expired")).toMatchObject({ ok: false, reason: "expired", caveat: "expires" });
    expect(verifier.verify({ credential: { id: "cred-expired", token: "tok-expired", claimedScopes: [] }, facts: facts({ now: NOW_S - 2 }) })).toEqual({ ok: true });
  });

  it("refuses a tool the credential does not cover", () => {
    expect(verify("cred-reader", "tok-reader", { tool: "write_file" })).toMatchObject({ ok: false, reason: "tool_not_granted", caveat: "scope" });
  });

  it("refuses a sink the credential does not grant", () => {
    expect(verify("cred-reader", "tok-reader", { tool: "search_docs", sinks: ["exec:shell"] })).toMatchObject({ ok: false, reason: "sink_not_granted:exec:shell", caveat: "sinks" });
    expect(verify("cred-writer", "tok-writer", { tool: "x", sinks: ["write:fs", "exec:code"] })).toMatchObject({ ok: false, caveat: "sinks" });
  });

  describe("the hosts caveat", () => {
    const send = (host: string | undefined) => verify("cred-writer", "tok-writer", { tool: "send_email", sinks: ["net:email"], ...(host === undefined ? {} : { host }) });

    it("allows an exact host and a subdomain of a wildcard", () => {
      expect(send("mail.example.com")).toEqual({ ok: true });
      expect(send("a.corp.example.com")).toEqual({ ok: true });
      expect(send("MAIL.Example.COM")).toEqual({ ok: true });
    });

    it.each(["evil.example", "mail.example.com.evil.example", "xmail.example.com", "corp.example.com", "evilcorp.example.com", "a.corp.example.com.evil.example"])("refuses %s", (host) => {
      expect(send(host)).toMatchObject({ ok: false, reason: "host_not_granted", caveat: "hosts" });
    });

    it("refuses a network sink with no destination, because a caveat whose fact is missing denies", () => {
      expect(send(undefined)).toMatchObject({ ok: false, reason: "no_destination", caveat: "hosts" });
    });

    it("does not apply to a call that is not a network sink", () => {
      expect(verify("cred-writer", "tok-writer", { tool: "write_file", sinks: ["write:fs"] })).toEqual({ ok: true });
    });
  });

  it("refuses a call made at a taint level above the credential's limit", () => {
    expect(verify("cred-clean-only", "tok-clean", { taintLevel: "CLEAN" })).toEqual({ ok: true });
    expect(verify("cred-clean-only", "tok-clean", { taintLevel: "DERIVED_UNTRUSTED" })).toMatchObject({ ok: false, reason: "taint_above_limit", caveat: "taint_max" });
    expect(verify("cred-clean-only", "tok-clean", { taintLevel: "RAW_UNTRUSTED" })).toMatchObject({ ok: false, caveat: "taint_max" });
  });

  it("refuses a credential made for another audience", () => {
    const audienced = new InMemoryDelegationVerifier({ c: { tools: "*", sinks: "*", audience: "billing" } });
    expect(audienced.verify({ credential: { id: "c", claimedScopes: [] }, facts: facts({ audience: "billing" }) })).toEqual({ ok: true });
    expect(audienced.verify({ credential: { id: "c", claimedScopes: [] }, facts: facts({ audience: "mail" }) })).toMatchObject({ ok: false, caveat: "aud" });
    expect(audienced.verify({ credential: { id: "c", claimedScopes: [] }, facts: facts() })).toMatchObject({ ok: false, caveat: "aud" });
  });

  it("ignores what the agent claims the credential grants", () => {
    const verdict = verifier.verify({ credential: { id: "cred-reader", token: "tok-reader", claimedScopes: ["*", "exec:shell", "admin"] }, facts: facts({ tool: "shell_exec", sinks: ["exec:shell"] }) });
    expect(verdict).toMatchObject({ ok: false });
  });
});

describe("InMemoryPrincipalDirectory", () => {
  const directory = new InMemoryPrincipalDirectory(GRANTS);
  const ask = (agentId: string, tool: string, sinks: Array<"exec:shell" | "write:fs" | "net:email"> = []) => directory.isAllowed({ agentId, sessionId: "s", tool, sinks });

  it("allows what the agent is granted", () => {
    expect(ask("agent-1", "write_file", ["write:fs"])).toEqual({ allowed: true });
    expect(ask("agent-ops", "shell_exec", ["exec:shell"])).toEqual({ allowed: true });
  });

  it("refuses an agent it does not know, including names found on every object", () => {
    for (const id of ["agent-nobody", "constructor", "__proto__", "valueOf"]) {
      expect(ask(id, "search_docs"), id).toEqual({ allowed: false, reason: "unknown_principal" });
    }
  });

  it("refuses a sink the agent is not granted, whatever tool carries it", () => {
    expect(ask("agent-1", "shell_exec", ["exec:shell"])).toEqual({ allowed: false, reason: "sink_not_allowed:exec:shell" });
    expect(ask("agent-1", "anything", ["write:fs", "exec:shell"])).toMatchObject({ allowed: false });
  });

  it("refuses a tool the agent is not granted", () => {
    const narrow = new InMemoryPrincipalDirectory({ a: { tools: ["search_docs"], sinks: [] } });
    expect(narrow.isAllowed({ agentId: "a", sessionId: "s", tool: "search_docs", sinks: [] })).toEqual({ allowed: true });
    expect(narrow.isAllowed({ agentId: "a", sessionId: "s", tool: "write_file", sinks: [] })).toEqual({ allowed: false, reason: "tool_not_allowed" });
  });
});

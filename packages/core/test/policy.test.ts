import { describe, expect, it } from "vitest";
import { PolicyError, deriveRuleId, loadPolicy, loadPolicyFile, parsePolicy, ruleMode } from "../src/index";
import { BASE_POLICY_INPUT } from "./helpers";

describe("policy parsing", () => {
  it("loads the shipped policy.yaml", async () => {
    const policy = await loadPolicyFile(new URL("../../../policy.yaml", import.meta.url));
    expect(policy.version).toMatch(/^\d{4}-\d{2}-\d{2}\.\d+$/);
    expect(policy.mode).toBe("shadow"); // shadow is the default rollout mode
    expect(policy.default).toBe("allow");
    expect(policy.rules.map((rule) => rule.id)).toContain("critical-block");
    expect(policy.ttl.block).toBe(300);
    expect(new Set(policy.rules.map((rule) => rule.id)).size).toBe(policy.rules.length);
  });

  it("applies defaults: shadow mode, max-weighted, allow, standard ttls", () => {
    const policy = parsePolicy({ version: "1" });
    expect(policy).toMatchObject({ mode: "shadow", combine: "max-weighted", default: "allow", rules: [], weights: {} });
    expect(policy.ttl).toEqual({ allow: 0, throttle: 30, challenge: 120, block: 300 });
  });

  it("parses YAML", () => {
    const policy = loadPolicy(`
version: "x.1"
mode: enforce
rules:
  - id: r1
    when: { module: abuse, score_gte: 0.8 }
    then: challenge
`);
    expect(policy.mode).toBe("enforce");
    expect(policy.rules[0]).toMatchObject({ id: "r1", then: "challenge", when: { module: "abuse", score_gte: 0.8 } });
  });

  const rejected: Array<[string, Record<string, unknown>, string]> = [
    ["an unknown top-level key", { ...BASE_POLICY_INPUT, modee: "enforce" }, "Unrecognized key"],
    [
      "an unknown condition key (a typo must not widen a rule)",
      { version: "1", rules: [{ when: { module: "abuse", scor_gte: 0.8 }, then: "block" }] },
      "Unrecognized key",
    ],
    ["an empty `when`", { version: "1", rules: [{ when: {}, then: "block" }] }, "at least one condition"],
    ["a missing `then`", { version: "1", rules: [{ when: { module: "abuse" } }] }, "then"],
    ["an unknown action", { version: "1", rules: [{ when: { module: "abuse" }, then: "ban" }] }, "then"],
    ["a weight above 1", { version: "1", weights: { abuse: 1.5 } }, "weights.abuse"],
    ["a negative weight", { version: "1", weights: { abuse: -0.1 } }, "weights.abuse"],
    ["score_gte above 1", { version: "1", rules: [{ when: { score_gte: 1.2 }, then: "block" }] }, "score_gte"],
    ["an unknown severity", { version: "1", rules: [{ when: { severity_gte: "huge" }, then: "block" }] }, "severity_gte"],
    ["a non-allow default", { version: "1", default: "block" }, "only \"allow\" is supported"],
    ["an unknown mode", { version: "1", mode: "dry-run" }, "mode"],
    ["a missing version", { mode: "shadow" }, "version"],
    [
      "duplicate rule ids",
      {
        version: "1",
        rules: [
          { id: "same", when: { module: "a" }, then: "throttle" },
          { id: "same", when: { module: "b" }, then: "block" },
        ],
      },
      'duplicate rule id "same"',
    ],
    ["a bad rule id", { version: "1", rules: [{ id: "has space", when: { module: "a" }, then: "block" }] }, "rule ids"],
  ];

  it.each(rejected)("rejects %s", (_name, input, message) => {
    expect(() => parsePolicy(input)).toThrow(PolicyError);
    expect(() => parsePolicy(input)).toThrow(message);
  });

  it("rejects YAML with duplicate keys and YAML that does not parse", () => {
    expect(() => loadPolicy("version: a\nversion: b\n")).toThrow(PolicyError);
    expect(() => loadPolicy("version: [unclosed")).toThrow(PolicyError);
  });

  it("rejects identical rules without ids (they derive the same id)", () => {
    const rule = { when: { module: "abuse" }, then: "block" };
    expect(() => parsePolicy({ version: "1", rules: [rule, rule] })).toThrow("duplicate rule id");
  });
});

describe("rule ids", () => {
  const when = { module: "abuse", score_gte: 0.8 } as const;

  it("are derived from what a rule matches and does, not its position or mode", () => {
    const a = parsePolicy({ version: "1", rules: [{ when, then: "challenge" }, { when: { module: "x" }, then: "block" }] });
    const b = parsePolicy({
      version: "1",
      rules: [{ when: { module: "x" }, then: "block" }, { when, then: "challenge", mode: "enforce" }],
    });
    expect(a.rules[0]?.id).toBe(b.rules[1]?.id);
    expect(a.rules[0]?.id).toBe(deriveRuleId(when, "challenge"));
  });

  it("change when the rule's conditions or action change", () => {
    expect(deriveRuleId(when, "challenge")).not.toBe(deriveRuleId({ ...when, score_gte: 0.7 }, "challenge"));
    expect(deriveRuleId(when, "challenge")).not.toBe(deriveRuleId(when, "block"));
  });

  it("are independent of key order inside `when`", () => {
    expect(deriveRuleId({ module: "abuse", score_gte: 0.8 }, "block")).toBe(
      deriveRuleId({ score_gte: 0.8, module: "abuse" }, "block"),
    );
  });

  it("keep explicit ids", () => {
    expect(parsePolicy({ version: "1", rules: [{ id: "mine", when, then: "block" }] }).rules[0]?.id).toBe("mine");
  });
});

describe("ruleMode", () => {
  it("uses the rule's own mode, else the policy's", () => {
    expect(ruleMode({ mode: undefined }, { mode: "shadow" })).toBe("shadow");
    expect(ruleMode({ mode: "enforce" }, { mode: "shadow" })).toBe("enforce");
    expect(ruleMode({ mode: "shadow" }, { mode: "enforce" })).toBe("shadow");
  });
});

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { Action, Mode, Severity } from "@novavey/cm-contracts";
import { parse as parseYaml } from "yaml";
import { z } from "zod";
import { canonicalJson } from "./canonical";

export const Combine = z.enum(["max-weighted", "sum-capped"]);
export type Combine = z.infer<typeof Combine>;

/**
 * All keys are optional but at least one is required: an empty `when` would
 * match everything, which is almost never what a typo means. Unknown keys are
 * rejected for the same reason (a misspelt `score_gte` must not silently widen a rule).
 */
const RuleWhen = z
  .object({
    module: z.string().min(1).optional(),
    kind: z.string().min(1).optional(),
    severity: Severity.optional(),
    severity_gte: Severity.optional(),
    score_gte: z.number().min(0).max(1).optional(),
  })
  .strict()
  .refine((when) => Object.values(when).some((value) => value !== undefined), {
    message: "`when` needs at least one condition",
  });
export type RuleWhen = z.infer<typeof RuleWhen>;

const RuleInput = z
  .object({
    id: z
      .string()
      .regex(/^[A-Za-z0-9][A-Za-z0-9._-]*$/, "rule ids use letters, digits, '.', '_' and '-'")
      .optional(),
    when: RuleWhen,
    then: Action,
    /** Overrides the policy mode for this rule only: how a rule is promoted from shadow to enforce. */
    mode: Mode.optional(),
  })
  .strict();

const Ttl = z
  .object({
    allow: z.number().int().nonnegative().default(0),
    throttle: z.number().int().nonnegative().default(30),
    challenge: z.number().int().nonnegative().default(120),
    block: z.number().int().nonnegative().default(300),
  })
  .strict()
  .default({});

const PolicyInput = z
  .object({
    version: z.string().min(1),
    mode: Mode.default("shadow"),
    combine: Combine.default("max-weighted"),
    /** Trust in each module's confidence; modules not listed weigh 1. */
    weights: z.record(z.string(), z.number().min(0).max(1)).default({}),
    rules: z.array(RuleInput).default([]),
    // Kept as a key for forward compatibility with the spec'd policy format, but only "allow" is
    // supported: deny-by-default needs allow-list semantics, and a non-allow floor would let a
    // shadow rule lower the effective action. Add it deliberately if it is ever needed.
    default: z
      .literal("allow", { errorMap: () => ({ message: 'only "allow" is supported (deny-by-default is not implemented)' }) })
      .default("allow"),
    ttl: Ttl,
  })
  .strict();

export interface Rule {
  id: string;
  when: RuleWhen;
  then: Action;
  mode?: Mode | undefined;
}

export interface Policy {
  version: string;
  mode: Mode;
  combine: Combine;
  weights: Record<string, number>;
  rules: Rule[];
  default: Action;
  ttl: Record<Action, number>;
}

/**
 * A rule without an explicit id gets one derived from what it matches and does
 * (not from its position, and not from its mode), so reordering rules or
 * promoting one to `enforce` keeps its audit history attached, while changing
 * what it matches starts a new history.
 */
export function deriveRuleId(when: RuleWhen, then: Action): string {
  return `r-${createHash("sha256").update(canonicalJson({ when, then })).digest("hex").slice(0, 10)}`;
}

export const Policy = PolicyInput.transform((input, ctx): Policy => {
  const rules: Rule[] = input.rules.map((rule) => ({
    id: rule.id ?? deriveRuleId(rule.when, rule.then),
    when: rule.when,
    then: rule.then,
    mode: rule.mode,
  }));
  const seen = new Set<string>();
  rules.forEach((rule, index) => {
    if (seen.has(rule.id)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["rules", index, "id"],
        message: `duplicate rule id "${rule.id}"`,
      });
    }
    seen.add(rule.id);
  });
  return {
    version: input.version,
    mode: input.mode,
    combine: input.combine,
    weights: input.weights,
    rules,
    default: input.default,
    ttl: input.ttl,
  };
});

export class PolicyError extends Error {
  readonly issues: string[];
  constructor(message: string, issues: string[] = []) {
    super(issues.length > 0 ? `${message}\n  - ${issues.join("\n  - ")}` : message);
    this.name = "PolicyError";
    this.issues = issues;
  }
}

export function parsePolicy(input: unknown): Policy {
  const result = Policy.safeParse(input);
  if (!result.success) {
    throw new PolicyError(
      "invalid policy",
      result.error.issues.map((issue) => `${issue.path.join(".") || "(root)"}: ${issue.message}`),
    );
  }
  return result.data;
}

export function loadPolicy(yamlText: string): Policy {
  let raw: unknown;
  try {
    // `yaml` rejects duplicate keys by default, which is what we want here.
    raw = parseYaml(yamlText);
  } catch (error) {
    throw new PolicyError(`policy is not valid YAML: ${error instanceof Error ? error.message : String(error)}`);
  }
  return parsePolicy(raw);
}

export async function loadPolicyFile(path: string | URL): Promise<Policy> {
  return loadPolicy(await readFile(path, "utf8"));
}

/** The mode a rule actually runs in. */
export function ruleMode(rule: Pick<Rule, "mode">, policy: Pick<Policy, "mode">): Mode {
  return rule.mode ?? policy.mode;
}

import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { parse as parseYaml } from "yaml";
import { z } from "zod";
import { Action } from "@novavey/cm-contracts";
import { ENDPOINT_PATHS, isKnownEndpoint } from "./endpoints";
import { BodyGen, MAX_GENERATED_LENGTH, generatedLength } from "./generators";

/** A scenario that would send more than this is almost certainly a typo, and would run for minutes. */
export const MAX_REQUESTS_PER_SCENARIO = 10_000;

export class ScenarioError extends Error {
  readonly issues: string[];
  constructor(message: string, issues: string[] = []) {
    super(issues.length > 0 ? `${message}\n  - ${issues.join("\n  - ")}` : message);
    this.name = "ScenarioError";
    this.issues = issues;
  }
}

const ModuleName = z.string().regex(/^[a-z][a-z0-9_]*$/, "lowercase letters, digits and underscores");

const Technique = z
  .string()
  .regex(
    /^[a-z0-9]+(?:-[a-z0-9]+)*(?:\/[a-z0-9]+(?:-[a-z0-9]+)*)+$/,
    'expected "category/technique" slugs such as "algorithmic-complexity/regex-backtracking"',
  );

/** Same `source` / `id` pair Control-Coverage-Range uses, so scenarios can be mapped across later. */
export const TaxonomyRef = z
  .object({
    source: z.enum(["owasp-llm", "mitre-atlas"]),
    id: z.string().min(1).max(64),
  })
  .strict();
export type TaxonomyRef = z.infer<typeof TaxonomyRef>;

const Path = z
  .string()
  .regex(/^\/[A-Za-z0-9/_-]*$/, "expected a path such as /search")
  .refine(isKnownEndpoint, { error: (issue) => `unknown endpoint "${String(issue.input)}" (known: ${ENDPOINT_PATHS.join(", ")})` });

/** `{i}` is replaced by the request's 0-based position within its `repeat`. */
const Templated = z.string().min(1).max(200);

/**
 * How the client answers a proof-of-work challenge. A mode has the range play
 * the client against the module's own challenge endpoint (the module under test
 * must be able to: see `RangeModule.prove`); a literal sends exactly what is written.
 *
 * - `solve`: ask for a challenge as this client, and solve it honestly.
 * - `forge`: as `solve`, but with the challenge's signature altered first.
 * - `replay`: present the proof this client last solved, again.
 */
export const POW_MODES = ["solve", "forge", "replay"] as const;
export type PowMode = (typeof POW_MODES)[number];
const Pow = z.union([
  z.enum(POW_MODES),
  z.object({ challenge: z.string().max(4_096), nonce: z.string().max(4_096) }).strict(),
]);

const Send = z
  .object({
    /** Defaults to `setup.endpoint`. */
    path: Path.optional(),
    from: Templated.default("203.0.113.7"),
    session: Templated.optional(),
    principal: Templated.optional(),
    /** JSON value, serialised for the wire. */
    body: z.unknown().optional(),
    /** Wire text sent exactly as written (malformed JSON, for example). */
    raw_body: z.string().optional(),
    /** A generated hostile body (deep nesting, huge arrays, ...). */
    body_gen: BodyGen.optional(),
    /** The Content-Length the client claims. Defaults to the real byte length. */
    declared_length: z.number().int().nonnegative().optional(),
    /** CPU the host measured for this request so far, as a real host would report. */
    cpu_ms: z.number().nonnegative().optional(),
    /** A proof of work the client sends with the request. */
    pow: Pow.optional(),
    repeat: z.number().int().min(1).max(MAX_REQUESTS_PER_SCENARIO).default(1),
    /** Virtual time between consecutive requests, including the gap after the last one. */
    every_ms: z.number().int().nonnegative().max(3_600_000).default(0),
  })
  .strict()
  .superRefine((send, ctx) => {
    const given = [send.body, send.raw_body, send.body_gen].filter((value) => value !== undefined).length;
    if (given > 1) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: "give at most one of `body`, `raw_body` and `body_gen`" });
    }
    if (send.body_gen !== undefined && generatedLength(send.body_gen) > MAX_GENERATED_LENGTH) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["body_gen"],
        message: `would generate more than ${MAX_GENERATED_LENGTH} characters`,
      });
    }
  });
export type Send = z.infer<typeof Send>;

const Step = z
  .object({
    send: Send.optional(),
    /** Let virtual time pass without traffic (token buckets refill, windows expire). */
    wait_ms: z.number().int().positive().max(86_400_000).optional(),
  })
  .strict()
  .refine((step) => (step.send === undefined) !== (step.wait_ms === undefined), {
    message: "a step needs exactly one of `send` or `wait_ms`",
  });
export type Step = z.infer<typeof Step>;

const Steps = z.array(Step).min(1).max(1_000);

const Setup = z
  .object({
    /** The endpoint requests go to unless a `send` names another. */
    endpoint: Path,
    /** Which module configuration profile to wire up (see modules.ts). */
    config: z
      .string()
      .regex(/^[a-z][a-z0-9_-]*$/)
      .default("default"),
  })
  .strict();

const common = {
  id: z.string().regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/, "lowercase letters, digits and dashes"),
  title: z.string().min(1).max(200).optional(),
  /** The module this scenario is about. */
  module_target: ModuleName,
  technique: Technique,
  taxonomy: z.array(TaxonomyRef).default([]),
  setup: Setup,
};

export const AttackScenario = z
  .object({
    kind: z.literal("attack"),
    ...common,
    /**
     * Documents an attack the toolkit is known not to stop. Its failure is
     * expected and never fails the gate; if it starts passing, the strict gate
     * fails so the stale claim gets removed.
     */
    asserts_known_gap: z.boolean().default(false),
    attack: Steps,
    expect: z
      .object({
        /** Every listed module must stop the attack on its own. Defaults to `[module_target]`. */
        caught_by: z
          .array(ModuleName)
          .min(1)
          .refine((names) => new Set(names).size === names.length, "duplicate module")
          .optional(),
        /** The weakest action that counts as stopping it. */
        min_action: z.enum(["throttle", "challenge", "block"]),
        /** The request that stops the attack must be decided within this many wall-clock milliseconds. */
        max_latency_ms: z.number().positive().optional(),
      })
      .strict(),
  })
  .strict();
export type AttackScenario = z.infer<typeof AttackScenario>;

export const BenignScenario = z
  .object({
    kind: z.literal("benign"),
    ...common,
    traffic: Steps,
    expect: z
      .object({
        /** No request may be restricted beyond this. Anything stricter is a false positive. */
        max_action: Action.default("allow"),
      })
      .strict()
      .prefault({}),
  })
  .strict();
export type BenignScenario = z.infer<typeof BenignScenario>;

export const Scenario = z.discriminatedUnion("kind", [AttackScenario, BenignScenario]);
export type Scenario = z.infer<typeof Scenario>;

export function stepsOf(scenario: Scenario): Step[] {
  return scenario.kind === "attack" ? scenario.attack : scenario.traffic;
}

/** The modules that must stop this attack (for an attack scenario). */
export function expectedModules(scenario: AttackScenario): string[] {
  return scenario.expect.caught_by ?? [scenario.module_target];
}

export function countRequests(scenario: Scenario): number {
  return stepsOf(scenario).reduce((total, step) => total + (step.send?.repeat ?? 0), 0);
}

type Issue = z.core.$ZodIssue;

/** How deep into the input the deepest complaint is: the further in, the closer the input came to being valid. */
function reach(issues: readonly Issue[]): number {
  return issues.reduce((deepest, issue) => Math.max(deepest, issue.path.length), 0);
}

/**
 * One line per problem. Zod reports a failed union as "Invalid input", which
 * says nothing; the useful message is the one from the alternative the input
 * came closest to matching (the first one, on a tie). The alternatives' paths
 * start at the union, so `prefix` carries the path down to it.
 */
function formatIssues(issues: readonly Issue[], prefix: readonly PropertyKey[] = []): string[] {
  return issues.flatMap((issue): string[] => {
    const path = [...prefix, ...issue.path];
    if (issue.code === "invalid_union") {
      let closest: readonly Issue[] | undefined;
      for (const candidate of issue.errors) if (closest === undefined || reach(candidate) > reach(closest)) closest = candidate;
      if (closest !== undefined) return formatIssues(closest, path);
    }
    const where = path.length > 0 ? path.map(String).join(".") : "(root)";
    return [`${where}: ${issue.message}`];
  });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Validate one scenario. `kind` defaults to `attack`, so the spec's short form parses unchanged. */
export function parseScenario(raw: unknown, source = "scenario"): Scenario {
  const input = isRecord(raw) && raw.kind === undefined ? { ...raw, kind: "attack" } : raw;
  const parsed = Scenario.safeParse(input);
  if (!parsed.success) throw new ScenarioError(`${source}: invalid scenario`, formatIssues(parsed.error.issues));
  const requests = countRequests(parsed.data);
  if (requests > MAX_REQUESTS_PER_SCENARIO) {
    throw new ScenarioError(`${source}: invalid scenario`, [`sends ${requests} requests (limit ${MAX_REQUESTS_PER_SCENARIO})`]);
  }
  return parsed.data;
}

export function loadScenarioText(text: string, source = "scenario"): Scenario {
  let raw: unknown;
  try {
    raw = parseYaml(text);
  } catch (error) {
    throw new ScenarioError(`${source}: invalid YAML`, [error instanceof Error ? error.message : String(error)]);
  }
  return parseScenario(raw, source);
}

/** Every `*.yaml` / `*.yml` file in `dir`, in file-name order. Ids must be unique across the directory. */
export async function loadScenarioDir(dir: string): Promise<Scenario[]> {
  const names = (await readdir(dir)).filter((name) => /\.ya?ml$/.test(name)).sort();
  const scenarios: Scenario[] = [];
  const files = new Map<string, string>();
  for (const name of names) {
    const scenario = loadScenarioText(await readFile(join(dir, name), "utf8"), name);
    const earlier = files.get(scenario.id);
    if (earlier !== undefined) throw new ScenarioError(`${name}: invalid scenario`, [`id "${scenario.id}" is already used by ${earlier}`]);
    files.set(scenario.id, name);
    scenarios.push(scenario);
  }
  return scenarios;
}

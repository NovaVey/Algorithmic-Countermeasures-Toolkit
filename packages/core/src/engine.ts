import { createHash } from "node:crypto";
import {
  actionRank,
  severityRank,
  strictest,
  type Action,
  type AuditEvent,
  type Decision,
  type Mode,
  type Reason,
  type Signal,
} from "@novavey/cm-contracts";
import { canonicalJson } from "./canonical";
import { combineScores, weightedScore } from "./combine";
import { ruleMode, type Policy, type Rule } from "./policy";
import type { AuditInput, AuditSink } from "./audit-sink";
import { ModuleRegistry, type Registration } from "./registry";

const EPOCH = "1970-01-01T00:00:00.000Z";

export interface DecideOptions {
  /** ISO timestamp for the decision. Defaults to the latest signal timestamp, so `decide` stays pure. */
  now?: string;
}

export interface FiredRule {
  rule: Rule;
  mode: Mode;
  /** The signals the rule selected, with their weighted scores. */
  signals: Array<{ signal: Signal; weight: number }>;
  /** Combined weighted score of the selected signals. */
  combined: number;
}

export interface Evaluation {
  decision: Decision;
  /**
   * Only when shadow-mode rules would have been stricter than `decision`:
   * what they would have done (`enforced: false`). Audited so false-positive
   * rates can be measured before a rule is promoted.
   */
  shadow?: Decision;
  fired: FiredRule[];
}

function matches(when: Rule["when"], signal: Signal): boolean {
  if (when.module !== undefined && signal.module !== when.module) return false;
  if (when.kind !== undefined && signal.kind !== when.kind) return false;
  if (when.severity !== undefined && signal.severity !== when.severity) return false;
  if (when.severity_gte !== undefined && severityRank(signal.severity) < severityRank(when.severity_gte)) return false;
  return true;
}

/** Locale-independent ordering, so replaying an audit log on another machine sorts identically. */
function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function latestTimestamp(signals: readonly Signal[]): string | undefined {
  let latest = Number.NEGATIVE_INFINITY;
  for (const signal of signals) {
    const t = Date.parse(signal.ts);
    if (t > latest) latest = t;
  }
  return Number.isFinite(latest) ? new Date(latest).toISOString() : undefined;
}

/** RFC 4122-shaped (v5-style) id derived from content, so the same inputs always give the same id. */
function deterministicUuid(seed: string): string {
  const hex = createHash("sha256").update(seed).digest("hex");
  const variant = ((Number.parseInt(hex.charAt(16), 16) & 0x3) | 0x8).toString(16);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-5${hex.slice(13, 16)}-${variant}${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

function buildDecision(args: {
  rules: FiredRule[];
  enforced: boolean;
  policy: Policy;
  signals: readonly Signal[];
  ts: string;
}): Decision {
  const { rules, enforced, policy, signals, ts } = args;
  const action: Action = strictest(
    rules.map((fired) => fired.rule.then),
    policy.default,
  );
  const reasons: Reason[] = rules
    .filter((fired) => fired.rule.then === action)
    .flatMap((fired) =>
      fired.signals.map(({ signal, weight }) => ({ signalId: signal.id, weight, rule: fired.rule.id })),
    )
    .sort((a, b) => b.weight - a.weight || compareCodeUnits(a.rule ?? "", b.rule ?? "") || compareCodeUnits(a.signalId, b.signalId));
  const id = deterministicUuid(
    canonicalJson({
      v: 1,
      policy: policy.version,
      enforced,
      action,
      ts,
      signals: signals.map((signal) => signal.id).sort(),
    }),
  );
  return { id, action, enforced, reasons, ttlSeconds: policy.ttl[action], ts };
}

/**
 * Evaluate signals against a policy. Pure: same signals + policy (+ `now`)
 * always give the same result, whatever order the signals arrive in.
 *
 * Semantics:
 * - A signal's weighted score is `score * weights[module]` (default weight 1).
 * - A rule selects the signals matching its `module`/`kind`/`severity`/
 *   `severity_gte` conditions. `score_gte` then compares the *combined weighted
 *   score of the selected signals* (see `combine`) to the threshold. A rule with
 *   no signal conditions selects every signal.
 * - A rule fires if it selected at least one signal and met `score_gte`.
 * - The action is the strictest `then` among fired rules (`default` is always `allow`).
 * - Rules in `enforce` mode take precedence: if any fired, the decision is
 *   theirs and `enforced` is true. Otherwise shadow rules decide with
 *   `enforced: false` (advisory). Shadow rules that outrank the enforced
 *   decision are reported separately in `shadow`.
 */
export function evaluate(signals: readonly Signal[], policy: Policy, opts: DecideOptions = {}): Evaluation {
  const ts = opts.now ?? latestTimestamp(signals) ?? EPOCH;
  const weighted = signals.map((signal) => ({ signal, weight: weightedScore(signal, policy.weights) }));

  const fired: FiredRule[] = [];
  for (const rule of policy.rules) {
    const selected = weighted.filter(({ signal }) => matches(rule.when, signal));
    if (selected.length === 0) continue;
    const combined = combineScores(
      policy.combine,
      selected.map(({ weight }) => weight),
    );
    if (rule.when.score_gte !== undefined && combined < rule.when.score_gte) continue;
    fired.push({ rule, mode: ruleMode(rule, policy), signals: selected, combined });
  }

  const enforcedRules = fired.filter((f) => f.mode === "enforce");
  const shadowRules = fired.filter((f) => f.mode === "shadow");
  const common = { policy, signals, ts };

  const decision =
    enforcedRules.length > 0
      ? buildDecision({ ...common, rules: enforcedRules, enforced: true })
      : shadowRules.length > 0
        ? buildDecision({ ...common, rules: shadowRules, enforced: false })
        : buildDecision({ ...common, rules: [], enforced: policy.mode === "enforce" });

  let shadow: Decision | undefined;
  if (enforcedRules.length > 0 && shadowRules.length > 0) {
    const candidate = buildDecision({ ...common, rules: shadowRules, enforced: false });
    if (actionRank(candidate.action) > actionRank(decision.action)) shadow = candidate;
  }

  return shadow ? { decision, shadow, fired } : { decision, fired };
}

/** `evaluate(...).decision`, for callers that don't need the explanation. */
export function decide(signals: readonly Signal[], policy: Policy, opts: DecideOptions = {}): Decision {
  return evaluate(signals, policy, opts).decision;
}

export interface EngineOptions<Req> {
  policy: Policy;
  /** Where decisions are logged. Without one nothing is audited. */
  sink?: AuditSink;
  registry?: ModuleRegistry<Req>;
  clock?: () => Date;
  /**
   * Called when the audit sink fails. Without it, `evaluate` rethrows: a
   * security decision with no audit trail is not something to hide silently.
   */
  onAuditError?: (error: unknown, input: AuditInput) => void;
}

export interface EngineResult {
  /** What to apply. Check `decision.enforced`, or use `effectiveAction`. */
  decision: Decision;
  /** Present when shadow rules would have been stricter. Never apply it. */
  shadow?: Decision;
  signals: Signal[];
  audit: AuditEvent[];
}

/**
 * Wires modules, policy and audit together:
 * inspect -> decide -> audit -> mitigate (only if enforced).
 */
export class Engine<Req = unknown> {
  readonly registry: ModuleRegistry<Req>;
  private currentPolicy: Policy;
  private readonly sink: AuditSink | undefined;
  private readonly clock: () => Date;
  private readonly onAuditError: EngineOptions<Req>["onAuditError"];

  constructor(options: EngineOptions<Req>) {
    this.currentPolicy = options.policy;
    this.sink = options.sink;
    this.registry = options.registry ?? new ModuleRegistry<Req>();
    this.clock = options.clock ?? (() => new Date());
    this.onAuditError = options.onAuditError;
  }

  get policy(): Policy {
    return this.currentPolicy;
  }

  /** Swap the policy (e.g. roll back to the previous version). Takes effect for the next evaluation. */
  setPolicy(policy: Policy): void {
    this.currentPolicy = policy;
  }

  register<Ctx>(registration: Registration<Req, Ctx>): this {
    this.registry.register(registration);
    return this;
  }

  async evaluate(req: Req): Promise<EngineResult> {
    const now = this.clock();
    const policy = this.currentPolicy; // one policy for the whole evaluation, even if swapped meanwhile
    const { signals, contexts } = await this.registry.inspectAll(req, now);
    const { decision, shadow } = evaluate(signals, policy, { now: now.toISOString() });

    const audit: AuditEvent[] = [];
    if (this.sink && signals.length > 0) {
      const inputs: AuditInput[] = [
        { decision, signals, policyVersion: policy.version, mode: decision.enforced ? "enforce" : "shadow" },
      ];
      if (shadow) inputs.push({ decision: shadow, signals, policyVersion: policy.version, mode: "shadow" });
      for (const input of inputs) {
        try {
          audit.push(await this.sink.append(input));
        } catch (error) {
          if (!this.onAuditError) throw error;
          this.onAuditError(error, input);
        }
      }
    }

    if (decision.enforced && decision.action !== "allow") {
      await this.registry.mitigateAll(contexts, decision);
    }

    return shadow ? { decision, shadow, signals, audit } : { decision, signals, audit };
  }
}

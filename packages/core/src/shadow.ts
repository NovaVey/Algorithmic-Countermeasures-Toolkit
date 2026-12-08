import type { AuditEvent } from "@novavey/cm-contracts";

export interface RuleShadowStats {
  rule: string;
  /** Shadow events in which the rule contributed to the decision. */
  hits: number;
  /** Hits someone has judged (true or false positive). */
  labeled: number;
  falsePositives: number;
  /** falsePositives / labeled, or null when nothing is labeled yet. */
  fpRate: number | null;
  firstSeen: string;
  lastSeen: string;
  /** Days between the first and last hit. */
  days: number;
}

export interface ShadowStatsOptions {
  /**
   * Ground truth for one event: true = the rule fired on legitimate traffic,
   * false = it was right, undefined = not reviewed yet.
   */
  isFalsePositive?: (event: AuditEvent, ruleId: string) => boolean | undefined;
}

const DAY_MS = 86_400_000;

/**
 * Per-rule shadow-mode statistics from audit events, the evidence for
 * promoting a rule to enforce. Only shadow events count: those are the
 * decisions that were never applied.
 */
export function shadowStats(events: Iterable<AuditEvent>, options: ShadowStatsOptions = {}): Map<string, RuleShadowStats> {
  const acc = new Map<string, { hits: number; labeled: number; fp: number; first: number; last: number }>();
  for (const event of events) {
    if (event.mode !== "shadow") continue;
    const at = Date.parse(event.decision.ts);
    const rules = new Set(event.decision.reasons.flatMap((reason) => (reason.rule ? [reason.rule] : [])));
    for (const rule of rules) {
      const entry = acc.get(rule) ?? { hits: 0, labeled: 0, fp: 0, first: at, last: at };
      entry.hits += 1;
      entry.first = Math.min(entry.first, at);
      entry.last = Math.max(entry.last, at);
      const verdict = options.isFalsePositive?.(event, rule);
      if (verdict !== undefined) {
        entry.labeled += 1;
        if (verdict) entry.fp += 1;
      }
      acc.set(rule, entry);
    }
  }
  return new Map(
    [...acc].map(([rule, e]) => [
      rule,
      {
        rule,
        hits: e.hits,
        labeled: e.labeled,
        falsePositives: e.fp,
        fpRate: e.labeled > 0 ? e.fp / e.labeled : null,
        firstSeen: new Date(e.first).toISOString(),
        lastSeen: new Date(e.last).toISOString(),
        days: (e.last - e.first) / DAY_MS,
      },
    ]),
  );
}

export interface PromotionCriteria {
  /** Minimum days of shadow observation (the "N days" in the rollout plan). */
  minDays: number;
  /** Minimum reviewed hits, so a low rate isn't just a small sample. */
  minLabeled: number;
  /** Maximum acceptable false-positive rate among reviewed hits. */
  maxFpRate: number;
}

export interface PromotionReadiness {
  ready: boolean;
  /** Why not, in plain words. Empty when ready. */
  blockers: string[];
}

export function promotionReadiness(stats: RuleShadowStats | undefined, criteria: PromotionCriteria): PromotionReadiness {
  if (!stats) return { ready: false, blockers: ["rule has no shadow hits yet"] };
  const blockers: string[] = [];
  if (stats.days < criteria.minDays) {
    blockers.push(`observed for ${stats.days.toFixed(1)} days, need ${criteria.minDays}`);
  }
  if (stats.labeled < criteria.minLabeled) {
    blockers.push(`${stats.labeled} reviewed hits, need ${criteria.minLabeled}`);
  }
  if (stats.fpRate !== null && stats.fpRate > criteria.maxFpRate) {
    blockers.push(`false-positive rate ${(stats.fpRate * 100).toFixed(1)}% is above ${(criteria.maxFpRate * 100).toFixed(1)}%`);
  }
  return { ready: blockers.length === 0, blockers };
}

import { z } from "zod";

/** Ordered from least to most restrictive. */
export const ACTIONS = ["allow", "throttle", "challenge", "block"] as const;
export const Action = z.enum(ACTIONS);
export type Action = z.infer<typeof Action>;

/** 0 (allow) .. 3 (block). For ordering only. */
export function actionRank(action: Action): number {
  return ACTIONS.indexOf(action);
}

/** The most restrictive of the given actions, never below `floor`. */
export function strictest(actions: Iterable<Action>, floor: Action = "allow"): Action {
  let best = floor;
  for (const action of actions) {
    if (actionRank(action) > actionRank(best)) best = action;
  }
  return best;
}

/** One signal's contribution to a decision, via the rule that used it. */
export const Reason = z.object({
  signalId: z.string().uuid(),
  weight: z.number(),
  /** Id of the policy rule that fired. Lets audit logs measure per-rule false positives. */
  rule: z.string().optional(),
});
export type Reason = z.infer<typeof Reason>;

export const Decision = z.object({
  id: z.string().uuid(),
  action: Action,
  /** false in shadow mode: the decision is advisory and must not be applied. */
  enforced: z.boolean(),
  reasons: z.array(Reason),
  /** How long the caller should keep applying this decision to the subject. */
  ttlSeconds: z.number().int().nonnegative().default(0),
  ts: z.string().datetime(),
});
export type Decision = z.infer<typeof Decision>;

/** What the caller should actually do: shadow decisions never restrict anything. */
export function effectiveAction(decision: Pick<Decision, "action" | "enforced">): Action {
  return decision.enforced ? decision.action : "allow";
}

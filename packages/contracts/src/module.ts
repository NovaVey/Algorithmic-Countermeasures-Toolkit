import type { Decision } from "./decision";
import type { Signal } from "./signal";

/**
 * The only surface a countermeasure module shares with the rest of the system.
 *
 * A module may import `@novavey/cm-contracts` and nothing else from this repo
 * (enforced by lint): it never sees the policy, the engine or other modules.
 */
export interface CounterMeasureModule<Ctx = unknown> {
  name: string;
  version: string;
  /** Detect only. Never enforce, never throw for "bad input" (emit a signal instead). */
  inspect(ctx: Ctx): Promise<Signal[]>;
  /** Optional local action, called only for decisions that are enforced. */
  mitigate?(ctx: Ctx, d: Decision): Promise<void>;
  health(): Promise<{ ok: boolean; detail?: string }>;
}

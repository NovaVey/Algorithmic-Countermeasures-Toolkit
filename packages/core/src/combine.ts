import type { Signal } from "@novavey/cm-contracts";
import type { Combine } from "./policy";

const clamp01 = (value: number): number => Math.min(1, Math.max(0, value));

/** A signal's score scaled by how much the policy trusts its module (default 1). */
export function weightedScore(
  signal: Pick<Signal, "module" | "score">,
  weights: Readonly<Record<string, number>>,
): number {
  // hasOwn: a module called "constructor" must not pick up Object.prototype members.
  const weight = Object.hasOwn(weights, signal.module) ? (weights[signal.module] ?? 1) : 1;
  return clamp01(signal.score * weight);
}

/**
 * Combine weighted scores into one number in [0, 1].
 *
 * Scores are sorted first: float addition is not associative, and `decide()`
 * must give the same answer whatever order the signals arrived in.
 */
export function combineScores(method: Combine, scores: readonly number[]): number {
  if (scores.length === 0) return 0;
  const sorted = [...scores].sort((a, b) => a - b);
  switch (method) {
    case "max-weighted":
      return sorted[sorted.length - 1] ?? 0;
    case "sum-capped":
      return Math.min(1, sorted.reduce((sum, score) => sum + score, 0));
  }
}

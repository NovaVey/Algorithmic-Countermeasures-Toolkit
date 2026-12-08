import { makeSignal, type Severity, type Signal } from "@novavey/cm-contracts";
import { parsePolicy, type Policy } from "../src/index";

export const T0 = "2026-12-07T12:00:00.000Z";

export function uuid(n: number): string {
  return `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;
}

let nextId = 1_000_000;

export interface SigInit {
  module?: string;
  kind?: string;
  score?: number;
  severity?: Severity;
  id?: string;
  ts?: string;
  evidence?: Record<string, unknown>;
}

export function sig(init: SigInit = {}): Signal {
  return makeSignal({
    id: init.id ?? uuid(nextId++),
    module: init.module ?? "abuse",
    kind: init.kind ?? "rate_exceeded",
    subject: { type: "ip", id: "203.0.113.7" },
    score: init.score ?? 0.7,
    severity: init.severity ?? "medium",
    evidence: init.evidence ?? {},
    ts: init.ts ?? T0,
  });
}

export const BASE_POLICY_INPUT = {
  version: "test.1",
  mode: "enforce",
  combine: "max-weighted",
  weights: { abuse: 0.8, complexity: 0.9 },
  rules: [
    { id: "crit", when: { severity: "critical" }, then: "block" },
    { id: "abuse-hi", when: { module: "abuse", score_gte: 0.8 }, then: "challenge" },
    { id: "any", when: { score_gte: 0.5 }, then: "throttle" },
  ],
};

export function policyWith(patch: Record<string, unknown> = {}): Policy {
  return parsePolicy({ ...BASE_POLICY_INPUT, ...patch });
}

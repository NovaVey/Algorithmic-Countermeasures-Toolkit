import { makeSignal, type Signal, type Severity } from "@novavey/cm-contracts";
import { parsePolicy } from "@novavey/cm-core";
import type { ModuleWiring } from "../src/modules";
import { parseScenario, type Scenario } from "../src/scenario";
import type { RangeModule, RangeRequest } from "../src/target";

/** `mode: shadow` on purpose: the range must run it enforced regardless. */
export const POLICY = parsePolicy({
  version: "range-test.1",
  mode: "shadow",
  combine: "max-weighted",
  weights: { alpha: 1, beta: 0.5 },
  rules: [
    { id: "alpha-block", when: { module: "alpha", severity_gte: "high" }, then: "block" },
    { id: "alpha-throttle", when: { module: "alpha", score_gte: 0.5 }, then: "throttle" },
    { id: "beta-block", when: { module: "beta", severity_gte: "high" }, then: "block" },
  ],
});

export const POLICY_YAML = `
version: range-test.1
mode: shadow
combine: max-weighted
weights: { alpha: 1, beta: 0.5 }
rules:
  - { id: alpha-block, when: { module: alpha, severity_gte: high }, then: block }
  - { id: alpha-throttle, when: { module: alpha, score_gte: 0.5 }, then: throttle }
  - { id: beta-block, when: { module: beta, severity_gte: high }, then: block }
`;

export interface Emission {
  kind: string;
  score: number;
  severity: Severity;
  evidence?: Record<string, unknown>;
}

export interface StubOptions {
  name: string;
  /** Called once per request; return what the module reports for it. */
  emit?: (request: RangeRequest, n: number) => Emission[];
  /** Replace `inspect` entirely, to throw, hang or return garbage. */
  inspect?: (request: RangeRequest) => Promise<Signal[]>;
  /** Only run for requests this accepts (otherwise `toCtx` returns undefined). */
  accepts?: (request: RangeRequest) => boolean;
  budgetMs?: number;
  onReady?: () => void | Promise<void>;
  onDispose?: () => void | Promise<void>;
  onMitigate?: (request: RangeRequest) => void;
}

export function signalFor(module: string, request: RangeRequest, emission: Emission): Signal {
  return makeSignal({
    module,
    kind: emission.kind,
    subject: { type: "ip", id: request.from },
    score: emission.score,
    severity: emission.severity,
    evidence: emission.evidence ?? {},
    ts: request.at,
  });
}

/** A module whose behaviour a test dictates. Its context is the request itself. */
export function stub(options: StubOptions): RangeModule {
  let n = 0;
  const { name } = options;
  return {
    registration: {
      module: {
        name,
        version: "0.0.0",
        async inspect(request: RangeRequest): Promise<Signal[]> {
          if (options.inspect) return options.inspect(request);
          n += 1;
          return (options.emit?.(request, n) ?? []).map((emission) => signalFor(name, request, emission));
        },
        async mitigate(request: RangeRequest): Promise<void> {
          options.onMitigate?.(request);
        },
        async health() {
          return { ok: true };
        },
      },
      toCtx: (request) => (options.accepts && !options.accepts(request) ? undefined : request),
      ...(options.budgetMs !== undefined ? { budgetMs: options.budgetMs } : {}),
    },
    ...(options.onReady ? { ready: options.onReady } : {}),
    ...(options.onDispose ? { dispose: options.onDispose } : {}),
  };
}

/** Wiring that builds the given modules afresh for each scenario, like the real one must. */
export function wiringOf(build: () => RangeModule[]): ModuleWiring {
  return () => build();
}

export function attackScenario(patch: Record<string, unknown> = {}): Scenario {
  return parseScenario({
    id: "t-attack",
    module_target: "alpha",
    technique: "test/technique",
    setup: { endpoint: "/ingest" },
    attack: [{ send: { body: { x: 1 } } }],
    expect: { min_action: "block" },
    ...patch,
  });
}

export function benignScenario(patch: Record<string, unknown> = {}): Scenario {
  return parseScenario({
    kind: "benign",
    id: "t-benign",
    module_target: "alpha",
    technique: "test/technique",
    setup: { endpoint: "/ingest" },
    traffic: [{ send: { body: { x: 2 } } }],
    ...patch,
  });
}

/** An `alpha` that reports a high-severity signal for `{x: 1}` bodies and stays quiet otherwise. */
export function triggeredBy(name: string, severity: Severity = "high", score = 0.9): StubOptions {
  return {
    name,
    emit: (request) => ((request.body as { x?: number } | undefined)?.x === 1 ? [{ kind: "bad_thing", score, severity }] : []),
  };
}

import {
  effectiveAction,
  type Action,
  type Decision,
  type Signal,
} from "@novavey/cm-contracts";
import { evaluate, verifyChain, type Policy } from "@novavey/cm-core";
import { generateBody } from "./generators";
import type { ModuleWiring } from "./modules";
import { ScenarioError, stepsOf, type Scenario, type Send } from "./scenario";
import { RangeTarget, disposeAll, type Observation, type SendInit } from "./target";

/** Signals the registry invents when a module fails. They say nothing about detection. */
export const FAILURE_KINDS: ReadonlySet<string> = new Set(["module_error", "module_timeout"]);

export interface StepRecord {
  /** 1-based position among the scenario's requests. */
  n: number;
  /** Virtual milliseconds since the scenario started. */
  atMs: number;
  from: string;
  path: string;
  signals: Signal[];
  decision: Decision;
  shadow?: Decision;
  /** What the whole stack decided, as a caller would apply it. */
  action: Action;
  /**
   * Per module: the action its own detection signals would have driven with no
   * other module's help. This is how a result is attributed to the right module.
   */
  solo: Map<string, Action>;
  failures: Array<{ module: string; kind: string }>;
  /** Wall-clock milliseconds the engine took for this request. */
  latencyMs: number;
  aborted: boolean;
}

export interface ScenarioRun {
  scenario: Scenario;
  steps: StepRecord[];
  /** Modules that were wired in. */
  registered: string[];
  /** Times each registered module's `inspect` actually ran. */
  calls: Map<string, number>;
  auditEvents: number;
}

export interface RunContext {
  policy: Policy;
  wiring: ModuleWiring;
}

function fill(template: string, i: number): string {
  return template.replaceAll("{i}", String(i));
}

/** The wire form of a send's body, built once per step and shared by its repeats. */
function bodyOf(send: Send): { body?: unknown; rawBody: string } {
  if (send.raw_body !== undefined) return { rawBody: send.raw_body };
  if (send.body_gen !== undefined) return { rawBody: generateBody(send.body_gen) };
  if (send.body !== undefined) return { body: send.body, rawBody: JSON.stringify(send.body) };
  return { rawBody: "" };
}

/** What `module`'s own signals would have driven, one entry per module that detected something. */
function soloActions(signals: readonly Signal[], policy: Policy, now: string): Map<string, Action> {
  const byModule = new Map<string, Signal[]>();
  for (const signal of signals) {
    if (FAILURE_KINDS.has(signal.kind)) continue;
    const list = byModule.get(signal.module);
    if (list) list.push(signal);
    else byModule.set(signal.module, [signal]);
  }
  const solo = new Map<string, Action>();
  for (const [module, list] of byModule) solo.set(module, effectiveAction(evaluate(list, policy, { now }).decision));
  return solo;
}

function record(n: number, startMs: number, observation: Observation, policy: Policy): StepRecord {
  const { request, result, latencyMs, aborted } = observation;
  const base: StepRecord = {
    n,
    atMs: request.at.getTime() - startMs,
    from: request.from,
    path: request.path,
    signals: result.signals,
    decision: result.decision,
    action: effectiveAction(result.decision),
    solo: soloActions(result.signals, policy, request.at.toISOString()),
    failures: result.signals.filter((signal) => FAILURE_KINDS.has(signal.kind)).map(({ module, kind }) => ({ module, kind })),
    latencyMs,
    aborted,
  };
  return result.shadow ? { ...base, shadow: result.shadow } : base;
}

/** What the client presents as proof of work with this request, if the scenario has it present one. */
function proofFor(target: RangeTarget, pow: Send["pow"], from: string): SendInit["pow"] {
  if (pow === undefined) return undefined;
  if (typeof pow === "object") return pow;
  if (!target.canProve) throw new ScenarioError(`\`pow: ${pow}\` needs a module that can play the client of a proof-of-work exchange, and none is wired in`);
  return target.prove({ from, at: target.now, mode: pow });
}

async function execute(scenario: Scenario, target: RangeTarget): Promise<ScenarioRun> {
  await target.ready();
  const startMs = target.now.getTime();
  const steps: StepRecord[] = [];
  let n = 0;
  for (const step of stepsOf(scenario)) {
    if (step.wait_ms !== undefined) {
      target.advance(step.wait_ms);
      continue;
    }
    const send = step.send;
    if (!send) continue; // unreachable for a validated scenario
    const path = send.path ?? scenario.setup.endpoint;
    const wire = bodyOf(send);
    for (let i = 0; i < send.repeat; i += 1) {
      const from = fill(send.from, i);
      const init: SendInit = {
        path,
        from,
        session: send.session === undefined ? undefined : fill(send.session, i),
        principal: send.principal === undefined ? undefined : fill(send.principal, i),
        body: wire.body,
        rawBody: wire.rawBody,
        declaredLength: send.declared_length,
        cpuMs: send.cpu_ms,
        pow: proofFor(target, send.pow, from),
      };
      n += 1;
      steps.push(record(n, startMs, await target.send(init), target.policy));
      target.advance(send.every_ms);
    }
  }

  // The audit log is part of what is being exercised: a broken chain is a core bug, not a scenario result.
  const chain = verifyChain(target.audit.events);
  if (!chain.ok) throw new Error(`audit chain broken at event ${chain.index}: ${chain.reason}`);

  const metrics = target.engine.registry.metrics();
  return {
    scenario,
    steps,
    registered: target.registered(),
    calls: new Map(Object.entries(metrics).map(([name, m]) => [name, m.calls])),
    auditEvents: chain.count,
  };
}

/**
 * Replay one scenario against a fresh target. Always disposes the modules, and
 * reports the scenario's own failure in preference to a disposal failure.
 */
export async function runScenario(scenario: Scenario, context: RunContext): Promise<ScenarioRun> {
  const modules = context.wiring(scenario.setup.config);
  let target: RangeTarget;
  try {
    target = new RangeTarget({ policy: context.policy, modules });
  } catch (error) {
    await disposeAll(modules).catch(() => undefined);
    throw error;
  }

  let outcome: { run: ScenarioRun } | { error: unknown };
  try {
    outcome = { run: await execute(scenario, target) };
  } catch (error) {
    outcome = { error };
  }
  try {
    await target.close();
  } catch (error) {
    if (!("error" in outcome)) outcome = { error };
  }
  if ("error" in outcome) throw outcome.error;
  return outcome.run;
}

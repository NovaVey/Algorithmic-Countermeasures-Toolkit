import { createComplexityModule, type ComplexityCtx } from "@novavey/cm-mod-complexity";
import { ScenarioError } from "./scenario";
import type { RangeModule, RangeRequest } from "./target";

/**
 * Builds a fresh set of modules for one scenario: stateful modules (rate
 * limits, anomaly baselines) must never carry state from one scenario into the
 * next, or results would depend on run order.
 */
export type ModuleWiring = (config: string) => RangeModule[];

/** The configuration profiles scenarios may ask for with `setup.config`. */
export const CONFIG_PROFILES: readonly string[] = ["default"];

/**
 * The host's side of the contract: what this application tells the complexity
 * module about a request. A real host passes the same things from its HTTP
 * layer; the range's endpoint model supplies the regexes the app would run.
 */
export function complexityCtx(request: RangeRequest): ComplexityCtx {
  return {
    now: request.at.getTime(),
    subject: { type: "ip", id: request.from },
    rawBody: request.rawBody,
    declaredLength: request.declaredLength,
    regexes: request.work.regexes,
    ...(request.cpuMs === undefined ? {} : { cpuMs: request.cpuMs }),
    abort: () => request.abort.abort(),
  };
}

function wireComplexity(): RangeModule {
  const module = createComplexityModule();
  return {
    registration: {
      module,
      toCtx: complexityCtx,
      // Generous: the range may share a CI machine, and a false timeout would make the module look blind.
      // The module bounds its own work (200 ms by default), well inside this.
      budgetMs: 1_000,
    },
    ready: () => module.ready(),
    dispose: () => module.close(),
  };
}

export const defaultWiring: ModuleWiring = (config) => {
  if (!CONFIG_PROFILES.includes(config)) {
    throw new ScenarioError(`unknown module config "${config}" (known: ${CONFIG_PROFILES.join(", ")})`);
  }
  // Modules are added here as they ship: complexity, abuse, ...
  return [wireComplexity()];
};

import { ScenarioError } from "./scenario";
import type { RangeModule } from "./target";

/**
 * Builds a fresh set of modules for one scenario: stateful modules (rate
 * limits, anomaly baselines) must never carry state from one scenario into the
 * next, or results would depend on run order.
 */
export type ModuleWiring = (config: string) => RangeModule[];

/** The configuration profiles scenarios may ask for with `setup.config`. */
export const CONFIG_PROFILES: readonly string[] = ["default"];

export const defaultWiring: ModuleWiring = (config) => {
  if (!CONFIG_PROFILES.includes(config)) {
    throw new ScenarioError(`unknown module config "${config}" (known: ${CONFIG_PROFILES.join(", ")})`);
  }
  // Modules are added here as they ship: complexity, abuse, ...
  return [];
};

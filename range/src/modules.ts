import { createAbuseModule, solveChallenge, type AbuseConfigInput, type AbuseCtx } from "@novavey/cm-mod-abuse";
import {
  InMemoryDelegationVerifier,
  InMemoryPrincipalDirectory,
  StandInTaintGate,
  createAgentModule,
  type AgentCtx,
} from "@novavey/cm-mod-agent";
import { createComplexityModule, type ComplexityCtx } from "@novavey/cm-mod-complexity";
import { AGENT_CREDENTIALS, AGENT_PRINCIPALS, toolCallFrom } from "./agent-platform";
import { ScenarioError } from "./scenario";
import type { Proof, RangeModule, RangeRequest } from "./target";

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

/** The host's side of the contract for the abuse module: who the client is, and any proof it sent. */
export function abuseCtx(request: RangeRequest): AbuseCtx {
  return {
    now: request.at.getTime(),
    ip: request.from,
    ...(request.session === undefined ? {} : { session: request.session }),
    ...(request.principal === undefined ? {} : { principal: request.principal }),
    ...(request.pow === undefined ? {} : { pow: request.pow }),
  };
}

/**
 * Limits for the range's imaginary application. Jitter is off so that a
 * scenario's outcome never depends on a draw (the module's own tests cover it),
 * and proofs are easy (10 bits, about a thousand hashes) so the suite stays fast;
 * what the range checks is the exchange, not the cost of the work.
 */
const ABUSE_CONFIG: AbuseConfigInput = {
  buckets: [
    { key: "ip", capacity: 60, refillPerSec: 5 },
    { key: "session", capacity: 100, refillPerSec: 2 },
    { key: "principal", capacity: 150, refillPerSec: 2 },
  ],
  anomaly: { window: "5m", method: "ewma-zscore", zThreshold: 3.5 },
  pow: { difficultyBits: 10, ttlSeconds: 120 },
  jitter: 0,
};

/** Fixed, public, and used for nothing but the range: production keys are random and secret. */
const RANGE_POW_KEY = Uint8Array.from({ length: 32 }, (_, i) => (i * 13 + 5) & 255);
const RANGE_HASH_KEY = Uint8Array.from({ length: 32 }, (_, i) => (i * 17 + 9) & 255);

function wireAbuse(): RangeModule {
  // The same salts on every run, so a scenario grades the same way every time.
  let salts = 0;
  const randomBytes = (size: number): Uint8Array => {
    salts += 1;
    const bytes = new Uint8Array(size);
    new DataView(bytes.buffer).setUint32(size - 4, salts);
    return bytes;
  };
  const module = createAbuseModule(ABUSE_CONFIG, { powKey: RANGE_POW_KEY, hashKey: RANGE_HASH_KEY, randomBytes });
  const lastSolved = new Map<string, Proof>();
  return {
    registration: { module, toCtx: abuseCtx, budgetMs: 1_000 },
    prove({ from, at, mode }) {
      if (mode === "replay") return lastSolved.get(from);
      const issued = module.issueChallenge({ now: at.getTime(), ip: from });
      if (!issued) return undefined; // the challenge endpoint is rate limited too: this client got nothing
      // Alter the last digit of the signature: right shape, right key id, wrong signature.
      const challenge = mode === "forge" ? `${issued.challenge.slice(0, -1)}${issued.challenge.endsWith("0") ? "1" : "0"}` : issued.challenge;
      const nonce = solveChallenge(challenge);
      if (nonce === undefined) return undefined;
      const proof = { challenge, nonce };
      if (mode === "solve") lastSolved.set(from, proof);
      return proof;
    },
  };
}

/**
 * The host's side of the contract for the agent module: the tool call the platform builds from what the agent
 * runtime reported, and the two ways the host can act on a decision. A real host would park a call that needs a
 * person and ask one; the range has no person to ask, so `requireApproval` does nothing and the decision is
 * graded on what it says.
 */
export function agentCtx(request: RangeRequest): AgentCtx {
  const call = toolCallFrom(request);
  return {
    now: request.at.getTime(),
    ...(call === undefined ? {} : { call }),
    deny: () => request.abort.abort(),
    requireApproval: () => undefined,
  };
}

function wireAgent(): RangeModule {
  const module = createAgentModule({
    taint: new StandInTaintGate(),
    delegation: new InMemoryDelegationVerifier(AGENT_CREDENTIALS),
    principals: new InMemoryPrincipalDirectory(AGENT_PRINCIPALS),
  });
  return { registration: { module, toCtx: agentCtx, budgetMs: 1_000 } };
}

export const defaultWiring: ModuleWiring = (config) => {
  if (!CONFIG_PROFILES.includes(config)) {
    throw new ScenarioError(`unknown module config "${config}" (known: ${CONFIG_PROFILES.join(", ")})`);
  }
  // Modules are added here as they ship.
  return [wireComplexity(), wireAbuse(), wireAgent()];
};

import type { SinkCapability, SinkClass, TaintLevel, ToolCall } from "./call";

/**
 * What this module needs from the systems it wraps, written so that each one is a
 * thin pass-through to the real thing (docs/adr/0008-mod-agent-ports.md):
 *
 *   TaintGate           -> taint-tracked-tool-broker's `defaultPolicy`
 *   DelegationVerifier  -> attenuated-delegation-chain's `verify()`
 *   PrincipalDirectory  -> a principal-graph policy check
 *   InjectionClassifier -> new: no sibling repo has one
 *
 * Nothing here imports any of them. A port may be synchronous or asynchronous. One
 * that throws, rejects or overruns `AgentConfig.portTimeoutMs` is a check that could
 * not be made, which the module reports as `call_unvettable` instead of allowing.
 */
export type Maybe<T> = T | Promise<T>;

export interface PortHealth {
  ok: boolean;
  detail?: string;
}

// --- taint ------------------------------------------------------------------------

/** The verdicts of taint-tracked-tool-broker's policy, under the same names. */
export type TaintVerdict =
  | { action: "ALLOW" }
  | { action: "ALLOW_WITH_WARNING"; reason: string }
  | { action: "REQUIRE_APPROVAL"; reason: string }
  | { action: "BLOCK"; reason: string }
  | { action: "QUARANTINE_AND_RETRY"; reason: string };

export interface TaintQuery {
  call: ToolCall;
  /** The highest taint level that has entered the scope: the broker's watermark. */
  scopeLevel: TaintLevel;
  privateDataSeen: boolean;
  /** The worst class of the tool's declared capabilities. */
  sinkClass: SinkClass;
}

export interface TaintGate {
  evaluate(query: TaintQuery): Maybe<TaintVerdict>;
  health?(): Maybe<PortHealth>;
}

// --- delegation -------------------------------------------------------------------

/**
 * The facts a delegation token is checked against, after the shape of the shared
 * `Facts` contract in @novavey/contracts. The adapter turns these into that shape
 * (and translates `taintLevel` into the delegation chain's own vocabulary, which is
 * narrower). A caveat whose fact is missing here must deny.
 */
export interface DelegationFacts {
  tool: string;
  sinks: readonly SinkCapability[];
  sinkClass: SinkClass;
  /** Where the call sends data. Absent when the host found none: a `hosts` caveat then denies. */
  host?: string;
  taintLevel: TaintLevel;
  /** Unix seconds, from the host's clock. */
  now: number;
  audience?: string;
}

export interface DelegationQuery {
  credential: { id: string; token?: string; claimedScopes: readonly string[] };
  facts: DelegationFacts;
}

/** `caveat` names the caveat that denied, in the delegation chain's vocabulary (`scope`, `sinks`, `taint_max`, `expires`, `hosts`, `aud`...). */
export type DelegationVerdict = { ok: true } | { ok: false; reason: string; caveat?: string };

export interface DelegationVerifier {
  verify(query: DelegationQuery): Maybe<DelegationVerdict>;
  health?(): Maybe<PortHealth>;
}

// --- principal --------------------------------------------------------------------

export interface PrincipalQuery {
  agentId: string;
  sessionId: string;
  tool: string;
  sinks: readonly SinkCapability[];
}

export type PrincipalVerdict = { allowed: true } | { allowed: false; reason: string };

export interface PrincipalDirectory {
  isAllowed(query: PrincipalQuery): Maybe<PrincipalVerdict>;
  health?(): Maybe<PortHealth>;
}

// --- injection --------------------------------------------------------------------

export interface InjectionVerdict {
  /** 0 (nothing suspicious) to 1 (certainly an attack). */
  score: number;
  /** Which signs it found, by name. Never the text itself. */
  features: readonly string[];
}

export interface InjectionClassifier {
  classify(text: string): Maybe<InjectionVerdict>;
}

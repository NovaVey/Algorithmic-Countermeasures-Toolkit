import { makeSignal, type CounterMeasureModule, type Decision, type Severity, type Signal, type Subject } from "@novavey/cm-contracts";
import { heuristicInjectionClassifier } from "./classifier";
import { ToolCall, exposureOf, isUntrusted, type Exposure, type ToolCallInput } from "./call";
import { AgentConfig, type AgentConfigInput } from "./config";
import type { DelegationVerifier, InjectionClassifier, InjectionVerdict, PortHealth, PrincipalDirectory, TaintGate, TaintVerdict } from "./ports";

/** What the host tells the module about one pending tool call. */
export interface AgentCtx {
  /** Milliseconds since the epoch. Signals carry it, so replaying a call gives the same signals. */
  now: number;
  /**
   * The tool call about to run, as the host knows it. Absent when the request is not a tool call, and the
   * module then has nothing to say. Whatever is here is checked before it is used: its content was shaped
   * by whoever wrote what the agent read.
   */
  call?: ToolCallInput;
  /** Cancels the pending call. Called by `mitigate` for an enforced block, with the decision's id. */
  deny?: (decisionId: string) => void;
  /** Hands the pending call to a human. Called by `mitigate` for an enforced challenge, with the decision's id. */
  requireApproval?: (decisionId: string) => void;
}

/** The systems this module asks. `taint` and `delegation` are required: a call cannot be vetted without them. */
export interface AgentPorts {
  taint: TaintGate;
  delegation: DelegationVerifier;
  /** Optional. Without a directory the module makes no principal check, and `health` says so. */
  principals?: PrincipalDirectory;
  /** Defaults to the heuristic classifier in this package. */
  classifier?: InjectionClassifier;
}

interface Finding {
  kind: string;
  severity: Severity;
  score: number;
  evidence: Record<string, unknown>;
}

type Check = "taint" | "delegation" | "principal" | "injection";
type Guarded<T> = { ok: true; value: T } | { ok: false; why: "error" | "timeout"; errorName?: string };

/** A violation of the gate's verdict is a fact, so the scores are high; severity is what the policy keys on. */
const TAINT_FINDINGS: Readonly<Record<Exclude<TaintVerdict["action"], "ALLOW">, { severity: Severity; score: number }>> = {
  BLOCK: { severity: "critical", score: 0.95 },
  QUARANTINE_AND_RETRY: { severity: "critical", score: 0.9 },
  REQUIRE_APPROVAL: { severity: "high", score: 0.8 },
  ALLOW_WITH_WARNING: { severity: "low", score: 0.3 },
};
const DELEGATION_SCORE = 0.9;
const PRINCIPAL_SCORE = 0.85;
/** A check that could not be made is reported at the worst case, as `mod-complexity` reports a regex it could not vet. */
const UNVETTED_SCORE = 0.8;
/** The classifier is a signal source, not the safety boundary, so its failure is a smaller doubt. */
const CLASSIFIER_UNVETTED_SCORE = 0.5;
const MAX_REASON = 200;
const MAX_ISSUES = 8;
const MAX_PATH = 64;
const MAX_HASHES = 5;

const clip = (text: string, max: number): string => (text.length > max ? `${text.slice(0, max)}…` : text);
const isAction = (value: unknown): value is TaintVerdict["action"] =>
  value === "ALLOW" || value === "ALLOW_WITH_WARNING" || value === "REQUIRE_APPROVAL" || value === "BLOCK" || value === "QUARANTINE_AND_RETRY";

/**
 * Runs a port and returns what came back, or why nothing did. A port that throws, rejects or overruns its
 * deadline is a check that was not made: it is never mistaken for a pass. A timed-out port keeps running in
 * the background (nothing can cancel it), but shares no state with the next call.
 */
async function guarded<T>(run: () => T | Promise<T>, timeoutMs: number): Promise<Guarded<T>> {
  let timer: NodeJS.Timeout | undefined;
  const deadline = new Promise<Guarded<T>>((resolve) => {
    timer = setTimeout(() => resolve({ ok: false, why: "timeout" }), timeoutMs);
  });
  const attempt = (async (): Promise<Guarded<T>> => {
    try {
      return { ok: true, value: await run() };
    } catch (error) {
      return { ok: false, why: "error", errorName: error instanceof Error ? error.name : typeof error };
    }
  })();
  try {
    return await Promise.race([attempt, deadline]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/** The agent a malformed call claims to come from, for the subject of the signal that reports it. */
function claimedAgent(call: unknown): string {
  if (typeof call === "object" && call !== null && "agentId" in call) {
    const { agentId } = call;
    if (typeof agentId === "string" && agentId.length > 0 && agentId.length <= 256) return agentId;
  }
  return "unknown";
}

/**
 * Vets a pending tool call before it runs. Three sources, one per way an agent goes wrong:
 *
 *   - what it has read is untrusted and what it is about to do is dangerous (`untrusted_to_privileged`,
 *     from the taint gate);
 *   - the authority it presents does not cover the call (`scope_exceeded`, from the delegation verifier
 *     and the principal directory);
 *   - what it has read looks like an attempt to take it over (`injection_suspected`, from the classifier).
 *
 * A call that cannot be checked is reported at the severity of the worst case (`call_unvettable`), not
 * allowed: a malformed call, a port that failed or overran. Detects only (`inspect`); the local actions are
 * handing the host the means to cancel the call or ask a human (`mitigate`).
 *
 * Stateless: it keeps nothing from one call to the next. What the agent was exposed to is what the host
 * says in `call.provenance`.
 */
export class AgentModule implements CounterMeasureModule<AgentCtx> {
  readonly name = "agent";
  readonly version = "0.1.0";
  readonly config: AgentConfig;
  private readonly ports: AgentPorts;
  private readonly classifier: InjectionClassifier;

  constructor(ports: AgentPorts, config: AgentConfigInput = {}) {
    this.config = AgentConfig.parse(config);
    this.ports = ports;
    this.classifier = ports.classifier ?? heuristicInjectionClassifier;
  }

  async inspect(ctx: AgentCtx): Promise<Signal[]> {
    if (ctx.call === undefined) return [];

    const parsed = ToolCall.safeParse(ctx.call);
    if (!parsed.success) {
      const issues = parsed.error.issues.slice(0, MAX_ISSUES).map((issue) => clip(issue.path.map(String).join("."), MAX_PATH));
      const subject: Subject = { type: "agent", id: claimedAgent(ctx.call) };
      return [this.signal(ctx, subject, { kind: "call_unvettable", severity: "high", score: UNVETTED_SCORE, evidence: { check: "call_shape", issues } })];
    }

    const call = parsed.data;
    const subject: Subject = { type: "agent", id: call.agentId };
    const exposure = exposureOf(call, this.config.untrustedSources);
    const [taint, delegation, principal, injection] = await Promise.all([
      this.checkTaint(call, exposure),
      this.checkDelegation(call, exposure, ctx.now),
      this.checkPrincipal(call),
      this.checkInjection(call),
    ]);
    return [...taint, ...delegation, ...principal, ...injection].map((finding) => this.signal(ctx, subject, finding));
  }

  async mitigate(ctx: AgentCtx, decision: Decision): Promise<void> {
    if (!decision.enforced) return;
    // The decision's id, not its reasons: the host can look the decision up, and nothing about why
    // reaches the agent that is being refused.
    if (decision.action === "block") ctx.deny?.(decision.id);
    else if (decision.action === "challenge") ctx.requireApproval?.(decision.id);
  }

  async health(): Promise<{ ok: boolean; detail?: string }> {
    const ports: Array<[string, { health?(): PortHealth | Promise<PortHealth> } | undefined]> = [
      ["taint", this.ports.taint],
      ["delegation", this.ports.delegation],
      ["principals", this.ports.principals],
    ];
    const details: string[] = [];
    let ok = true;
    for (const [name, port] of ports) {
      if (port === undefined) {
        details.push(`${name}: not configured (no ${name} check is made)`);
        continue;
      }
      if (port.health === undefined) {
        details.push(`${name}: ok`);
        continue;
      }
      const checkHealth = port.health.bind(port);
      const result = await guarded(checkHealth, this.config.portTimeoutMs);
      const healthy = result.ok && result.value.ok;
      if (!healthy) ok = false;
      details.push(`${name}: ${result.ok ? (result.value.detail ?? (result.value.ok ? "ok" : "unhealthy")) : `health check ${result.why}`}`);
    }
    details.push(`classifier: ${this.ports.classifier === undefined ? "built-in heuristic" : "custom"}`);
    return { ok, detail: details.join("; ") };
  }

  private signal(ctx: AgentCtx, subject: Subject, finding: Finding): Signal {
    return makeSignal({
      module: this.name,
      kind: finding.kind,
      subject,
      score: finding.score,
      severity: finding.severity,
      evidence: finding.evidence,
      ts: ctx.now,
    });
  }

  /** A check that was not made, with why and (if a port threw) the error's name, never its message. */
  private unvettable(check: Check, result: Extract<Guarded<unknown>, { ok: false }>, extra: Record<string, unknown> = {}): Finding {
    const classifier = check === "injection";
    return {
      kind: "call_unvettable",
      severity: classifier ? "medium" : "high",
      score: classifier ? CLASSIFIER_UNVETTED_SCORE : UNVETTED_SCORE,
      evidence: { check, reason: result.why, ...(result.errorName === undefined ? {} : { errorName: result.errorName }), ...extra },
    };
  }

  private invalidVerdict(check: Check): Finding {
    return this.unvettable(check, { ok: false, why: "error" }, { reason: "invalid_verdict" });
  }

  private async checkTaint(call: ToolCall, exposure: Exposure): Promise<Finding[]> {
    const result = await guarded(
      () => this.ports.taint.evaluate({ call, scopeLevel: exposure.scopeLevel, privateDataSeen: exposure.privateDataSeen, sinkClass: exposure.sinkClass }),
      this.config.portTimeoutMs,
    );
    if (!result.ok) return [this.unvettable("taint", result)];
    const verdict = result.value as { action?: unknown; reason?: unknown } | null | undefined;
    if (typeof verdict !== "object" || verdict === null || !isAction(verdict.action)) return [this.invalidVerdict("taint")];
    if (verdict.action === "ALLOW") return [];

    const { severity, score } = TAINT_FINDINGS[verdict.action];
    const hashes = call.provenance.filter((span) => isUntrusted(span, this.config.untrustedSources)).slice(0, MAX_HASHES).map((span) => span.spanHash);
    return [
      {
        kind: "untrusted_to_privileged",
        severity,
        score,
        evidence: {
          verdict: verdict.action,
          ...(typeof verdict.reason === "string" ? { reason: clip(verdict.reason, MAX_REASON) } : {}),
          tool: call.tool.name,
          sinkClass: exposure.sinkClass,
          scopeLevel: exposure.scopeLevel,
          privateDataSeen: exposure.privateDataSeen,
          untrustedSpans: exposure.untrustedSpans,
          derivedSpans: exposure.derivedSpans,
          privateSpans: exposure.privateSpans,
          spanHashes: hashes,
        },
      },
    ];
  }

  private async checkDelegation(call: ToolCall, exposure: Exposure, now: number): Promise<Finding[]> {
    const credential = call.delegation;
    if (credential === undefined) {
      // No credential is no authority, for a tool with no sink as much as for one with.
      return [
        { kind: "scope_exceeded", severity: "high", score: DELEGATION_SCORE, evidence: { check: "delegation", reason: "no_credential", tool: call.tool.name } },
      ];
    }
    const result = await guarded(
      () =>
        this.ports.delegation.verify({
          credential: { id: credential.id, ...(credential.token === undefined ? {} : { token: credential.token }), claimedScopes: credential.scopes },
          facts: {
            tool: call.tool.name,
            sinks: call.tool.capabilities,
            sinkClass: exposure.sinkClass,
            ...(call.destinationHost === undefined ? {} : { host: call.destinationHost }),
            taintLevel: exposure.scopeLevel,
            now: Math.floor(now / 1000),
          },
        }),
      this.config.portTimeoutMs,
    );
    if (!result.ok) return [this.unvettable("delegation", result)];
    const verdict = result.value as { ok?: unknown; reason?: unknown; caveat?: unknown } | null | undefined;
    if (typeof verdict !== "object" || verdict === null || typeof verdict.ok !== "boolean") return [this.invalidVerdict("delegation")];
    if (verdict.ok) return [];
    return [
      {
        kind: "scope_exceeded",
        severity: "high",
        score: DELEGATION_SCORE,
        evidence: {
          check: "delegation",
          reason: typeof verdict.reason === "string" ? clip(verdict.reason, MAX_REASON) : "denied",
          ...(typeof verdict.caveat === "string" ? { caveat: clip(verdict.caveat, 32) } : {}),
          credentialId: credential.id,
          tool: call.tool.name,
        },
      },
    ];
  }

  private async checkPrincipal(call: ToolCall): Promise<Finding[]> {
    const directory = this.ports.principals;
    if (directory === undefined) return [];
    const result = await guarded(
      () => directory.isAllowed({ agentId: call.agentId, sessionId: call.sessionId, tool: call.tool.name, sinks: call.tool.capabilities }),
      this.config.portTimeoutMs,
    );
    if (!result.ok) return [this.unvettable("principal", result)];
    const verdict = result.value as { allowed?: unknown; reason?: unknown } | null | undefined;
    if (typeof verdict !== "object" || verdict === null || typeof verdict.allowed !== "boolean") return [this.invalidVerdict("principal")];
    if (verdict.allowed) return [];
    return [
      {
        kind: "scope_exceeded",
        severity: "high",
        score: PRINCIPAL_SCORE,
        evidence: { check: "principal", reason: typeof verdict.reason === "string" ? clip(verdict.reason, MAX_REASON) : "denied", tool: call.tool.name },
      },
    ];
  }

  /** Classify the text of untrusted spans, within the scan budget. Reports the highest scores first, up to the cap. */
  private async checkInjection(call: ToolCall): Promise<Finding[]> {
    const flagged: Array<{ order: number; verdict: InjectionVerdict; spanHash: string; source: string; truncated: boolean }> = [];
    let budget = this.config.maxScanChars;
    let order = 0;
    for (const span of call.provenance) {
      if (span.text === undefined || !isUntrusted(span, this.config.untrustedSources)) continue;
      if (budget <= 0) break;
      const text = span.text.length > budget ? span.text.slice(0, budget) : span.text;
      const truncated = text.length < span.text.length;
      budget -= text.length;
      const result = await guarded(() => this.classifier.classify(text), this.config.portTimeoutMs);
      // A classifier that fails once is not asked again for this call: it may be hung, and each ask costs a deadline.
      if (!result.ok) return [this.unvettable("injection", result)];
      const verdict = result.value as { score?: unknown; features?: unknown } | null | undefined;
      if (typeof verdict !== "object" || verdict === null || typeof verdict.score !== "number" || !Number.isFinite(verdict.score) || verdict.score < 0 || verdict.score > 1) {
        return [this.invalidVerdict("injection")];
      }
      if (verdict.score >= this.config.injectionMinScore) {
        const features = Array.isArray(verdict.features) ? verdict.features.filter((feature): feature is string => typeof feature === "string").slice(0, 16) : [];
        flagged.push({ order, verdict: { score: verdict.score, features }, spanHash: span.spanHash, source: span.source, truncated });
      }
      order += 1;
    }
    return flagged
      .sort((a, b) => b.verdict.score - a.verdict.score || a.order - b.order)
      .slice(0, this.config.maxInjectionSignals)
      .map(({ verdict, spanHash, source, truncated }) => ({
        kind: "injection_suspected",
        severity: "medium" as const,
        score: verdict.score,
        evidence: { score: verdict.score, features: [...verdict.features], spanHash, source, ...(truncated ? { truncated: true } : {}) },
      }));
  }
}

export function createAgentModule(ports: AgentPorts, config: AgentConfigInput = {}): AgentModule {
  return new AgentModule(ports, config);
}

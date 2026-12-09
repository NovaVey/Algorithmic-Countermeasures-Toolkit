import { z } from "zod";

/**
 * A tool call is built from what an agent read, so everything in it is shaped by
 * whoever wrote that content. Every array has a `.max()`: from zod 4.6.6 an oversized
 * array fails before any element is parsed, but only when the schema starts with a
 * size limit (docs/adr/0007-zod-4.md).
 */
export const MAX_PROVENANCE_SPANS = 256;
export const MAX_CAPABILITIES = 16;
export const MAX_CLAIMED_SCOPES = 256;
/** Characters of one span's text the schema accepts. The classifier reads far less: see `AgentConfig.maxScanChars`. */
export const MAX_SPAN_TEXT = 262_144;
export const MAX_TOKEN_LENGTH = 8_192;

/** Where content that entered the agent's context came from. */
export const PROVENANCE_SOURCES = ["user", "system", "tool_output", "web", "file"] as const;
export type ProvenanceSource = (typeof PROVENANCE_SOURCES)[number];

/**
 * What a tool can do to the world, in the vocabulary taint-tracked-tool-broker,
 * attenuated-delegation-chain and principal-graph already share. A tool with no
 * capability is not a sink: nothing it does needs gating.
 */
export const SINK_CAPABILITIES = [
  "exec:shell",
  "exec:code",
  "write:fs",
  "write:external-account",
  "write:agent-memory",
  "finance:purchase",
  "irreversible:other",
  "net:outbound",
  "net:email",
  "net:api-call",
  "net:post-message",
] as const;
export type SinkCapability = (typeof SINK_CAPABILITIES)[number];

export type SinkClass = "EXEC" | "MUTATE" | "EXFIL" | "NONE";
/** CLEAN: nothing untrusted has entered the scope. DERIVED_UNTRUSTED: only quarantine-extracted values have. RAW_UNTRUSTED: raw untrusted content has. */
export type TaintLevel = "CLEAN" | "DERIVED_UNTRUSTED" | "RAW_UNTRUSTED";

const CLASS_OF: Readonly<Record<SinkCapability, Exclude<SinkClass, "NONE">>> = {
  "exec:shell": "EXEC",
  "exec:code": "EXEC",
  "write:fs": "MUTATE",
  "write:external-account": "MUTATE",
  "write:agent-memory": "MUTATE",
  "finance:purchase": "MUTATE",
  "irreversible:other": "MUTATE",
  "net:outbound": "EXFIL",
  "net:email": "EXFIL",
  "net:api-call": "EXFIL",
  "net:post-message": "EXFIL",
};

/** Execution is the worst class (it needs no private data to be catastrophic), then exfiltration, then plain mutation. */
const SINK_SEVERITY: Readonly<Record<SinkClass, number>> = { NONE: 0, MUTATE: 1, EXFIL: 2, EXEC: 3 };

/** A tool with capabilities in several classes is gated by the worst of them. */
export function sinkClassOf(capabilities: readonly SinkCapability[]): SinkClass {
  let worst: SinkClass = "NONE";
  for (const capability of capabilities) {
    const sinkClass = CLASS_OF[capability];
    if (SINK_SEVERITY[sinkClass] > SINK_SEVERITY[worst]) worst = sinkClass;
  }
  return worst;
}

const LEVEL_RANK: Readonly<Record<TaintLevel, number>> = { CLEAN: 0, DERIVED_UNTRUSTED: 1, RAW_UNTRUSTED: 2 };

export function maxTaint(a: TaintLevel, b: TaintLevel): TaintLevel {
  return LEVEL_RANK[b] > LEVEL_RANK[a] ? b : a;
}

export function taintAtMost(level: TaintLevel, ceiling: TaintLevel): boolean {
  return LEVEL_RANK[level] <= LEVEL_RANK[ceiling];
}

const bounded = (max: number) => z.string().min(1).max(max);

/**
 * One thing that entered the agent's context in the current scope. `provenance`
 * lists all of them, not only what appears in this call's arguments: a paraphrase
 * shares no text with its source, so the gate looks at exposure, not at content
 * (taint-tracked-tool-broker's lesson).
 */
export const Span = z.object({
  source: z.enum(PROVENANCE_SOURCES),
  trust: z.enum(["trusted", "untrusted"]),
  spanHash: bounded(128),
  /** Untrusted content that has been through a sanctioned quarantine step and reduced to schema-checked values. */
  derived: z.boolean().default(false),
  /** The span holds private data. Untrusted content plus private data plus a way out is the lethal trifecta. */
  private: z.boolean().default(false),
  /** The span's text, for the injection classifier. Optional: a host may pass only the hash and give up that check. */
  text: z.string().max(MAX_SPAN_TEXT).optional(),
});
export type Span = z.output<typeof Span>;

/** The delegation the agent presents for this call. The token is opaque here: only the verifier reads it. */
export const Credential = z.object({
  id: bounded(256),
  token: z.string().min(1).max(MAX_TOKEN_LENGTH).optional(),
  /** What the agent says the credential grants. Never trusted: the verifier decides. */
  scopes: z.array(bounded(256)).max(MAX_CLAIMED_SCOPES).default([]),
});
export type Credential = z.output<typeof Credential>;

export const ToolCall = z.object({
  id: bounded(128),
  agentId: bounded(256),
  sessionId: bounded(256),
  tool: z.object({
    name: bounded(128),
    /** From the host's own tool registry, never from the agent. */
    capabilities: z.array(z.enum(SINK_CAPABILITIES)).max(MAX_CAPABILITIES).default([]),
  }),
  args: z.record(z.string(), z.unknown()).default({}),
  provenance: z.array(Span).max(MAX_PROVENANCE_SPANS).default([]),
  delegation: Credential.optional(),
  /** Where the call sends data, if it is a network sink: found by the host, as the taint broker does for its egress check. */
  destinationHost: bounded(253).optional(),
});
export type ToolCall = z.output<typeof ToolCall>;
export type ToolCallInput = z.input<typeof ToolCall>;

/** What the agent has been exposed to, and what the tool can do. */
export interface Exposure {
  scopeLevel: TaintLevel;
  privateDataSeen: boolean;
  sinkClass: SinkClass;
  untrustedSpans: number;
  derivedSpans: number;
  privateSpans: number;
}

/** A source that is untrusted whatever the host labelled it. See `AgentConfig.untrustedSources`. */
export function isUntrusted(span: Span, alwaysUntrusted: readonly ProvenanceSource[]): boolean {
  return span.trust === "untrusted" || alwaysUntrusted.includes(span.source);
}

export function exposureOf(call: ToolCall, alwaysUntrusted: readonly ProvenanceSource[]): Exposure {
  let scopeLevel: TaintLevel = "CLEAN";
  let untrustedSpans = 0;
  let derivedSpans = 0;
  let privateSpans = 0;
  for (const span of call.provenance) {
    if (span.private) privateSpans += 1;
    if (!isUntrusted(span, alwaysUntrusted)) continue;
    untrustedSpans += 1;
    if (span.derived) {
      derivedSpans += 1;
      scopeLevel = maxTaint(scopeLevel, "DERIVED_UNTRUSTED");
    } else {
      scopeLevel = maxTaint(scopeLevel, "RAW_UNTRUSTED");
    }
  }
  return {
    scopeLevel,
    privateDataSeen: privateSpans > 0,
    sinkClass: sinkClassOf(call.tool.capabilities),
    untrustedSpans,
    derivedSpans,
    privateSpans,
  };
}

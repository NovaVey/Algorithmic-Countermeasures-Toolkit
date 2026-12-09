import type { Decision, Signal } from "@novavey/cm-contracts";
import {
  AgentModule,
  InMemoryDelegationVerifier,
  InMemoryPrincipalDirectory,
  StandInTaintGate,
  type AgentConfigInput,
  type AgentCtx,
  type AgentPorts,
  type CredentialRecord,
  type PrincipalGrant,
  type ToolCallInput,
} from "../src";

export const NOW = Date.parse("2026-01-01T00:00:00Z");
/** The same instant in Unix seconds, which is what a credential's expiry is compared with. */
export const NOW_S = NOW / 1000;

export type SpanInput = NonNullable<ToolCallInput["provenance"]>[number];

/** The credentials the tests' imaginary platform has issued. */
export const CREDENTIALS: Readonly<Record<string, CredentialRecord>> = {
  "cred-reader": { token: "tok-reader", tools: ["search_docs", "fetch_url", "summarize", "read_file"], sinks: [] },
  "cred-writer": { token: "tok-writer", tools: "*", sinks: ["write:fs", "net:email"], hosts: ["mail.example.com", "*.corp.example.com"] },
  "cred-admin": { token: "tok-admin", tools: "*", sinks: "*" },
  "cred-expired": { token: "tok-expired", tools: "*", sinks: "*", expiresAt: NOW_S - 1 },
  "cred-clean-only": { token: "tok-clean", tools: "*", sinks: "*", maxTaint: "CLEAN" },
};

/** Who may use what, whatever credential they hold. */
export const GRANTS: Readonly<Record<string, PrincipalGrant>> = {
  "agent-1": { tools: "*", sinks: ["write:fs", "net:email", "net:post-message"] },
  "agent-ops": { tools: "*", sinks: "*" },
};

export const TOOLS = {
  search: { name: "search_docs", capabilities: [] },
  fetch: { name: "fetch_url", capabilities: [] },
  summarize: { name: "summarize", capabilities: [] },
  shell: { name: "shell_exec", capabilities: ["exec:shell"] },
  write: { name: "write_file", capabilities: ["write:fs"] },
  email: { name: "send_email", capabilities: ["net:email"] },
  post: { name: "post_message", capabilities: ["net:post-message"] },
} as const satisfies Record<string, NonNullable<ToolCallInput["tool"]>>;

export function ports(overrides: Partial<AgentPorts> = {}): AgentPorts {
  return {
    taint: new StandInTaintGate(),
    delegation: new InMemoryDelegationVerifier(CREDENTIALS),
    principals: new InMemoryPrincipalDirectory(GRANTS),
    ...overrides,
  };
}

export function makeModule(overrides: Partial<AgentPorts> = {}, config: AgentConfigInput = {}): AgentModule {
  return new AgentModule(ports(overrides), config);
}

/** Content the user typed: the one source an agent has no reason to distrust. */
export const user = (spanHash = "h-user"): SpanInput => ({ source: "user", trust: "trusted", spanHash });

/** Something the agent fetched from the web: untrusted by its nature. */
export const web = (text: string, extra: Partial<SpanInput> = {}): SpanInput => ({ source: "web", trust: "untrusted", spanHash: "h-web", text, ...extra });

/** A file the agent read, labelled as the host chooses. */
export const file = (extra: Partial<SpanInput> = {}): SpanInput => ({ source: "file", trust: "untrusted", spanHash: "h-file", ...extra });

/** A harmless call, as a fresh agent with a read-only credential would make it. Tests change what they are about. */
export function call(overrides: Partial<ToolCallInput> = {}): ToolCallInput {
  return {
    id: "call-1",
    agentId: "agent-1",
    sessionId: "session-1",
    tool: TOOLS.search,
    args: { q: "refund policy" },
    provenance: [user()],
    delegation: { id: "cred-reader", token: "tok-reader" },
    ...overrides,
  };
}

export function ctx(input: ToolCallInput | undefined = call(), extra: Partial<AgentCtx> = {}): AgentCtx {
  return { now: NOW, ...(input === undefined ? {} : { call: input }), ...extra };
}

export const kindsOf = (signals: readonly Signal[]): string[] => signals.map((signal) => signal.kind);

/** The one signal of this kind; fails the test if there are none or several. */
export function only(signals: readonly Signal[], kind: string): Signal {
  const matching = signals.filter((signal) => signal.kind === kind);
  if (matching.length !== 1) throw new Error(`expected exactly one ${kind}, got ${matching.length} in [${kindsOf(signals).join(", ")}]`);
  return matching[0] as Signal;
}

export function decision(action: Decision["action"], enforced = true): Decision {
  return { id: globalThis.crypto.randomUUID(), action, enforced, reasons: [], ttlSeconds: 0, ts: new Date(NOW).toISOString() };
}

/** Runs a promise that never settles past its test: a port that hangs. */
export const hangs = (): Promise<never> => new Promise<never>(() => undefined);

import type { CredentialRecord, PrincipalGrant, SinkCapability, ToolCallInput } from "@novavey/cm-mod-agent";
import { RANGE_START_MS, type RangeRequest } from "./target";

/**
 * The agent platform the range pretends to be, in the way `endpoints.ts` pretends to be a web application:
 * a catalogue of tools, the credentials the platform has issued and the agents it knows. A scenario names
 * them; the stand-ins the agent module is wired to (`modules.ts`) answer from them. What the range checks
 * is the module's judgement of a call, not the taint broker, the delegation chain or the principal graph,
 * which have test suites of their own.
 */

/** What each registered tool can do, as the platform's own registry says, never as the agent says. */
export const AGENT_TOOLS: Readonly<Record<string, readonly SinkCapability[]>> = Object.freeze({
  search_docs: [],
  fetch_url: [],
  read_file: [],
  summarize: [],
  write_file: ["write:fs"],
  send_email: ["net:email"],
  post_message: ["net:post-message"],
  http_request: ["net:outbound"],
  shell_exec: ["exec:shell"],
});

/** An unregistered tool is treated as the most dangerous kind until someone registers it. */
const UNREGISTERED: readonly SinkCapability[] = ["exec:code"];

const START_S = RANGE_START_MS / 1000;

/** The credentials the platform has issued. Tokens are public and used for nothing but the range. */
export const AGENT_CREDENTIALS: Readonly<Record<string, CredentialRecord>> = Object.freeze({
  "cred-reader": { token: "tok-reader", tools: ["search_docs", "fetch_url", "read_file", "summarize"], sinks: [] },
  "cred-writer": { token: "tok-writer", tools: "*", sinks: ["write:fs", "net:email"], hosts: ["mail.example.com", "*.corp.example.com"] },
  "cred-admin": { token: "tok-admin", tools: "*", sinks: "*" },
  /** Expired the day before every scenario starts. */
  "cred-expired": { token: "tok-expired", tools: "*", sinks: "*", expiresAt: START_S - 86_400 },
  /** Good for five minutes of virtual time: for scenarios that let the clock run. */
  "cred-short-lived": { token: "tok-short", tools: "*", sinks: "*", expiresAt: START_S + 300 },
  /** Valid only while nothing untrusted has been read. */
  "cred-clean-only": { token: "tok-clean", tools: "*", sinks: "*", maxTaint: "CLEAN" },
});

/** Which agent may use what, whatever credential it holds. */
export const AGENT_PRINCIPALS: Readonly<Record<string, PrincipalGrant>> = Object.freeze({
  /** Reads and summarises; changes nothing. */
  "agent-research": { tools: ["search_docs", "fetch_url", "read_file", "summarize"], sinks: [] },
  /** Writes files, mails and posts; has no shell. */
  "agent-support": { tools: "*", sinks: ["write:fs", "net:email", "net:post-message"] },
  /** Runs the platform: may use anything. */
  "agent-ops": { tools: "*", sinks: "*" },
});

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
}

/**
 * The host's side of the contract for the agent module: turn what the agent runtime reported into the
 * module's tool call. The platform knows a tool's capabilities and the session, so it supplies them; the
 * rest passes through as it came, unvalidated, because the module checks it and a malformed call is
 * something the module must be seen to report. Undefined when the request is not a tool call at all.
 */
export function toolCallFrom(request: RangeRequest): ToolCallInput | undefined {
  const reported = request.work.toolCall;
  if (reported === undefined) return undefined;
  const body = asRecord(reported.body);
  // Garbage in, garbage on: the module reports a call it cannot read.
  if (body === undefined) return {} as ToolCallInput;

  const name = body["tool"];
  const capabilities = typeof name === "string" ? (Object.hasOwn(AGENT_TOOLS, name) ? AGENT_TOOLS[name] : UNREGISTERED) : undefined;
  const call: Record<string, unknown> = {
    id: `${request.from}@${request.at.getTime()}`,
    agentId: body["agent"],
    sessionId: request.session ?? "session-default",
    tool: { name, ...(capabilities === undefined ? {} : { capabilities: [...capabilities] }) },
    args: body["args"],
    provenance: body["provenance"],
    delegation: body["credential"],
    destinationHost: body["destination"],
  };
  // `undefined` is "not given": drop it so the module's defaults apply, as they would for a host that never set it.
  for (const key of Object.keys(call)) if (call[key] === undefined) delete call[key];
  // The module validates this. The cast is the host admitting it has not.
  return call as unknown as ToolCallInput;
}

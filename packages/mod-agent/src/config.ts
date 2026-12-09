import { z } from "zod";
import { PROVENANCE_SOURCES } from "./call";

/** Limits for one tool call. Every default is finite: a limit left unset is a limit an attacker gets to choose. */
export const AgentConfig = z
  .object({
    /**
     * Most characters of untrusted text the injection classifier reads for one call,
     * across all spans. Content past it is not read, and the signal says so. The
     * classifier is a signal source, not the safety boundary: the taint gate does not
     * read content at all, so padding a payload past this limit does not get it past the gate.
     */
    maxScanChars: z.number().int().positive().max(1_000_000).default(32_768),
    /** The lowest classifier score that becomes an `injection_suspected` signal. */
    injectionMinScore: z.number().min(0).max(1).default(0.5),
    /** Most `injection_suspected` signals one call may produce, highest scores first. */
    maxInjectionSignals: z.number().int().positive().max(32).default(3),
    /**
     * How long any one port may take before its check counts as not made. Keep it below
     * the registry's budget for this module (250 ms unless the registration sets one),
     * or the registry fails open with `module_timeout` before this module can fail closed.
     */
    portTimeoutMs: z.number().positive().max(10_000).default(100),
    /**
     * Sources that are untrusted whatever the host labelled them. A web page cannot be trusted,
     * and a host that labels one `trusted` has blinded the taint gate without meaning to.
     */
    untrustedSources: z.array(z.enum(PROVENANCE_SOURCES)).max(PROVENANCE_SOURCES.length).default(["web"]),
  })
  .strict();

export type AgentConfig = z.output<typeof AgentConfig>;
export type AgentConfigInput = z.input<typeof AgentConfig>;

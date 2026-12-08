import { z } from "zod";
import { Decision } from "./decision";
import { Signal } from "./signal";

export const Mode = z.enum(["shadow", "enforce"]);
export type Mode = z.infer<typeof Mode>;

export const Sha256Hex = z.string().regex(/^[0-9a-f]{64}$/, "expected 64 lowercase hex characters");

/** `prevHash` of the first event in a chain. */
export const GENESIS_HASH = "0".repeat(64);

/**
 * One entry in the tamper-evident decision log.
 *
 * `hash` covers every other field, including `prevHash`, so editing, removing
 * or reordering any event breaks verification from that point on.
 *
 * `decision` is embedded (not just referenced by `decisionId`) so the log alone
 * answers "what was decided, from which signals, under which policy version".
 */
export const AuditEvent = z.object({
  id: z.string().uuid(),
  decisionId: z.string().uuid(),
  decision: Decision,
  signals: z.array(Signal),
  policyVersion: z.string(),
  mode: Mode,
  prevHash: Sha256Hex,
  hash: Sha256Hex,
});
export type AuditEvent = z.infer<typeof AuditEvent>;

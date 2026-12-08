import type { Action, Decision, Signal } from "@novavey/cm-contracts";
import { AbuseModule, solveChallenge, type AbuseConfigInput, type AbuseCtx, type AbuseModuleOptions } from "../src";

export const NOW = Date.parse("2026-01-01T00:00:00Z");
export const IP = "203.0.113.7";

/** Fixed keys, so jitter, fingerprints and challenges are the same on every run. Production keys are random. */
export const POW_KEY = Uint8Array.from({ length: 32 }, (_, i) => (i * 11 + 3) & 255);
export const HASH_KEY = Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + 1) & 255);

/** Salt bytes that differ on every call but not between runs. */
export function counterBytes(): (size: number) => Uint8Array {
  let counter = 0;
  return (size) => {
    counter += 1;
    const bytes = new Uint8Array(size);
    new DataView(bytes.buffer).setUint32(size - 4, counter);
    return bytes;
  };
}

/**
 * A module for tests: no jitter (so limits are exact) and easy proofs (8 bits,
 * about 256 hashes) unless the test says otherwise.
 */
export function makeModule(config: AbuseConfigInput = {}, options: AbuseModuleOptions = {}): AbuseModule {
  return new AbuseModule(
    { jitter: 0, ...config, pow: { difficultyBits: 8, ...config.pow } },
    { powKey: POW_KEY, hashKey: HASH_KEY, randomBytes: counterBytes(), ...options },
  );
}

export function ctx(overrides: Partial<AbuseCtx> = {}): AbuseCtx {
  return { now: NOW, ip: IP, ...overrides };
}

export const kindsOf = (signals: readonly Signal[]): string[] => signals.map((signal) => signal.kind);

/** The one signal of this kind; fails the test if there are none or several. */
export function only(signals: readonly Signal[], kind: string): Signal {
  const matches = signals.filter((signal) => signal.kind === kind);
  if (matches.length !== 1) throw new Error(`expected exactly one ${kind} signal, got ${matches.length}: ${JSON.stringify(kindsOf(signals))}`);
  return matches[0] as Signal;
}

export const maxScore = (signals: readonly Signal[]): number => signals.reduce((best, signal) => Math.max(best, signal.score), 0);

const TTL: Record<Action, number> = { allow: 0, throttle: 30, challenge: 120, block: 300 };

/** An enforced decision, as the engine would hand it to `mitigate`. */
export function decisionOf(action: Action, overrides: Partial<Decision> = {}): Decision {
  return { id: globalThis.crypto.randomUUID(), action, enforced: true, reasons: [], ttlSeconds: TTL[action], ts: new Date(NOW).toISOString(), ...overrides };
}

/** Ask the module for a challenge on behalf of `ip` and solve it, as a client would. */
export function proofFor(module: AbuseModule, ip: string, now: number): { challenge: string; nonce: string } {
  const issued = module.issueChallenge({ now, ip });
  if (!issued) throw new Error("the challenge endpoint refused to issue one");
  const nonce = solveChallenge(issued.challenge);
  if (nonce === undefined) throw new Error("no solution found");
  return { challenge: issued.challenge, nonce };
}

/** Send `count` requests from `make(i)` and return everything they produced, in order. */
export async function sendMany(module: AbuseModule, count: number, make: (index: number) => AbuseCtx): Promise<Signal[][]> {
  const results: Signal[][] = [];
  for (let i = 0; i < count; i += 1) results.push(await module.inspect(make(i)));
  return results;
}

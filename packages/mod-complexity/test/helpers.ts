import type { Signal, Subject } from "@novavey/cm-contracts";
import { ComplexityModule, type ComplexityConfigInput, type ComplexityCtx, type ComplexityModuleOptions } from "../src";

export const SUBJECT: Subject = { type: "ip", id: "203.0.113.7" };
export const NOW = Date.parse("2026-01-01T00:00:00Z");

/** A fixed key, so seeded hashes are the same on every run. Production keys are random. */
export const HASH_KEY = Uint8Array.from({ length: 32 }, (_, i) => i * 7 + 1);

// --- modules ----------------------------------------------------------------

const opened: ComplexityModule[] = [];

/** A module that `closeModules` will shut down. Call `closeModules` from an `afterEach`. */
export function openModule(config: ComplexityConfigInput = {}, options: ComplexityModuleOptions = { hashKey: HASH_KEY }): ComplexityModule {
  const module = new ComplexityModule(config, options);
  opened.push(module);
  return module;
}

/** An opened module whose workers are already up. */
export async function readyModule(config: ComplexityConfigInput = {}, options?: ComplexityModuleOptions): Promise<ComplexityModule> {
  const module = openModule(config, options);
  await module.ready();
  return module;
}

export async function closeModules(): Promise<void> {
  await Promise.all(opened.splice(0).map((module) => module.close()));
}

export function ctx(overrides: Partial<ComplexityCtx> = {}): ComplexityCtx {
  return { now: NOW, subject: SUBJECT, ...overrides };
}

// --- reading signals ----------------------------------------------------------

export const kindsOf = (signals: readonly Signal[]): string[] => signals.map((signal) => signal.kind);

/** The one signal of this kind; fails the test if there are none or several. */
export function only(signals: readonly Signal[], kind: string): Signal {
  const matches = signals.filter((signal) => signal.kind === kind);
  if (matches.length !== 1) throw new Error(`expected exactly one ${kind} signal, got ${matches.length}: ${JSON.stringify(kindsOf(signals))}`);
  return matches[0] as Signal;
}

/** The highest severity among the signals, or undefined for none. */
export function worstOf(signals: readonly Signal[]): Signal["severity"] | undefined {
  const order: Signal["severity"][] = ["info", "low", "medium", "high", "critical"];
  return signals.map((signal) => signal.severity).sort((a, b) => order.indexOf(b) - order.indexOf(a))[0];
}

// --- hostile inputs -------------------------------------------------------------

/** `[[[...]]]`, `depth` levels deep. */
export const nestedArrays = (depth: number): string => "[".repeat(depth) + "]".repeat(depth);

/** `{"a":{"a":...1...}}`, `depth` levels deep. */
export const nestedObjects = (depth: number): string => '{"a":'.repeat(depth) + "1" + "}".repeat(depth);

/** `[0,0,0,...]` with `length` elements. */
export const arrayOf = (length: number): string => `[${Array.from({ length }, () => "0").join(",")}]`;

/** `{"k0":0,"k1":0,...}` with `keys` members. */
export const objectOf = (keys: number): string => `{${Array.from({ length: keys }, (_, i) => `"k${i}":0`).join(",")}}`;

/** A pattern that makes a backtracking engine take exponential time on `catastrophicInput`. */
export const CATASTROPHIC = { pattern: "(a+)+$", input: `${"a".repeat(40)}!` } as const;
export const HARMLESS = { pattern: "^[a-z]+$", input: "hello" } as const;

// --- hash flooding ----------------------------------------------------------------

/** Java's `String.hashCode`: the kind of weak, publicly known hash that flooding attacks target. */
export function javaHashCode(text: string): number {
  let hash = 0;
  for (let i = 0; i < text.length; i += 1) hash = (Math.imul(31, hash) + text.charCodeAt(i)) | 0;
  return hash;
}

/**
 * "Aa" and "BB" hash alike (31*65+97 = 31*66+66), so every concatenation of
 * `blocks` such pairs collides with every other: 2^blocks distinct keys, one hash code.
 */
export function collidingKeys(blocks: number): string[] {
  let keys = [""];
  for (let i = 0; i < blocks; i += 1) keys = keys.flatMap((prefix) => [`${prefix}Aa`, `${prefix}BB`]);
  return keys;
}

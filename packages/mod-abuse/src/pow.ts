import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { BoundedMap } from "./lru";

/**
 * Stateless proof of work.
 *
 * A challenge says: find a nonce such that SHA-256(challenge ":" nonce) starts
 * with `bits` zero bits. It costs the client about 2^bits hashes and the server
 * one hash to check. The server remembers nothing about challenges it has
 * issued: the challenge carries its own expiry and difficulty and is
 * authenticated with an HMAC that also covers who it was issued to, so it
 * cannot be forged, extended, made easier, or passed to someone else.
 *
 *   v1 . kid . expiresAt . bits . salt . mac
 *
 * The only state is the set of challenges already solved, kept until they
 * expire so that a solution cannot be spent twice.
 */

const SHAPE = /^v1\.([0-9a-f]{8})\.(\d{1,16})\.(\d{1,2})\.([0-9a-f]{16})\.([0-9a-f]{32})$/;
const NONCE = /^[A-Za-z0-9_-]{1,64}$/;
const MAC_BYTES = 16;
const SALT_BYTES = 8;
const MAX_CHALLENGE_LENGTH = 128;

export interface Challenge {
  challenge: string;
  /** Milliseconds, in the module's own time. */
  expiresAt: number;
  difficultyBits: number;
}

export type PowVerdict =
  | { status: "ok" }
  /** Authentic, but too old, or issued under another key or difficulty. Not an attack: ask again. */
  | { status: "stale"; reason: "expired" | "superseded" }
  /** Authentic and already spent. */
  | { status: "replayed" }
  /** Valid, but there is no room to remember it was spent, so it is not accepted. */
  | { status: "busy" }
  | { status: "invalid"; reason: "malformed" | "bad_mac" | "insufficient_work" };

export interface PowOptions {
  /** At least 32 bytes. Share one key across instances so any of them can verify. */
  key: Uint8Array;
  difficultyBits: number;
  ttlMs: number;
  maxReplayEntries: number;
  randomBytes?: (size: number) => Uint8Array;
}

/** Leading zero bits of a digest. */
export function leadingZeroBits(digest: Uint8Array): number {
  let bits = 0;
  for (const byte of digest) {
    if (byte === 0) {
      bits += 8;
      continue;
    }
    return bits + Math.clz32(byte) - 24;
  }
  return bits;
}

function workDigest(challenge: string, nonce: string): Buffer {
  return createHash("sha256").update(challenge).update(":").update(nonce).digest();
}

export class PowService {
  private readonly key: Buffer;
  private readonly kid: string;
  private readonly spent: BoundedMap<string, number>;
  private readonly random: (size: number) => Uint8Array;

  constructor(private readonly options: PowOptions) {
    if (options.key.byteLength < 32) throw new RangeError("the proof-of-work key must be at least 32 bytes");
    this.key = Buffer.from(options.key);
    this.kid = createHash("sha256").update("kid:").update(this.key).digest("hex").slice(0, 8);
    this.spent = new BoundedMap(options.maxReplayEntries);
    this.random = options.randomBytes ?? ((size) => randomBytes(size));
  }

  get replaySize(): number {
    return this.spent.size;
  }

  /** A challenge for `subject`, valid for the configured time. */
  issue(subject: string, now: number): Challenge {
    const expiresAt = Math.floor(now) + this.options.ttlMs;
    const salt = Buffer.from(this.random(SALT_BYTES)).toString("hex");
    const body = `v1.${this.kid}.${expiresAt}.${this.options.difficultyBits}.${salt}`;
    return { challenge: `${body}.${this.mac(subject, body)}`, expiresAt, difficultyBits: this.options.difficultyBits };
  }

  /** Check a solution presented by `subject`. Anything may be passed: it comes from a client. */
  verify(subject: string, challenge: unknown, nonce: unknown, now: number): PowVerdict {
    if (typeof challenge !== "string" || typeof nonce !== "string") return { status: "invalid", reason: "malformed" };
    if (challenge.length > MAX_CHALLENGE_LENGTH || !NONCE.test(nonce)) return { status: "invalid", reason: "malformed" };
    const parts = SHAPE.exec(challenge);
    if (!parts) return { status: "invalid", reason: "malformed" };
    const [, kid = "", expires = "", bits = "", , presentedMac = ""] = parts;

    // Issued by some other key: a restart, a rotation, another instance. Nobody can tell a forgery from that, and it is not worth blocking over.
    if (kid !== this.kid) return { status: "stale", reason: "superseded" };

    const body = challenge.slice(0, challenge.lastIndexOf("."));
    const expected = Buffer.from(this.mac(subject, body), "hex");
    const presented = Buffer.from(presentedMac, "hex");
    // SHAPE already insists on 32 hex digits; this keeps timingSafeEqual (which throws on a length mismatch) from ever being reached with the wrong size.
    if (presented.length !== MAC_BYTES || !timingSafeEqual(presented, expected)) return { status: "invalid", reason: "bad_mac" };

    // Authentic from here on.
    const expiresAt = Number(expires);
    if (expiresAt < now) return { status: "stale", reason: "expired" };
    if (Number(bits) < this.options.difficultyBits) return { status: "stale", reason: "superseded" };

    const spentUntil = this.spent.peek(presentedMac);
    if (spentUntil !== undefined && spentUntil >= now) return { status: "replayed" };

    if (leadingZeroBits(workDigest(challenge, nonce)) < Number(bits)) return { status: "invalid", reason: "insufficient_work" };

    this.forgetExpired(now);
    if (this.spent.size >= this.options.maxReplayEntries) return { status: "busy" };
    this.spent.set(presentedMac, expiresAt);
    return { status: "ok" };
  }

  private mac(subject: string, body: string): string {
    return createHmac("sha256", this.key).update(JSON.stringify([subject, body])).digest().subarray(0, MAC_BYTES).toString("hex");
  }

  private forgetExpired(now: number): void {
    for (const [id, expiresAt] of this.spent) {
      if (expiresAt >= now) break;
      this.spent.delete(id);
    }
    if (this.spent.size < this.options.maxReplayEntries) return;
    // Solutions are not spent in the order they were issued, so the cheap pass can miss some.
    for (const [id, expiresAt] of [...this.spent]) if (expiresAt < now) this.spent.delete(id);
  }
}

/**
 * Find a nonce for a challenge: what the client does. Included so that hosts,
 * tests and the range can play the client; it is a plain search, and slow by design.
 */
export function solveChallenge(challenge: string, options: { maxAttempts?: number } = {}): string | undefined {
  const parts = SHAPE.exec(challenge);
  if (!parts) throw new RangeError("not a challenge");
  const bits = Number(parts[3]);
  const limit = options.maxAttempts ?? 2 ** 32;
  for (let attempt = 0; attempt < limit; attempt += 1) {
    const nonce = attempt.toString(36);
    if (leadingZeroBits(workDigest(challenge, nonce)) >= bits) return nonce;
  }
  return undefined;
}

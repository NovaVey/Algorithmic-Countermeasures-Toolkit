import { createHmac, randomBytes } from "node:crypto";

/**
 * A keyed hash for tables the application builds from attacker-chosen keys
 * (shards, caches, custom hash maps).
 *
 * Hash flooding works because the attacker knows the hash function: they
 * precompute thousands of keys that land in one bucket and turn O(1) lookups
 * into O(n). A secret per-process key makes the function a PRF, so which keys
 * collide cannot be worked out in advance.
 *
 * It is HMAC-SHA256, chosen for being unquestionably a PRF rather than for
 * speed. Node's own `Map` and object keys are already seeded per process by
 * V8; this is for the hashing you do yourself, and a tight inner loop should
 * use a dedicated short-input PRF (SipHash) with the same key discipline.
 */
export class SeededHasher {
  private readonly key: Buffer;

  constructor(key: Uint8Array) {
    if (key.byteLength < 16) throw new RangeError("hash key must be at least 16 bytes");
    this.key = Buffer.from(key);
  }

  /** A hasher with a fresh 256-bit key that exists nowhere else. */
  static random(): SeededHasher {
    return new SeededHasher(randomBytes(32));
  }

  /** An unsigned 32-bit hash. */
  hash32(input: string): number {
    return createHmac("sha256", this.key).update(input, "utf8").digest().readUInt32BE(0);
  }

  /**
   * A short keyed fingerprint (16 hex characters) for logs: it lets one process
   * tell that two records concern the same input without the log revealing the
   * input. Unlike a plain hash it cannot be checked against a guess by someone
   * who only holds the log, and it means nothing in another process.
   */
  fingerprint(input: string): string {
    return createHmac("sha256", this.key).update(input, "utf8").digest("hex").slice(0, 16);
  }

  /** Which of `buckets` the key belongs to. The modulo bias is negligible for any realistic table. */
  bucket(input: string, buckets: number): number {
    if (!Number.isInteger(buckets) || buckets <= 0) throw new RangeError("buckets must be a positive integer");
    return this.hash32(input) % buckets;
  }
}

export interface CollisionProfile {
  keys: number;
  buckets: number;
  /** Buckets holding at least one key. */
  occupied: number;
  /** Keys in the fullest bucket. A flooded table has this near `keys`; a healthy one, a handful. */
  maxLoad: number;
}

/** How a set of keys spreads across `buckets` under `hash`. */
export function collisionProfile(keys: Iterable<string>, hash: (key: string) => number, buckets: number): CollisionProfile {
  if (!Number.isInteger(buckets) || buckets <= 0) throw new RangeError("buckets must be a positive integer");
  const load = new Map<number, number>();
  let count = 0;
  let maxLoad = 0;
  for (const key of keys) {
    count += 1;
    const bucket = ((hash(key) % buckets) + buckets) % buckets;
    const next = (load.get(bucket) ?? 0) + 1;
    load.set(bucket, next);
    if (next > maxLoad) maxLoad = next;
  }
  return { keys: count, buckets, occupied: load.size, maxLoad };
}

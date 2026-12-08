/**
 * A token bucket: `capacity` tokens, refilled at `refillPerSec`. A request takes
 * tokens; one that finds too few is denied. The capacity is the burst a client
 * may send at once, and the refill rate is what it may sustain.
 *
 * Time is passed in and must not go backwards (see MonotonicClock).
 */
export interface Bucket {
  tokens: number;
  capacity: number;
  refillPerSec: number;
  /** When `tokens` and `load` were last brought up to date. */
  at: number;
  /** Penalty box: nothing is earned before this time. */
  frozenUntil: number;
  /** Recent denials, decaying with a half-life. How hard the client keeps pushing after being refused. */
  load: number;
}

export function createBucket(capacity: number, refillPerSec: number, now: number): Bucket {
  return { tokens: capacity, capacity, refillPerSec, at: now, frozenUntil: 0, load: 0 };
}

/** Earn tokens for the time that has passed, and let old denials fade. */
export function refill(bucket: Bucket, now: number, halfLifeMs: number): void {
  const elapsed = now - bucket.at;
  if (elapsed <= 0) return;
  const earning = Math.max(0, now - Math.max(bucket.at, bucket.frozenUntil));
  bucket.tokens = Math.min(bucket.capacity, bucket.tokens + (earning / 1000) * bucket.refillPerSec);
  bucket.load *= 0.5 ** (elapsed / halfLifeMs);
  bucket.at = now;
}

/** No single request can cost more than the whole bucket, or it could never be served. */
export function costOf(bucket: Bucket, cost: number): number {
  return Math.min(Math.max(0, cost), bucket.capacity);
}

export function canTake(bucket: Bucket, cost: number): boolean {
  return bucket.tokens >= costOf(bucket, cost);
}

export function take(bucket: Bucket, cost: number): void {
  bucket.tokens = Math.max(0, bucket.tokens - costOf(bucket, cost));
}

/** Record a refusal. Returns the load including this one: 1 for a first refusal after a quiet spell. */
export function deny(bucket: Bucket): number {
  bucket.load += 1;
  return bucket.load;
}

/** Empty the bucket and stop it earning until `now + ms`: a client that was blocked does not get a full burst back. */
export function penalize(bucket: Bucket, now: number, ms: number): void {
  bucket.tokens = 0;
  bucket.frozenUntil = Math.max(bucket.frozenUntil, now + ms);
}

/** How long until a request of this cost would be served. */
export function retryAfterMs(bucket: Bucket, cost: number, now: number): number {
  const missing = Math.max(0, costOf(bucket, cost) - bucket.tokens);
  const frozen = Math.max(0, bucket.frozenUntil - now);
  return Math.ceil(frozen + (missing / bucket.refillPerSec) * 1000);
}

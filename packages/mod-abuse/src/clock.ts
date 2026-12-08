/** A step back larger than this is the host's clock being corrected, not requests arriving out of order. */
export const CLOCK_STEP_MS = 60_000;

/** The largest time a `Date` can hold. Beyond it a timestamp cannot be written into a signal, so it is not a time. */
const MAX_TIME_MS = 8.64e15;

/**
 * Time as the module sees it, which never goes backwards.
 *
 * Every timestamp comes from the host, and a host's clock can be wrong in two
 * ways. Requests handled concurrently reach the module slightly out of order,
 * and the clock can be stepped (NTP, a VM resume). Left alone, either lets an
 * attacker's tokens refill twice, or locks everyone out until the clock catches
 * up. So small reorderings take no time at all, and a real step back is absorbed
 * into an offset so that time carries on from where it was.
 */
export class MonotonicClock {
  private offset = 0;
  private high = Number.NEGATIVE_INFINITY;

  /** The module's time for a host timestamp (milliseconds). Input that is not a time means none has passed. */
  tick(hostMs: number): number {
    if (!Number.isFinite(hostMs) || Math.abs(hostMs) > MAX_TIME_MS) return Number.isFinite(this.high) ? this.high : 0;
    let t = hostMs + this.offset;
    if (t < this.high - CLOCK_STEP_MS) {
      this.offset += this.high - t;
      t = this.high;
    }
    if (t > this.high) this.high = t;
    return this.high;
  }
}

import { BoundedMap } from "./lru";

export interface BurstOptions {
  /** Length of one counting slot. */
  slotMs: number;
  /** Slots in the baseline window; sets how fast the average adapts (alpha = 2 / (n + 1)). */
  windowSlots: number;
  zThreshold: number;
  warmupSlots: number;
  minRequests: number;
  maxTracked: number;
}

export interface Burst {
  /** Standard deviations above the baseline. */
  z: number;
  count: number;
  mean: number;
  sd: number;
}

interface Baseline {
  slot: number;
  count: number;
  mean: number;
  variance: number;
  /** Slots folded into the baseline so far. */
  observed: number;
  /** Finished slots in a row that were anomalous. */
  streak: number;
}

/**
 * Flags a subject whose request rate jumps above its own recent normal.
 *
 * Requests are counted in fixed slots. Each finished slot updates an
 * exponentially weighted mean and variance, and the slot in progress is
 * compared with them: `z = (count - mean) / sd`.
 *
 * Three things keep an attacker from teaching it that an attack is normal.
 *
 * - A slot that was anomalous is not learned at all until the subject has stayed
 *   anomalous for a whole window. A burst is, by definition, shorter than the
 *   baseline's memory; a rate that outlasts it is the subject's new normal, and
 *   it is flagged for that long. (Learning the slot a little, even clipped to
 *   the threshold, is not enough: it inflates the variance, which raises the
 *   threshold, which lets more in. A 200 requests/s flood was absorbed in 17 slots.)
 * - Once it is learned it is clipped to the threshold, so even then it takes a
 *   handful of slots to be absorbed rather than one.
 * - `sd` has a floor (the square root of the mean, as for counts that arrive at
 *   random), so a very regular subject does not turn every wobble into an alarm.
 *
 * What it cannot do is notice growth slower than the baseline adapts. That is
 * what the token buckets, which cap the absolute rate, are for.
 */
export class BurstDetector {
  private readonly baselines: BoundedMap<string, Baseline>;
  private readonly alpha: number;

  constructor(private readonly options: BurstOptions) {
    this.alpha = 2 / (options.windowSlots + 1);
    this.baselines = new BoundedMap(options.maxTracked);
  }

  get tracked(): number {
    return this.baselines.size;
  }

  get evictions(): number {
    return this.baselines.evictions;
  }

  /** Count a request. Returns the burst if this request leaves its slot anomalous. */
  observe(key: string, now: number): Burst | undefined {
    const slot = Math.floor(now / this.options.slotMs);
    let baseline = this.baselines.get(key);
    if (!baseline) {
      baseline = { slot, count: 0, mean: 0, variance: 0, observed: 0, streak: 0 };
      this.baselines.set(key, baseline);
    }
    if (slot > baseline.slot) this.roll(baseline, slot);
    baseline.count += 1;
    return this.judge(baseline);
  }

  private roll(baseline: Baseline, slot: number): void {
    const gap = slot - baseline.slot;
    if (gap > this.options.windowSlots) {
      // Gone for longer than the window: whatever it used to do is no longer a baseline.
      baseline.mean = 0;
      baseline.variance = 0;
      baseline.observed = 0;
      baseline.streak = 0;
    } else {
      this.fold(baseline, baseline.count);
      for (let skipped = 1; skipped < gap; skipped += 1) this.fold(baseline, 0);
    }
    baseline.slot = slot;
    baseline.count = 0;
  }

  private fold(baseline: Baseline, count: number): void {
    const established = baseline.observed >= this.options.warmupSlots;
    if (established && this.exceeds(baseline, count)) {
      baseline.streak += 1;
      if (baseline.streak <= this.options.windowSlots) return;
    } else {
      baseline.streak = 0;
    }
    // Until the baseline is established everything is learned; after that, no more than the threshold.
    const learned = established ? Math.min(count, baseline.mean + this.options.zThreshold * this.sdOf(baseline)) : count;
    // A plain running average at first (weight 1/n), the exponential one once n is large.
    const alpha = Math.max(this.alpha, 1 / (baseline.observed + 1));
    const delta = learned - baseline.mean;
    baseline.mean += alpha * delta;
    baseline.variance = (1 - alpha) * (baseline.variance + alpha * delta * delta);
    baseline.observed += 1;
  }

  private exceeds(baseline: Baseline, count: number): boolean {
    return count >= this.options.minRequests && (count - baseline.mean) / this.sdOf(baseline) > this.options.zThreshold;
  }

  private sdOf(baseline: Baseline): number {
    return Math.max(Math.sqrt(baseline.variance), Math.sqrt(Math.max(baseline.mean, 1)));
  }

  private judge(baseline: Baseline): Burst | undefined {
    if (baseline.observed < this.options.warmupSlots || !this.exceeds(baseline, baseline.count)) return undefined;
    const sd = this.sdOf(baseline);
    return { z: (baseline.count - baseline.mean) / sd, count: baseline.count, mean: baseline.mean, sd };
  }
}

/**
 * A wall-clock allowance for analysing one request. The module hands what is
 * left of it to each piece of work, so a request that makes it do a lot cannot
 * make it take longer than the allowance (and so outlast the registry's own
 * budget for `inspect`, which would throw its findings away).
 */
export class ResourceBudget {
  private readonly deadline: number;

  constructor(
    readonly totalMs: number,
    private readonly now: () => number = () => performance.now(),
  ) {
    this.deadline = now() + totalMs;
  }

  /** Milliseconds left, never negative. */
  remaining(): number {
    return Math.max(0, this.deadline - this.now());
  }

  exhausted(): boolean {
    return this.remaining() <= 0;
  }
}

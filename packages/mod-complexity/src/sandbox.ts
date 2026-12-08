import { Worker } from "node:worker_threads";

export interface RegexJob {
  pattern: string;
  flags?: string;
  input: string;
}

export type RejectReason = "queue_full" | "queue_timeout" | "unavailable" | "closed";

export type RegexOutcome =
  | { status: "ok"; matched: boolean; ms: number }
  /** Still running at the deadline: the worker was killed. */
  | { status: "timeout"; ms: number }
  /** The worker died under the job (out of memory, for instance). */
  | { status: "crashed"; ms: number; message: string }
  /** The pattern or flags are not a valid regex. A client mistake, not an attack. */
  | { status: "error"; message: string }
  /** The job was never run. Nothing is known about it, which is not the same as it being safe. */
  | { status: "rejected"; reason: RejectReason };

export interface SandboxOptions {
  workers: number;
  /** How long a job may run from the moment a worker starts on it. */
  timeoutMs: number;
  /** Jobs allowed to wait for a worker. */
  maxQueue: number;
  /** Heap ceiling per worker, so a job cannot take the process down by allocating. */
  memoryMb?: number;
  /** Tests only: what a worker runs instead of the regex runner, to make workers fail to start. */
  workerSource?: string;
  /** Tests only: how long to wait before restarting a worker that died during start-up. */
  restartDelayMs?: number;
}

export interface SandboxStats {
  workers: number;
  ready: number;
  busy: number;
  queued: number;
  completed: number;
  timeouts: number;
  crashes: number;
  rejected: number;
  respawns: number;
  degraded: boolean;
  closed: boolean;
}

// The worker owns nothing but the regex: no state, no I/O, just compile and test.
const WORKER_SOURCE = `
const { parentPort } = require("node:worker_threads");
parentPort.on("message", (m) => {
  try {
    const matched = new RegExp(m.pattern, m.flags).test(m.input);
    parentPort.postMessage({ id: m.id, ok: true, matched });
  } catch (e) {
    parentPort.postMessage({ id: m.id, ok: false, message: String(e && e.message ? e.message : e) });
  }
});
parentPort.postMessage({ ready: true });
`;

/** Consecutive workers that die before reporting ready, after which the sandbox gives up rather than spin. */
const MAX_FAILED_STARTS = 5;
const RESTART_DELAY_MS = 250;
const DEFAULT_READY_TIMEOUT_MS = 10_000;

interface Slot {
  worker: Worker;
  ready: boolean;
  dead: boolean;
  job: Pending | undefined;
}

interface Pending {
  id: number;
  job: RegexJob;
  resolve: (outcome: RegexOutcome) => void;
  settled: boolean;
  startedAt: number;
  runTimer: NodeJS.Timeout | undefined;
  waitTimer: NodeJS.Timeout | undefined;
}

interface Waiter {
  resolve: () => void;
  reject: (error: Error) => void;
}

/**
 * Runs untrusted regular expressions where they cannot hurt the process.
 *
 * A catastrophic regex cannot be interrupted from the thread it runs on, and
 * running it there stalls every request. So each job runs in a worker thread
 * with a deadline measured from when the worker starts on it; at the deadline
 * the worker is terminated (V8 does interrupt a backtracking regex) and
 * replaced. The main thread never runs the pattern.
 *
 * Bounded everywhere an attacker could push: workers, queue length, how long a
 * job may wait, memory per worker. When the bounds are hit, jobs are refused
 * rather than run: the caller learns it could not vet the pattern, which must
 * not be mistaken for "the pattern is fine".
 *
 * Workers start before they are needed (`ready()`): a cold one takes tens of
 * milliseconds, which would otherwise be charged against the first job's
 * deadline.
 */
export class RegexSandbox {
  private readonly slots = new Set<Slot>();
  private readonly queue: Pending[] = [];
  private readonly waiters: Waiter[] = [];
  private readonly options: Required<SandboxOptions>;
  private nextId = 1;
  private failedStarts = 0;
  private degraded = false;
  private closed = false;
  private closing: Promise<void> | undefined;
  private readonly counters = { completed: 0, timeouts: 0, crashes: 0, rejected: 0, respawns: 0 };

  constructor(options: SandboxOptions) {
    this.options = {
      workers: options.workers,
      timeoutMs: options.timeoutMs,
      maxQueue: options.maxQueue,
      memoryMb: options.memoryMb ?? 64,
      workerSource: options.workerSource ?? WORKER_SOURCE,
      restartDelayMs: options.restartDelayMs ?? RESTART_DELAY_MS,
    };
    for (let i = 0; i < this.options.workers; i += 1) this.spawn(0);
  }

  /** Resolves once every worker is up. Rejects if they cannot start, or the sandbox is closed. */
  ready(timeoutMs: number = DEFAULT_READY_TIMEOUT_MS): Promise<void> {
    if (this.closed) return Promise.reject(new Error("regex sandbox is closed"));
    if (this.degraded) return Promise.reject(new Error("regex sandbox workers failed to start"));
    if (this.allReady()) return Promise.resolve();
    return new Promise<void>((resolve, reject) => {
      const waiter: Waiter = {
        resolve: () => {
          clearTimeout(timer);
          resolve();
        },
        reject: (error) => {
          clearTimeout(timer);
          reject(error);
        },
      };
      const timer = setTimeout(() => {
        const index = this.waiters.indexOf(waiter);
        if (index >= 0) this.waiters.splice(index, 1);
        reject(new Error(`regex sandbox not ready after ${timeoutMs} ms`));
      }, timeoutMs);
      this.waiters.push(waiter);
    });
  }

  /**
   * Run one regex. `maxWaitMs` bounds how long the job may sit in the queue
   * before it is given up on; once a worker starts on it, `timeoutMs` applies.
   */
  test(job: RegexJob, options: { maxWaitMs?: number } = {}): Promise<RegexOutcome> {
    return new Promise<RegexOutcome>((resolve) => {
      const pending: Pending = {
        id: this.nextId++,
        job,
        resolve,
        settled: false,
        startedAt: 0,
        runTimer: undefined,
        waitTimer: undefined,
      };
      if (this.closed) return this.reject(pending, "closed");
      if (this.degraded) return this.reject(pending, "unavailable");

      const idle = this.idleSlot();
      if (idle) return this.dispatch(idle, pending);
      if (this.queue.length >= this.options.maxQueue) return this.reject(pending, "queue_full");

      this.queue.push(pending);
      if (options.maxWaitMs !== undefined) {
        pending.waitTimer = setTimeout(() => this.expire(pending), Math.max(0, options.maxWaitMs));
      }
    });
  }

  stats(): SandboxStats {
    let ready = 0;
    let busy = 0;
    for (const slot of this.slots) {
      if (slot.ready) ready += 1;
      if (slot.job) busy += 1;
    }
    return { workers: this.options.workers, ready, busy, queued: this.queue.length, ...this.counters, degraded: this.degraded, closed: this.closed };
  }

  /** Stop every worker and refuse everything pending. Safe to call twice. */
  close(): Promise<void> {
    this.closing ??= this.shutdown();
    return this.closing;
  }

  // --- internals ---------------------------------------------------------------

  private async shutdown(): Promise<void> {
    this.closed = true;
    this.failWaiters(new Error("regex sandbox is closed"));
    for (const pending of this.queue.splice(0)) this.reject(pending, "closed");
    const terminations: Promise<unknown>[] = [];
    for (const slot of this.slots) {
      slot.dead = true;
      if (slot.job) {
        this.reject(slot.job, "closed");
        slot.job = undefined;
      }
      terminations.push(slot.worker.terminate().catch(() => undefined));
    }
    this.slots.clear();
    await Promise.all(terminations);
  }

  private spawn(delayMs: number): void {
    if (this.closed || this.degraded) return;
    const start = (): void => {
      if (this.closed || this.degraded) return;
      let worker: Worker;
      try {
        worker = new Worker(this.options.workerSource, {
          eval: true,
          resourceLimits: { maxOldGenerationSizeMb: this.options.memoryMb, maxYoungGenerationSizeMb: 16, stackSizeMb: 4 },
        });
      } catch {
        this.startFailed();
        return;
      }
      worker.unref(); // idle workers must not keep the process alive
      const slot: Slot = { worker, ready: false, dead: false, job: undefined };
      this.slots.add(slot);
      worker.on("message", (message: WorkerMessage) => this.onMessage(slot, message));
      worker.on("error", (error) => this.onGone(slot, error.message));
      worker.on("exit", (code) => this.onGone(slot, `worker exited with code ${code}`));
    };
    if (delayMs <= 0) {
      start();
    } else {
      setTimeout(start, delayMs).unref();
    }
  }

  private startFailed(): void {
    this.failedStarts += 1;
    if (this.failedStarts >= MAX_FAILED_STARTS) {
      this.degraded = true;
      this.failWaiters(new Error("regex sandbox workers failed to start"));
      for (const pending of this.queue.splice(0)) this.reject(pending, "unavailable");
      return;
    }
    this.spawn(this.options.restartDelayMs);
  }

  private onMessage(slot: Slot, message: WorkerMessage): void {
    if (slot.dead) return;
    if ("ready" in message) {
      slot.ready = true;
      this.failedStarts = 0;
      this.pump();
      if (this.allReady()) for (const waiter of this.waiters.splice(0)) waiter.resolve();
      return;
    }
    const pending = slot.job;
    if (!pending || pending.id !== message.id) return; // a reply for a job already given up on
    slot.job = undefined;
    this.counters.completed += 1;
    const ms = performance.now() - pending.startedAt;
    this.settle(pending, message.ok ? { status: "ok", matched: message.matched, ms } : { status: "error", message: message.message });
    this.pump();
  }

  /** The worker is gone, by error or exit, and we did not ask it to be. */
  private onGone(slot: Slot, message: string): void {
    if (slot.dead) return;
    slot.dead = true;
    this.slots.delete(slot);
    const pending = slot.job;
    slot.job = undefined;
    if (pending) {
      this.counters.crashes += 1;
      this.settle(pending, { status: "crashed", ms: performance.now() - pending.startedAt, message });
    }
    if (this.closed) return;
    if (!slot.ready && !pending) {
      this.startFailed();
      return;
    }
    this.counters.respawns += 1;
    this.spawn(0);
  }

  private onTimeout(slot: Slot, pending: Pending): void {
    if (pending.settled || slot.job !== pending) return;
    slot.job = undefined;
    slot.dead = true; // so its exit event is not mistaken for a crash
    this.slots.delete(slot);
    this.counters.timeouts += 1;
    slot.worker.terminate().catch(() => undefined);
    this.settle(pending, { status: "timeout", ms: performance.now() - pending.startedAt });
    this.counters.respawns += 1;
    this.spawn(0);
  }

  private expire(pending: Pending): void {
    const index = this.queue.indexOf(pending);
    if (index < 0) return;
    this.queue.splice(index, 1);
    this.reject(pending, "queue_timeout");
  }

  private dispatch(slot: Slot, pending: Pending): void {
    slot.job = pending;
    pending.startedAt = performance.now();
    // The deadline starts here, when a ready worker takes the job, not when it was queued.
    pending.runTimer = setTimeout(() => this.onTimeout(slot, pending), this.options.timeoutMs);
    try {
      slot.worker.postMessage({ id: pending.id, pattern: pending.job.pattern, flags: pending.job.flags ?? "", input: pending.job.input });
    } catch (error) {
      slot.job = undefined;
      this.settle(pending, { status: "error", message: error instanceof Error ? error.message : String(error) });
    }
  }

  private pump(): void {
    while (this.queue.length > 0) {
      const slot = this.idleSlot();
      const next = this.queue.shift();
      if (!slot || !next) {
        if (next) this.queue.unshift(next);
        return;
      }
      this.dispatch(slot, next);
    }
  }

  private idleSlot(): Slot | undefined {
    for (const slot of this.slots) if (slot.ready && !slot.dead && !slot.job) return slot;
    return undefined;
  }

  private allReady(): boolean {
    let ready = 0;
    for (const slot of this.slots) if (slot.ready && !slot.dead) ready += 1;
    return ready >= this.options.workers;
  }

  private failWaiters(error: Error): void {
    for (const waiter of this.waiters.splice(0)) waiter.reject(error);
  }

  private reject(pending: Pending, reason: RejectReason): void {
    this.counters.rejected += 1;
    this.settle(pending, { status: "rejected", reason });
  }

  private settle(pending: Pending, outcome: RegexOutcome): void {
    if (pending.settled) return;
    pending.settled = true;
    clearTimeout(pending.runTimer);
    clearTimeout(pending.waitTimer);
    pending.resolve(outcome);
  }
}

type WorkerMessage = { ready: true } | { id: number; ok: true; matched: boolean } | { id: number; ok: false; message: string };

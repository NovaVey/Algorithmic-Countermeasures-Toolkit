import type { Worker } from "node:worker_threads";
import { afterEach, describe, expect, it } from "vitest";
import { RegexSandbox, type RegexJob, type SandboxOptions } from "../src/sandbox";

const EVIL: RegexJob = { pattern: "(a+)+$", input: `${"a".repeat(40)}!` };
const FINE: RegexJob = { pattern: "^[a-z]+$", input: "hello" };

const open: RegexSandbox[] = [];
function sandbox(overrides: Partial<SandboxOptions> = {}): RegexSandbox {
  const created = new RegexSandbox({ workers: 1, timeoutMs: 50, maxQueue: 4, ...overrides });
  open.push(created);
  return created;
}
afterEach(async () => {
  await Promise.all(open.splice(0).map((s) => s.close()));
});

describe("running regexes", () => {
  it("starts its workers before it is asked to work", async () => {
    const s = sandbox({ workers: 2 });
    await s.ready();
    expect(s.stats()).toMatchObject({ workers: 2, ready: 2, busy: 0, queued: 0 });
  });

  it("runs a regex and reports whether it matched", async () => {
    const s = sandbox();
    await s.ready();
    expect(await s.test(FINE)).toMatchObject({ status: "ok", matched: true });
    expect(await s.test({ pattern: "^[a-z]+$", input: "HELLO" })).toMatchObject({ status: "ok", matched: false });
    expect(await s.test({ pattern: "^[a-z]+$", flags: "i", input: "HELLO" })).toMatchObject({ status: "ok", matched: true });
  });

  it("reports an invalid pattern as an error, and the worker carries on", async () => {
    const s = sandbox();
    await s.ready();
    const bad = await s.test({ pattern: "(", input: "x" });
    expect(bad).toMatchObject({ status: "error" });
    expect(await s.test({ pattern: "x", flags: "zz", input: "x" })).toMatchObject({ status: "error" });
    expect(await s.test(FINE)).toMatchObject({ status: "ok" });
    expect(s.stats()).toMatchObject({ respawns: 0, timeouts: 0 });
  });

  it("does not let one job's flags or state leak into the next", async () => {
    const s = sandbox();
    await s.ready();
    // A sticky/global regex keeps lastIndex; a fresh RegExp per job means the second answer is the same as the first.
    const job = { pattern: "a", flags: "g", input: "aaa" };
    expect(await s.test(job)).toMatchObject({ matched: true });
    expect(await s.test(job)).toMatchObject({ matched: true });
  });
});

describe("catastrophic regexes", () => {
  it("kills a regex that runs past its deadline, and says so", async () => {
    const s = sandbox();
    await s.ready();
    const started = performance.now();
    const outcome = await s.test(EVIL);
    const elapsed = performance.now() - started;
    expect(outcome.status).toBe("timeout");
    expect(elapsed).toBeGreaterThanOrEqual(45);
    expect(elapsed).toBeLessThan(2_000);
    expect(s.stats()).toMatchObject({ timeouts: 1, respawns: 1 });
  });

  it("keeps working afterwards: a replacement worker takes over", async () => {
    const s = sandbox();
    await s.ready();
    await s.test(EVIL);
    expect(await s.test(FINE)).toMatchObject({ status: "ok", matched: true });
    await s.ready();
    expect(s.stats()).toMatchObject({ ready: 1, workers: 1 });
  });

  it("never blocks the thread it was called from", async () => {
    const s = sandbox({ timeoutMs: 200 });
    await s.ready();
    let worstGap = 0;
    let last = performance.now();
    const ticker = setInterval(() => {
      const now = performance.now();
      worstGap = Math.max(worstGap, now - last);
      last = now;
    }, 5);
    const outcome = await s.test(EVIL);
    clearInterval(ticker);
    expect(outcome.status).toBe("timeout");
    // Run in-process, this regex would stall the loop for the better part of forever.
    expect(worstGap).toBeLessThan(100);
  });

  it("starts the deadline when a worker takes the job, not when it was queued", async () => {
    const s = sandbox({ timeoutMs: 100 });
    await s.ready();
    const first = s.test(EVIL); // holds the only worker for ~100 ms
    const second = await s.test(FINE); // waits ~100 ms in the queue, plus a respawn, then needs its own fresh 100 ms
    expect((await first).status).toBe("timeout");
    expect(second).toMatchObject({ status: "ok", matched: true });
  });

  it("reports a worker that dies under a job as crashed, and replaces it", async () => {
    const s = sandbox({ timeoutMs: 10_000 });
    await s.ready();
    const job = s.test(EVIL);
    await new Promise((resolve) => setTimeout(resolve, 30));
    const slots = (s as unknown as { slots: Set<{ worker: Worker }> }).slots;
    for (const slot of slots) await slot.worker.terminate();
    expect(await job).toMatchObject({ status: "crashed" });
    expect(await s.test(FINE)).toMatchObject({ status: "ok" });
    expect(s.stats()).toMatchObject({ crashes: 1, respawns: 1 });
  });
});

describe("bounds", () => {
  it("refuses jobs once the queue is full, immediately, rather than run or hold them", async () => {
    const s = sandbox({ maxQueue: 1 });
    await s.ready();
    const outcomes = await Promise.all([s.test(EVIL), s.test(EVIL), s.test(EVIL)]);
    expect(outcomes.map((o) => o.status)).toEqual(["timeout", "timeout", "rejected"]);
    expect(outcomes[2]).toEqual({ status: "rejected", reason: "queue_full" });
  });

  it("gives up on a job that waits longer than it is allowed to", async () => {
    const s = sandbox({ timeoutMs: 200 });
    await s.ready();
    const busy = s.test(EVIL);
    const impatient = await s.test(FINE, { maxWaitMs: 10 });
    expect(impatient).toEqual({ status: "rejected", reason: "queue_timeout" });
    expect(s.stats().queued).toBe(0);
    await busy;
  });

  it("settles every job of a flood, in bounded time, and runs none of them wrongly", async () => {
    const s = sandbox({ workers: 2, maxQueue: 8 });
    await s.ready();
    const started = performance.now();
    const outcomes = await Promise.all(Array.from({ length: 60 }, () => s.test(EVIL)));
    expect(performance.now() - started).toBeLessThan(10_000);
    expect(outcomes).toHaveLength(60);
    for (const outcome of outcomes) expect(["timeout", "rejected"]).toContain(outcome.status); // never "ok"
    expect(outcomes.filter((o) => o.status === "rejected").length).toBeGreaterThan(30);
    expect(s.stats().queued).toBe(0);
  });
});

describe("closing", () => {
  it("refuses queued and running jobs, and everything after", async () => {
    const s = sandbox({ timeoutMs: 10_000 });
    await s.ready();
    const running = s.test(EVIL);
    const queued = s.test(FINE);
    await new Promise((resolve) => setTimeout(resolve, 20));
    await s.close();
    expect(await running).toEqual({ status: "rejected", reason: "closed" });
    expect(await queued).toEqual({ status: "rejected", reason: "closed" });
    expect(await s.test(FINE)).toEqual({ status: "rejected", reason: "closed" });
    expect(s.stats()).toMatchObject({ closed: true, ready: 0, busy: 0, queued: 0 });
    await expect(s.ready()).rejects.toThrow(/closed/);
  });

  it("can be closed twice, and while still starting", async () => {
    const s = sandbox({ workers: 2 });
    await Promise.all([s.close(), s.close()]);
    await s.close();
    expect(s.stats().closed).toBe(true);
  });

  it("does not respawn workers once closed", async () => {
    const s = sandbox({ timeoutMs: 10_000 });
    await s.ready();
    const job = s.test(EVIL);
    await new Promise((resolve) => setTimeout(resolve, 20));
    await s.close();
    await job;
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(s.stats()).toMatchObject({ respawns: 0, ready: 0 });
  });
});

describe("workers that cannot start", () => {
  it("gives up after a few attempts instead of spinning, and refuses work", async () => {
    const s = sandbox({ workerSource: 'throw new Error("cannot start")', restartDelayMs: 5 });
    await expect(s.ready()).rejects.toThrow(/failed to start/);
    expect(s.stats().degraded).toBe(true);
    expect(await s.test(FINE)).toEqual({ status: "rejected", reason: "unavailable" });
  });

  it("times out waiting for workers that never report ready", async () => {
    const s = sandbox({ workerSource: "setInterval(() => {}, 1000)" });
    await expect(s.ready(100)).rejects.toThrow(/not ready after 100 ms/);
  });
});

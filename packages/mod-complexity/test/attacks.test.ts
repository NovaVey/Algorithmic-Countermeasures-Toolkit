/**
 * Attack tests: each one plays the attacker. The assertions are about what the
 * defender is made to spend, not only about what it reports: a bounded cost is
 * the point of the module.
 *
 * Costs are checked with generous margins (a second where a few milliseconds
 * are expected) so a loaded CI machine does not make them flaky. The attacks
 * they stand in for take minutes, or never finish.
 */
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { ComplexityModule, SeededHasher, collisionProfile } from "../src";
import {
  CATASTROPHIC,
  HARMLESS,
  HASH_KEY,
  arrayOf,
  closeModules,
  collidingKeys,
  ctx,
  javaHashCode,
  kindsOf,
  nestedArrays,
  nestedObjects,
  objectOf,
  only,
  readyModule,
  worstOf,
} from "./helpers";

afterEach(closeModules);

/** Runs `work`, returning its result, how long it took, and the longest the event loop went without running. */
async function observe<T>(work: () => Promise<T>): Promise<{ value: T; elapsedMs: number; worstStallMs: number }> {
  let worstStallMs = 0;
  let last = performance.now();
  const sampler = setInterval(() => {
    const now = performance.now();
    worstStallMs = Math.max(worstStallMs, now - last);
    last = now;
  }, 5);
  const started = performance.now();
  try {
    const value = await work();
    return { value, elapsedMs: performance.now() - started, worstStallMs };
  } finally {
    clearInterval(sampler);
  }
}

describe("attack: regular-expression denial of service", () => {
  // Every one of these hangs V8's regex engine for seconds to forever when run on the main thread.
  const attacks: Array<[string, string, string]> = [
    ["nested quantifier", "(a+)+$", `${"a".repeat(40)}!`],
    ["anchored nested quantifier", "^(a+)+$", `${"a".repeat(40)}!`],
    ["overlapping alternation", "^(a|a)+$", `${"a".repeat(40)}!`],
    ["prefix-overlapping alternation", "^(a|aa)+$", `${"a".repeat(60)}!`],
    ["adjacent greedy runs", "(x+x+)+y", "x".repeat(60)],
    ["optional separator (email-validator style)", "^(\\w+\\s?)*$", `${"a".repeat(40)}!`],
    ["CamelCase validator", "^(([a-z])+.)+[A-Z]([a-z])+$", `${"a".repeat(40)}!`],
    ["star of star", "(a*)*b", "a".repeat(40)],
    ["star of whitespace", "^(\\s*)*$", `${" ".repeat(40)}x`],
    ["alternation with a concatenation", "(?:a|b|ab)*c", "ab".repeat(40)],
    ["bounded repeats of bounded repeats", "(a{1,1000}){1,1000}b", "a".repeat(3_000)],
    // Not exponential but quadratic and still a stall: the trailing-whitespace trim that took down Stack Overflow in 2016.
    // At the input cap (100,000 characters) it runs for about eight seconds unprotected.
    ["polynomial: trailing-whitespace trim", "\\s+$", `${" ".repeat(99_999)}x`],
    ["polynomial: many wildcards", `${"(.*)".repeat(9)}x`, "a".repeat(100)],
  ];

  let module: ComplexityModule;
  beforeAll(async () => {
    module = new ComplexityModule({}, { hashKey: HASH_KEY });
    await module.ready();
  });
  afterAll(() => module.close());

  it.each(attacks)("is cut off at the deadline and reported: %s (%s)", async (_name, pattern, input) => {
    const { value: signals, elapsedMs } = await observe(() => module.inspect(ctx({ regexes: [{ pattern, input }] })));
    expect(kindsOf(signals)).toEqual(["regex_timeout"]);
    expect(signals[0]).toMatchObject({ severity: "high", evidence: { outcome: "timeout", timeoutMs: 50 } });
    // 50 ms deadline plus killing the worker. Unprotected, these take seconds to forever.
    expect(elapsedMs).toBeLessThan(1_000);
  });

  it.each([
    ["a linear pattern on the same input", "^[a-z]+$", `${"a".repeat(40)}!`],
    ["the same nested quantifier on a short input", "(a+)+$", `${"a".repeat(5)}!`],
    ["trailing whitespace on an ordinary string", "\\s+$", `${" ".repeat(20)}x`],
    ["a long input to a pattern with no ambiguity", "^(?:[a-z]+,)*[a-z]+$", `${"abc,".repeat(20_000)}abc`],
  ])("does not flag something that merely looks like one: %s", async (_name, pattern, input) => {
    expect(await module.inspect(ctx({ regexes: [{ pattern, input }] }))).toEqual([]);
  });

  it("keeps the process responsive while the regex runs, which is the whole point of the sandbox", async () => {
    const slow = await readyModule({ regexTimeoutMs: 200, cpuBudgetMs: 400, regexWorkers: 4 });
    const { value, elapsedMs, worstStallMs } = await observe(() =>
      Promise.all(Array.from({ length: 4 }, () => slow.inspect(ctx({ regexes: [CATASTROPHIC] })))),
    );
    for (const signals of value) expect(kindsOf(signals)).toEqual(["regex_timeout"]);
    expect(elapsedMs).toBeGreaterThanOrEqual(190); // four regexes really did burn for the full deadline...
    expect(worstStallMs).toBeLessThan(100); // ...and the event loop never noticed.
  });

  it("charges the attacker's request, not the next one: a worker killed by one request is replaced before the next", async () => {
    const small = await readyModule({ regexWorkers: 1 });
    for (let round = 0; round < 4; round += 1) {
      expect(kindsOf(await small.inspect(ctx({ regexes: [CATASTROPHIC] })))).toEqual(["regex_timeout"]);
      expect(await small.inspect(ctx({ regexes: [HARMLESS] }))).toEqual([]); // an innocent request in between is still served
    }
    expect(small.stats()).toMatchObject({ timeouts: 4, respawns: 4, completed: 4 });
  });
});

describe("attack: JSON depth bomb", () => {
  it("is refused by a scan that never recurses, however deep the document goes", async () => {
    const module = await readyModule();
    for (const body of ["[".repeat(500_000), '{"a":'.repeat(100_000), '[{"a":'.repeat(60_000), "[".repeat(1_000_000)]) {
      const { value: signals, elapsedMs } = await observe(() => module.inspect(ctx({ rawBody: body })));
      const depth = only(signals, "depth_exceeded");
      expect(depth.evidence).toMatchObject({ depth: 33, limit: 32 });
      expect(elapsedMs).toBeLessThan(500);
    }
  });

  it("costs the same to refuse at five million levels as at fifty: the scan stops at the limit", async () => {
    const module = await readyModule({ maxBodyBytes: 100_000_000 });
    const small = await observe(() => module.inspect(ctx({ rawBody: "[".repeat(50) })));
    const huge = await observe(() => module.inspect(ctx({ rawBody: "[".repeat(5_000_000) })));
    expect(kindsOf(huge.value)).toEqual(["depth_exceeded"]);
    expect(huge.value[0]?.evidence).toEqual(small.value[0]?.evidence); // same depth, same offset: it read 33 characters of 5 million
    expect(huge.elapsedMs).toBeLessThan(500);
  });

  it("guards what a parser would let through: a document JSON.parse accepts that recursive code cannot survive", async () => {
    const body = nestedArrays(100_000);
    const parsed: unknown = JSON.parse(body); // the parser is fine with it...
    expect(() => JSON.stringify(parsed)).toThrow(RangeError); // ...everything recursive downstream is not
    expect(() => structuredClone(parsed)).toThrow(RangeError);

    const module = await readyModule();
    expect(kindsOf(await module.inspect(ctx({ rawBody: body })))).toEqual(["depth_exceeded"]);
  });

  it("is not evaded by encoding: UTF-16 text, a byte-order mark, or a Buffer from the pool", async () => {
    const module = await readyModule();
    const bomb = nestedArrays(40);
    expect(kindsOf(await module.inspect(ctx({ rawBody: Buffer.from(bomb, "utf16le") })))).toEqual(["depth_exceeded"]);
    expect(kindsOf(await module.inspect(ctx({ rawBody: `﻿${bomb}` })))).toEqual(["depth_exceeded"]);
    expect(kindsOf(await module.inspect(ctx({ rawBody: Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(bomb)]) })))).toEqual([
      "depth_exceeded",
    ]);
    expect(kindsOf(await module.inspect(ctx({ rawBody: Buffer.from(bomb) })))).toEqual(["depth_exceeded"]);
  });

  it("is not evaded by hiding the nesting among strings and escapes", async () => {
    const module = await readyModule();
    const decoy = JSON.stringify("]]]]]]]]]]\\\\\\\"[[[[[");
    const bomb = `${`[${decoy},`.repeat(40)}0${"]".repeat(40)}`;
    expect(kindsOf(await module.inspect(ctx({ rawBody: bomb })))).toEqual(["depth_exceeded"]);
  });

  it("known gap: a parser that accepts more than JSON can see structure the scanner cannot", async () => {
    // JSON5 allows single-quoted strings. The scanner only knows double quotes, so a stray `"` inside a
    // single-quoted string flips it into string mode and hides the brackets that follow. Use a strict JSON parser.
    const module = await readyModule();
    const json5 = `['"',${"[".repeat(60)}${"]".repeat(60)},'"']`;
    expect(await module.inspect(ctx({ rawBody: json5 }))).toEqual([]);
    expect(() => JSON.parse(json5)).toThrow(SyntaxError); // a strict parser refuses it, which is why the limit is safe there
  });
});

describe("attack: oversized bodies and lying Content-Length", () => {
  it("refuses a body one byte over, and only that", async () => {
    const module = await readyModule();
    expect(await module.inspect(ctx({ rawBody: "x".repeat(1_000_000) }))).toEqual([]);
    expect(only(await module.inspect(ctx({ rawBody: "x".repeat(1_000_001) })), "input_too_large").evidence).toMatchObject({
      dimension: "bytes",
      limit: 1_000_000,
    });
  });

  it("sees through a body that is under the limit in characters and over it in bytes", async () => {
    const module = await readyModule();
    const euros = "€".repeat(400_000); // 400k characters, 1.2 MB
    expect(euros.length).toBeLessThan(1_000_000);
    expect(only(await module.inspect(ctx({ rawBody: euros })), "input_too_large").evidence).toMatchObject({ bytes: 1_200_000, limit: 1_000_000 });
  });

  it("refuses a huge Content-Length from the header alone: nothing has to be read", async () => {
    const module = await readyModule();
    const signals = await module.inspect(ctx({ declaredLength: 4_000_000_000 }));
    expect(signals).toHaveLength(1);
    expect(signals[0]).toMatchObject({ severity: "high", evidence: { dimension: "declared_bytes", bytes: 4_000_000_000 } });
  });

  it("is not talked out of it by a small Content-Length on a big body", async () => {
    const module = await readyModule();
    const { value: signals, elapsedMs } = await observe(() => module.inspect(ctx({ rawBody: "x".repeat(5_000_000), declaredLength: 10 })));
    expect(only(signals, "input_too_large").evidence).toMatchObject({ dimension: "bytes", declared: 10 });
    expect(elapsedMs).toBeLessThan(500);
  });

  it("does not confuse a big Content-Length on a small body for an honest one", async () => {
    const module = await readyModule();
    expect(only(await module.inspect(ctx({ rawBody: "{}", declaredLength: 50_000_000 })), "input_too_large").evidence).toMatchObject({
      dimension: "declared_bytes",
    });
  });
});

describe("attack: container bombs", () => {
  it("refuses a million-element array after counting ten thousand of them", async () => {
    const module = await readyModule({ maxBodyBytes: 10_000_000 });
    const body = arrayOf(1_000_000);
    expect(body.length).toBeGreaterThan(1_900_000);
    const { value: signals, elapsedMs } = await observe(() => module.inspect(ctx({ rawBody: body })));
    // `length` is where the scan stopped: one past the limit, not a million.
    expect(only(signals, "input_too_large").evidence).toMatchObject({ dimension: "array_length", length: 10_001, limit: 10_000 });
    expect(elapsedMs).toBeLessThan(500);
  });

  it("refuses an object with fifty thousand keys (the same attack aimed at a hash table)", async () => {
    const module = await readyModule({ maxBodyBytes: 10_000_000 });
    const signals = await module.inspect(ctx({ rawBody: objectOf(50_000) }));
    expect(only(signals, "input_too_large").evidence).toMatchObject({ dimension: "object_members", length: 10_001, limit: 10_000 });
  });

  it("refuses wide nesting the same way: ten thousand empty arrays in an array", async () => {
    const module = await readyModule({ maxBodyBytes: 10_000_000 });
    const body = `[${Array.from({ length: 200_000 }, () => "[]").join(",")}]`;
    expect(only(await module.inspect(ctx({ rawBody: body })), "input_too_large").evidence).toMatchObject({ dimension: "array_length", length: 10_001 });
  });

  it("does not punish a document that is big but within every limit", async () => {
    const module = await readyModule();
    const body = JSON.stringify({ items: Array.from({ length: 9_000 }, (_, i) => ({ id: i, tags: ["a", "b"], meta: { nested: { ok: true } } })) });
    expect(body.length).toBeLessThan(1_000_000);
    expect(await module.inspect(ctx({ rawBody: body }))).toEqual([]);
  });
});

describe("attack: hash flooding", () => {
  const BUCKETS = 1_024;

  it("piles precomputed colliding keys into one bucket of a table with a public hash function", () => {
    const keys = collidingKeys(10); // 1,024 distinct keys with one Java hash code
    expect(collisionProfile(keys, javaHashCode, BUCKETS)).toMatchObject({ keys: 1_024, occupied: 1, maxLoad: 1_024 });
  });

  it("spreads those same keys evenly under the module's keyed hash, for any key", () => {
    const keys = collidingKeys(10);
    for (let run = 0; run < 20; run += 1) {
      const hasher = SeededHasher.random();
      const profile = collisionProfile(keys, (key) => hasher.hash32(key), BUCKETS);
      expect(profile.maxLoad).toBeLessThanOrEqual(16); // about 5 expected for 1,024 keys in 1,024 buckets
      expect(profile.occupied).toBeGreaterThan(500);
    }
  });

  it("also holds at a larger scale: 4,096 keys, 4,096 buckets", async () => {
    const module = await readyModule();
    const profile = collisionProfile(collidingKeys(12), (key) => module.hasher.hash32(key), 4_096);
    expect(profile.maxLoad).toBeLessThanOrEqual(16);
  });

  it("is only as good as its secrecy: keys found by brute force against one key are harmless against another", () => {
    const buckets = 64;
    const learned = new SeededHasher(HASH_KEY);
    const keys: string[] = [];
    for (let i = 0; keys.length < 256; i += 1) {
      const key = `user-${i}`;
      if (learned.bucket(key, buckets) === 0) keys.push(key);
    }
    // An attacker who knew the key could flood bucket 0 completely...
    expect(collisionProfile(keys, (key) => learned.hash32(key), buckets).maxLoad).toBe(256);
    // ...but a process with a key of its own sees ordinary scatter (4 per bucket on average).
    const ours = SeededHasher.random();
    expect(collisionProfile(keys, (key) => ours.hash32(key), buckets).maxLoad).toBeLessThanOrEqual(24);
  });
});

describe("attack: crowding the sandbox so a regex goes unvetted", () => {
  it("never lets a regex through unchecked, however many requests pile in behind a hung one", async () => {
    const module = await readyModule({ regexWorkers: 1, maxRegexQueue: 2 });
    const { value: results, elapsedMs, worstStallMs } = await observe(() =>
      Promise.all(Array.from({ length: 50 }, () => module.inspect(ctx({ regexes: [CATASTROPHIC] })))),
    );
    expect(results).toHaveLength(50);
    for (const signals of results) expect(worstOf(signals)).toBe("high"); // hung, or never run: either way, not clean
    expect(results.filter((signals) => kindsOf(signals).includes("budget_exceeded")).length).toBeGreaterThan(30);
    expect(elapsedMs).toBeLessThan(5_000);
    expect(worstStallMs).toBeLessThan(150);
  });

  it("does not report an innocent request clean unless its regex was actually run", async () => {
    const module = await readyModule({ regexWorkers: 1, maxRegexQueue: 2 });
    const requests = Array.from({ length: 60 }, (_, i) => (i % 3 === 0 ? HARMLESS : CATASTROPHIC));
    const results = await Promise.all(requests.map((regex) => module.inspect(ctx({ regexes: [regex] }))));

    const cleanlyVetted = results.filter((signals, i) => requests[i] === HARMLESS && signals.length === 0).length;
    expect(cleanlyVetted).toBe(module.stats().completed); // every "clean" answer corresponds to a regex that really finished
    for (const [i, signals] of results.entries()) {
      if (requests[i] === CATASTROPHIC) expect(worstOf(signals)).toBe("high");
    }
  });

  it("fails closed when the sandbox is gone, rather than letting the host run the regex", async () => {
    const module = await readyModule();
    await module.close();
    const signals = await module.inspect(ctx({ regexes: [CATASTROPHIC] }));
    expect(only(signals, "budget_exceeded")).toMatchObject({ severity: "high", evidence: { reason: "sandbox_unavailable" } });
  });
});

describe("attack: one request that asks for many regex runs", () => {
  it("runs a bounded number of them and flags the rest, rather than spend a worker per attacker-chosen regex", async () => {
    const module = await readyModule();
    const jobs = Array.from({ length: 100 }, () => CATASTROPHIC);
    const { value: signals, elapsedMs } = await observe(() => module.inspect(ctx({ regexes: jobs })));
    // The surplus is reported as unvetted. (Jobs that waited too long for a worker are reported separately.)
    const surplus = signals.find((signal) => signal.kind === "budget_exceeded" && signal.evidence.reason === "regex_jobs");
    expect(surplus).toMatchObject({ severity: "high", evidence: { jobs: 100, limit: 8 } });
    expect(only(signals, "regex_timeout")).toMatchObject({ severity: "high" });
    const s = module.stats();
    expect(s.timeouts + s.completed + s.crashes + s.rejected).toBeLessThanOrEqual(8);
    expect(elapsedMs).toBeLessThan(1_000);
  });

  it("stays inside the request's time allowance however the jobs are split", async () => {
    const module = await readyModule();
    const { elapsedMs } = await observe(() => module.inspect(ctx({ regexes: Array.from({ length: 8 }, () => CATASTROPHIC) })));
    // 200 ms of allowance, a worker restart of tens of ms, and CI slack: nowhere near the 8 x 50 ms the jobs could take one by one.
    expect(elapsedMs).toBeLessThan(700);
  });
});

describe("attack: burning CPU", () => {
  it("flags a request that used far more than its allowance as a high-severity budget breach", async () => {
    const module = await readyModule();
    const signals = await module.inspect(ctx({ cpuMs: 10 * 200 }));
    expect(signals).toHaveLength(1);
    expect(signals[0]).toMatchObject({ kind: "budget_exceeded", severity: "high", score: 1, evidence: { reason: "cpu", budgetMs: 200 } });
  });

  it("known gap: a thousand requests that each stay just under the allowance are, individually, within it", async () => {
    // Accumulation across requests is rate limiting's job (mod-abuse), not a per-request limit's.
    const module = await readyModule();
    for (let i = 0; i < 50; i += 1) expect(await module.inspect(ctx({ cpuMs: 199 }))).toEqual([]);
  });
});

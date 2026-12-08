import { Signal, type Action, type Decision } from "@novavey/cm-contracts";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ComplexityConfig, ComplexityModule } from "../src";
import {
  CATASTROPHIC,
  HARMLESS,
  HASH_KEY,
  NOW,
  SUBJECT,
  arrayOf,
  closeModules,
  ctx,
  kindsOf,
  nestedArrays,
  nestedObjects,
  objectOf,
  only,
  openModule,
  readyModule,
} from "./helpers";

afterEach(closeModules);

/** How many regexes the sandbox took on, one way or another. */
function regexesRun(module: ComplexityModule): number {
  const s = module.stats();
  return s.completed + s.timeouts + s.crashes;
}

describe("identity and signal shape", () => {
  it("is the complexity module", async () => {
    const module = await readyModule();
    expect(module.name).toBe("complexity");
    expect(module.version).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it("raises nothing for a request that is fine", async () => {
    const module = await readyModule();
    expect(await module.inspect(ctx())).toEqual([]);
    expect(await module.inspect(ctx({ rawBody: "" }))).toEqual([]);
    const body = JSON.stringify({ q: "hello", tags: ["a", "b"], nested: { ok: [1, 2, 3] } });
    expect(await module.inspect(ctx({ rawBody: body, declaredLength: body.length, regexes: [HARMLESS], cpuMs: 12 }))).toEqual([]);
    expect(regexesRun(module)).toBe(1);
  });

  it("emits valid signals about the request's subject, stamped with the host's clock", async () => {
    const module = await readyModule();
    const signals = await module.inspect(ctx({ rawBody: nestedArrays(40), cpuMs: 900 }));
    expect(signals.length).toBeGreaterThanOrEqual(2);
    for (const signal of signals) {
      expect(Signal.parse(signal)).toEqual(signal);
      expect(signal.module).toBe("complexity");
      expect(signal.subject).toEqual(SUBJECT);
      expect(signal.ts).toBe(new Date(NOW).toISOString());
    }
  });

  it("gives the same answer twice for the same request (apart from signal ids)", async () => {
    const module = await readyModule();
    const request = ctx({ rawBody: nestedObjects(50), cpuMs: 450 });
    const strip = (signals: readonly Signal[]) => signals.map(({ id: _id, ...rest }) => rest);
    expect(strip(await module.inspect(request))).toEqual(strip(await module.inspect(request)));
  });
});

describe("body size", () => {
  const limited = () => readyModule({ maxBodyBytes: 100 });

  it("lets a body of exactly the limit through and flags one byte more", async () => {
    const module = await limited();
    expect(await module.inspect(ctx({ rawBody: "x".repeat(100) }))).toEqual([]);
    const signals = await module.inspect(ctx({ rawBody: "x".repeat(101) }));
    expect(signals).toHaveLength(1);
    expect(only(signals, "input_too_large")).toMatchObject({ severity: "high", evidence: { dimension: "bytes", bytes: 101, limit: 100 } });
  });

  it("counts bytes, not characters: three-byte characters hit the limit at a third of it", async () => {
    const module = await limited();
    expect(await module.inspect(ctx({ rawBody: "€".repeat(33) }))).toEqual([]); // 99 bytes
    const over = only(await module.inspect(ctx({ rawBody: "€".repeat(34) })), "input_too_large"); // 102 bytes
    expect(over.evidence).toMatchObject({ dimension: "bytes", bytes: 102 });
    expect(over.evidence).not.toHaveProperty("atLeast");
    expect(only(await module.inspect(ctx({ rawBody: "€".repeat(40) })), "input_too_large").evidence).toMatchObject({ bytes: 120 });
  });

  it("says so when it only knows a lower bound, rather than encode a huge string to count it", async () => {
    const module = await limited();
    const signal = only(await module.inspect(ctx({ rawBody: "x".repeat(150) })), "input_too_large");
    expect(signal.evidence).toMatchObject({ bytes: 150, atLeast: true, limit: 100 });
  });

  it("measures a Uint8Array by its own bytes, not those of the buffer behind it", async () => {
    const module = await limited();
    expect(await module.inspect(ctx({ rawBody: new Uint8Array(100) }))).toEqual([]);
    expect(kindsOf(await module.inspect(ctx({ rawBody: new Uint8Array(101) })))).toEqual(["input_too_large"]);
    const big = new Uint8Array(10_000);
    expect(await module.inspect(ctx({ rawBody: big.subarray(500, 520) }))).toEqual([]);
  });

  it("does not scan a body that is already too big", async () => {
    const module = await limited();
    // Over the limit and also too deep: one reason is enough, and the cheaper one is reported.
    const signals = await module.inspect(ctx({ rawBody: "[".repeat(150) }));
    expect(kindsOf(signals)).toEqual(["input_too_large"]);
  });

  describe("a Content-Length that lies", () => {
    it("is refused on the header alone when it claims too much, without needing the body", async () => {
      const module = await readyModule();
      const signal = only(await module.inspect(ctx({ declaredLength: 50_000_000 })), "input_too_large");
      expect(signal.evidence).toEqual({ dimension: "declared_bytes", bytes: 50_000_000, limit: 1_000_000 });
    });

    it("is refused when it claims too much even though the body sent is tiny", async () => {
      const module = await readyModule();
      const signal = only(await module.inspect(ctx({ rawBody: "{}", declaredLength: 50_000_000 })), "input_too_large");
      expect(signal.evidence).toMatchObject({ dimension: "declared_bytes" });
    });

    it("is caught when it claims too little: the body is measured, and the claim is recorded", async () => {
      const module = await limited();
      const signal = only(await module.inspect(ctx({ rawBody: "x".repeat(150), declaredLength: 10 })), "input_too_large");
      expect(signal.evidence).toMatchObject({ dimension: "bytes", bytes: 150, declared: 10, limit: 100 });
    });

    it("is fine when it is honest, at the limit", async () => {
      const module = await limited();
      expect(await module.inspect(ctx({ rawBody: "x".repeat(100), declaredLength: 100 }))).toEqual([]);
      expect(kindsOf(await module.inspect(ctx({ declaredLength: 101 })))).toEqual(["input_too_large"]);
    });

    it("cannot be used to hide a body: a small claim does not excuse a big one, and nonsense is ignored", async () => {
      const module = await limited();
      for (const declaredLength of [-1, 0, Number.NaN]) {
        expect(await module.inspect(ctx({ declaredLength }))).toEqual([]);
        expect(kindsOf(await module.inspect(ctx({ rawBody: "x".repeat(500), declaredLength })))).toEqual(["input_too_large"]);
      }
    });

    it("copes with an infinite claim", async () => {
      const module = await limited();
      expect(kindsOf(await module.inspect(ctx({ declaredLength: Number.POSITIVE_INFINITY })))).toEqual(["input_too_large"]);
    });
  });
});

describe("JSON shape", () => {
  it("allows nesting up to the depth limit and flags the level after it", async () => {
    const module = await readyModule(); // 32 levels
    expect(await module.inspect(ctx({ rawBody: nestedArrays(32) }))).toEqual([]);
    expect(await module.inspect(ctx({ rawBody: nestedObjects(32) }))).toEqual([]);
    const arrays = only(await module.inspect(ctx({ rawBody: nestedArrays(33) })), "depth_exceeded");
    expect(arrays).toMatchObject({ severity: "high", evidence: { depth: 33, limit: 32 } });
    expect(kindsOf(await module.inspect(ctx({ rawBody: nestedObjects(33) })))).toEqual(["depth_exceeded"]);
  });

  it("allows an array of exactly the limit and flags one element more", async () => {
    const module = await readyModule(); // 10_000
    expect(await module.inspect(ctx({ rawBody: arrayOf(10_000) }))).toEqual([]);
    const signal = only(await module.inspect(ctx({ rawBody: arrayOf(10_001) })), "input_too_large");
    expect(signal.evidence).toMatchObject({ dimension: "array_length", length: 10_001, limit: 10_000 });
  });

  it("allows an object of exactly the limit and flags one member more", async () => {
    const module = await readyModule();
    expect(await module.inspect(ctx({ rawBody: objectOf(10_000) }))).toEqual([]);
    const signal = only(await module.inspect(ctx({ rawBody: objectOf(10_001) })), "input_too_large");
    expect(signal.evidence).toMatchObject({ dimension: "object_members", length: 10_001, limit: 10_000 });
  });

  it("follows the configured limits", async () => {
    const module = await readyModule({ maxJsonDepth: 3, maxArrayLength: 4, maxObjectKeys: 2 });
    expect(await module.inspect(ctx({ rawBody: nestedArrays(3) }))).toEqual([]);
    expect(kindsOf(await module.inspect(ctx({ rawBody: nestedArrays(4) })))).toEqual(["depth_exceeded"]);
    expect(kindsOf(await module.inspect(ctx({ rawBody: arrayOf(5) })))).toEqual(["input_too_large"]);
    expect(kindsOf(await module.inspect(ctx({ rawBody: objectOf(3) })))).toEqual(["input_too_large"]);
  });

  it("is not fooled by brackets and commas inside strings", async () => {
    const module = await readyModule();
    const body = JSON.stringify({ s: "[".repeat(5_000), t: ",".repeat(20_000), u: '"[[[[' });
    expect(await module.inspect(ctx({ rawBody: body }))).toEqual([]);
  });

  it("is not a validator: a body that is not JSON at all is somebody else's problem", async () => {
    const module = await readyModule();
    expect(await module.inspect(ctx({ rawBody: "<html><body>hello, world</body></html>" }))).toEqual([]);
    expect(await module.inspect(ctx({ rawBody: new Uint8Array([0xff, 0xfe, 0x00, 0x01]) }))).toEqual([]);
  });

  it("reads a Uint8Array from its own offset, not from the start of the buffer behind it", async () => {
    const module = await readyModule();
    const outer = Buffer.from("[".repeat(40) + "0".repeat(10));
    expect(await module.inspect(ctx({ rawBody: outer.subarray(40) }))).toEqual([]); // the ten zeros
    expect(await module.inspect(ctx({ rawBody: outer.subarray(0, 32) }))).toEqual([]);
    expect(kindsOf(await module.inspect(ctx({ rawBody: outer.subarray(0, 33) })))).toEqual(["depth_exceeded"]);
    expect(kindsOf(await module.inspect(ctx({ rawBody: new Uint8Array(outer) })))).toEqual(["depth_exceeded"]);
  });

  it("does not spend a regex worker on a request it is already refusing", async () => {
    const module = await readyModule();
    const signals = await module.inspect(ctx({ rawBody: nestedArrays(40), regexes: [CATASTROPHIC, HARMLESS] }));
    expect(kindsOf(signals)).toEqual(["depth_exceeded"]);
    expect(regexesRun(module)).toBe(0);
  });
});

describe("regular expressions", () => {
  it("lets a harmless one through", async () => {
    const module = await readyModule();
    expect(await module.inspect(ctx({ regexes: [HARMLESS, { pattern: "^[a-z]+$", flags: "i", input: "HELLO" }] }))).toEqual([]);
    expect(module.stats().completed).toBe(2);
  });

  it("does not mistake size for danger: a big input to a linear regex is fine", async () => {
    const module = await readyModule();
    expect(await module.inspect(ctx({ regexes: [{ pattern: "^[a-z]+$", input: "a".repeat(100_000) }] }))).toEqual([]);
  });

  it("reports one that does not finish", async () => {
    const module = await readyModule();
    const signals = await module.inspect(ctx({ regexes: [CATASTROPHIC] }));
    const signal = only(signals, "regex_timeout");
    expect(signals).toHaveLength(1);
    expect(signal).toMatchObject({
      severity: "high",
      score: 0.95,
      evidence: { outcome: "timeout", timeoutMs: 50, patternLength: 6, inputLength: 41, jobs: 1, patternShape: "(x+)+$" },
    });
    expect(module.stats()).toMatchObject({ timeouts: 1, respawns: 1 });
  });

  it("reports several in one signal, not one each", async () => {
    const module = await readyModule({ regexWorkers: 4 });
    const jobs = [CATASTROPHIC, { pattern: "^(a|a)+$", input: `${"a".repeat(40)}!` }, { pattern: "^(a+)+$", input: `${"a".repeat(40)}!` }];
    const signals = await module.inspect(ctx({ regexes: jobs }));
    expect(kindsOf(signals)).toEqual(["regex_timeout"]);
    expect(signals[0]?.evidence).toMatchObject({ jobs: 3 });
  });

  it("still finds the bad one among good ones", async () => {
    const module = await readyModule({ regexWorkers: 2 });
    const signals = await module.inspect(ctx({ regexes: [HARMLESS, CATASTROPHIC, HARMLESS] }));
    expect(kindsOf(signals)).toEqual(["regex_timeout"]);
  });

  it("ignores a pattern that is not valid: the host will refuse it, and the worker is unharmed", async () => {
    const module = await readyModule({ regexWorkers: 1 });
    expect(await module.inspect(ctx({ regexes: [{ pattern: "(", input: "x" }, { pattern: "x", flags: "zz", input: "x" }] }))).toEqual([]);
    expect(kindsOf(await module.inspect(ctx({ regexes: [CATASTROPHIC] })))).toEqual(["regex_timeout"]);
    expect(module.stats()).toMatchObject({ respawns: 1 }); // only the real timeout
  });

  describe("what the evidence says about the pattern", () => {
    const secret = { pattern: "(a+)+$|hunter2password", input: `${"a".repeat(40)}!` };

    it("keeps its structure and drops what a user typed", async () => {
      const module = await readyModule();
      const signals = await module.inspect(ctx({ regexes: [secret] }));
      const signal = only(signals, "regex_timeout");
      expect(signal.evidence).toMatchObject({ patternShape: "(x+)+$|xxxxxx0xxxxxxxx", patternLength: 22, inputLength: 41 });
      const everything = JSON.stringify(signals);
      expect(everything).not.toContain("hunter");
      expect(everything).not.toContain("password");
      expect(everything).not.toContain("aaaaaaaaaa"); // not the input either
    });

    it("identifies it by a fingerprint that is stable in one process and means nothing outside", async () => {
      const module = await readyModule({ regexWorkers: 4 });
      const idOf = async (regex: typeof secret & { flags?: string }): Promise<string> =>
        String(only(await module.inspect(ctx({ regexes: [regex] })), "regex_timeout").evidence.patternId);
      const first = await idOf(secret);
      expect(first).toMatch(/^[0-9a-f]{16}$/);
      expect(await idOf(secret)).toBe(first);
      expect(await idOf({ ...CATASTROPHIC, flags: "" })).not.toBe(first);
      expect(await idOf({ ...CATASTROPHIC, flags: "i" })).not.toBe(await idOf({ ...CATASTROPHIC, flags: "" }));

      const other = await readyModule({ regexWorkers: 1 }, { hashKey: HASH_KEY.map((byte) => byte ^ 0x55) });
      expect(String(only(await other.inspect(ctx({ regexes: [secret] })), "regex_timeout").evidence.patternId)).not.toBe(first);
    });

    it("truncates a long pattern's shape", async () => {
      const module = await readyModule();
      const pattern = `(a+)+$|${"b".repeat(500)}`;
      const signal = only(await module.inspect(ctx({ regexes: [{ pattern, input: `${"a".repeat(40)}!` }] })), "regex_timeout");
      expect(String(signal.evidence.patternShape)).toHaveLength(64);
      expect(signal.evidence.patternLength).toBe(pattern.length);
    });
  });

  describe("limits on what is run", () => {
    it("runs at most maxRegexJobs, and says the rest were not vetted", async () => {
      const module = await readyModule({ maxRegexJobs: 3 });
      const signals = await module.inspect(ctx({ regexes: Array.from({ length: 5 }, () => HARMLESS) }));
      expect(kindsOf(signals)).toEqual(["budget_exceeded"]);
      expect(signals[0]).toMatchObject({ severity: "high", score: 0.8, evidence: { reason: "regex_jobs", jobs: 5, limit: 3 } });
      expect(module.stats().completed).toBe(3);
    });

    it("refuses a pattern longer than allowed without compiling it", async () => {
      const module = await readyModule();
      expect(await module.inspect(ctx({ regexes: [{ pattern: "a".repeat(1_000), input: "a" }] }))).toEqual([]);
      const before = regexesRun(module);
      const signal = only(await module.inspect(ctx({ regexes: [{ pattern: "a".repeat(1_001), input: "a" }] })), "input_too_large");
      expect(signal.evidence).toEqual({ dimension: "regex_pattern", length: 1_001, limit: 1_000 });
      expect(regexesRun(module)).toBe(before);
    });

    it("refuses an input longer than allowed without running it", async () => {
      const module = await readyModule();
      const before = regexesRun(module);
      const signal = only(await module.inspect(ctx({ regexes: [{ pattern: "a", input: "a".repeat(100_001) }] })), "input_too_large");
      expect(signal.evidence).toEqual({ dimension: "regex_input", length: 100_001, limit: 100_000 });
      expect(regexesRun(module)).toBe(before);
    });

    it("still vets the others when one is refused", async () => {
      const module = await readyModule();
      const signals = await module.inspect(ctx({ regexes: [{ pattern: "a".repeat(2_000), input: "a" }, CATASTROPHIC] }));
      expect(kindsOf(signals).sort()).toEqual(["input_too_large", "regex_timeout"]);
    });
  });

  describe("when it cannot look, it does not say everything is fine", () => {
    it("reports jobs the sandbox had no room for, at the severity of a hung regex", async () => {
      const module = await readyModule({ regexWorkers: 1, maxRegexQueue: 0 });
      const signals = await module.inspect(ctx({ regexes: [CATASTROPHIC, HARMLESS, HARMLESS] }));
      expect(kindsOf(signals).sort()).toEqual(["budget_exceeded", "regex_timeout"]);
      expect(only(signals, "budget_exceeded")).toMatchObject({
        severity: "high",
        evidence: { reason: "sandbox_saturated", detail: "queue_full", jobs: 2 },
      });
    });

    it("reports regexes it was asked about after it has been shut down", async () => {
      const module = await readyModule();
      await module.close();
      const signals = await module.inspect(ctx({ regexes: [HARMLESS] }));
      expect(only(signals, "budget_exceeded")).toMatchObject({ severity: "high", evidence: { reason: "sandbox_unavailable", detail: "closed" } });
    });

    it("still does the rest of its job after it has been shut down", async () => {
      const module = await readyModule();
      await module.close();
      expect(await module.inspect(ctx({ rawBody: "{}" }))).toEqual([]);
      expect(kindsOf(await module.inspect(ctx({ rawBody: nestedArrays(40) })))).toEqual(["depth_exceeded"]);
    });
  });
});

describe("cpu budget", () => {
  it("is quiet up to the allowance", async () => {
    const module = await readyModule(); // 200 ms
    for (const cpuMs of [undefined, 0, 1, 199, 200, -5, Number.NaN, Number.NEGATIVE_INFINITY]) {
      expect(await module.inspect(ctx({ cpuMs }))).toEqual([]);
    }
  });

  it("rises with how far over it goes: medium, then high at twice the allowance", async () => {
    const module = await readyModule();
    const at = async (cpuMs: number) => only(await module.inspect(ctx({ cpuMs })), "budget_exceeded");

    const barely = await at(201);
    expect(barely).toMatchObject({ severity: "medium", evidence: { reason: "cpu", cpuMs: 201, budgetMs: 200 } });
    expect(barely.score).toBeCloseTo(0.602, 3);

    const half = await at(300);
    expect(half.severity).toBe("medium");
    expect(half.score).toBeCloseTo(0.8, 5);

    expect((await at(399)).severity).toBe("medium");
    expect(await at(400)).toMatchObject({ severity: "high", score: 1 });
    expect(await at(1e9)).toMatchObject({ severity: "high", score: 1 });
    expect(await at(Number.POSITIVE_INFINITY)).toMatchObject({ severity: "high", score: 1 });
  });

  it("follows the configured allowance", async () => {
    const module = await readyModule({ cpuBudgetMs: 100, regexTimeoutMs: 50 });
    expect(await module.inspect(ctx({ cpuMs: 100 }))).toEqual([]);
    expect(only(await module.inspect(ctx({ cpuMs: 150 })), "budget_exceeded")).toMatchObject({ severity: "medium", evidence: { budgetMs: 100 } });
  });

  it("is reported alongside a body problem, not instead of it", async () => {
    const module = await readyModule();
    const signals = await module.inspect(ctx({ rawBody: nestedArrays(40), cpuMs: 500 }));
    expect(kindsOf(signals).sort()).toEqual(["budget_exceeded", "depth_exceeded"]);
  });
});

describe("mitigate", () => {
  const decision = (action: Action, enforced: boolean): Decision => ({
    id: crypto.randomUUID(),
    action,
    enforced,
    reasons: [],
    ttlSeconds: 0,
    ts: new Date(NOW).toISOString(),
  });

  it("aborts the request on an enforced block", async () => {
    const module = await readyModule();
    const abort = vi.fn();
    await module.mitigate(ctx({ abort }), decision("block", true));
    expect(abort).toHaveBeenCalledTimes(1);
  });

  it.each<[Action, boolean]>([
    ["block", false], // shadow mode: advisory only
    ["challenge", true],
    ["throttle", true],
    ["allow", true],
    ["allow", false],
  ])("does not abort for %s (enforced: %s)", async (action, enforced) => {
    const module = await readyModule();
    const abort = vi.fn();
    await module.mitigate(ctx({ abort }), decision(action, enforced));
    expect(abort).not.toHaveBeenCalled();
  });

  it("does nothing, and does not throw, when the host gave it nothing to abort", async () => {
    const module = await readyModule();
    await expect(module.mitigate(ctx(), decision("block", true))).resolves.toBeUndefined();
  });
});

describe("health and lifecycle", () => {
  it("is healthy once its workers are up, and says how busy they are", async () => {
    const module = openModule({ regexWorkers: 2 });
    await module.ready();
    const health = await module.health();
    expect(health.ok).toBe(true);
    expect(health.detail).toMatch(/2\/2 ready/);
  });

  it("is not healthy once closed, and closing twice is fine", async () => {
    const module = await readyModule();
    await Promise.all([module.close(), module.close()]);
    expect((await module.health()).ok).toBe(false);
    await expect(module.ready()).rejects.toThrow(/closed/);
  });

  it("exposes the sandbox's counters", async () => {
    const module = await readyModule({ regexWorkers: 1 });
    await module.inspect(ctx({ regexes: [HARMLESS] }));
    expect(module.stats()).toMatchObject({ workers: 1, completed: 1, timeouts: 0, closed: false });
  });
});

describe("its hasher", () => {
  it("uses the key it is given, for tests", () => {
    const a = openModule({}, { hashKey: HASH_KEY });
    const b = openModule({}, { hashKey: HASH_KEY });
    expect(a.hasher.hash32("x")).toBe(b.hasher.hash32("x"));
  });

  it("is keyed afresh for every module otherwise, because a configured key is a key that can be learned", () => {
    const a = openModule({}, {});
    const b = openModule({}, {});
    expect(a.hasher.hash32("x")).not.toBe(b.hasher.hash32("x"));
  });
});

describe("configuration", () => {
  it("defaults to the documented limits", () => {
    expect(ComplexityConfig.parse({})).toMatchObject({
      maxBodyBytes: 1_000_000,
      maxJsonDepth: 32,
      maxArrayLength: 10_000,
      regexTimeoutMs: 50,
      hashSeed: "per-process-random",
      cpuBudgetMs: 200,
    });
  });

  it("rejects keys it does not know, so a typo cannot silently leave a limit at its default", () => {
    expect(() => new ComplexityModule({ maxBodyByte: 10 } as never)).toThrow();
  });

  it.each([
    ["a zero limit", { maxBodyBytes: 0 }],
    ["a negative limit", { maxJsonDepth: -1 }],
    ["a fractional count", { maxArrayLength: 1.5 }],
    ["no workers", { regexWorkers: 0 }],
    ["too many workers", { regexWorkers: 17 }],
    ["a regex budget above the request budget", { regexTimeoutMs: 500, cpuBudgetMs: 200 }],
    ["a configured hash seed", { hashSeed: "fixed" }],
    ["a string for a number", { maxBodyBytes: "1000" }],
  ])("rejects %s", (_name, config) => {
    expect(() => new ComplexityModule(config as never)).toThrow();
  });

  it("lets the regex budget equal the request budget", () => {
    expect(() => openModule({ regexTimeoutMs: 200, cpuBudgetMs: 200 })).not.toThrow();
  });
});

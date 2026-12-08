import fc from "fast-check";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { GENESIS_HASH, type AuditEvent } from "@novavey/cm-contracts";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  AuditLogCorruptError,
  FileAuditSink,
  HashChain,
  MemoryAuditSink,
  REDACTED,
  canonicalJson,
  decide,
  hashEvent,
  redactEvidence,
  verifyAuditFile,
  verifyChain,
  type AuditInput,
} from "../src/index";
import { T0, policyWith, sig, uuid } from "./helpers";

function inputFor(n: number, evidence: Record<string, unknown> = {}): AuditInput {
  const signal = sig({ id: uuid(n), score: 0.9, evidence });
  const policy = policyWith();
  return { decision: decide([signal], policy, { now: T0 }), signals: [signal], policyVersion: policy.version, mode: "enforce" };
}

async function chainOf(count: number): Promise<MemoryAuditSink> {
  let i = 0;
  const sink = new MemoryAuditSink(() => uuid(9_000 + i++));
  for (let n = 1; n <= count; n++) await sink.append(inputFor(n));
  return sink;
}

describe("canonicalJson", () => {
  it("sorts keys, drops undefined and does not depend on insertion order", () => {
    expect(canonicalJson({ b: 1, a: [2, { d: 1, c: undefined }], "10": 1, "2": 2 })).toBe('{"10":1,"2":2,"a":[2,{"d":1}],"b":1}');
    expect(canonicalJson({ x: 1, y: 2 })).toBe(canonicalJson({ y: 2, x: 1 }));
  });

  it("rejects values that have no JSON form", () => {
    expect(() => canonicalJson({ n: Number.NaN })).toThrow(TypeError);
    expect(() => canonicalJson({ n: 1n })).toThrow(TypeError);
  });
});

describe("hash chain", () => {
  it("links events from the genesis hash and verifies", async () => {
    const sink = await chainOf(5);
    expect(sink.events[0]?.prevHash).toBe(GENESIS_HASH);
    for (let i = 1; i < 5; i++) expect(sink.events[i]?.prevHash).toBe(sink.events[i - 1]?.hash);
    expect(verifyChain(sink.events)).toEqual({ ok: true, count: 5, headHash: sink.headHash });
  });

  it("verifies an empty log", () => {
    expect(verifyChain([])).toEqual({ ok: true, count: 0, headHash: GENESIS_HASH });
  });

  it("survives a JSON round trip (what a file sink does)", async () => {
    const sink = await chainOf(3);
    const roundTripped = JSON.parse(JSON.stringify(sink.events)) as unknown[];
    expect(verifyChain(roundTripped).ok).toBe(true);
  });

  const clone = (events: readonly AuditEvent[]): AuditEvent[] => structuredClone([...events]);

  it("detects an edited signal", async () => {
    const events = clone((await chainOf(4)).events);
    events[2]!.signals[0]!.score = 0;
    expect(verifyChain(events)).toMatchObject({ ok: false, index: 2, reason: expect.stringContaining("hash") });
  });

  it("detects an edited decision", async () => {
    const events = clone((await chainOf(4)).events);
    events[1]!.decision.action = "allow";
    expect(verifyChain(events)).toMatchObject({ ok: false, index: 1 });
  });

  it("detects a removed event", async () => {
    const events = clone((await chainOf(5)).events);
    events.splice(2, 1);
    expect(verifyChain(events)).toMatchObject({ ok: false, index: 2, reason: expect.stringContaining("prevHash") });
  });

  it("detects reordered events", async () => {
    const events = clone((await chainOf(4)).events);
    [events[1], events[2]] = [events[2]!, events[1]!];
    expect(verifyChain(events)).toMatchObject({ ok: false, index: 1 });
  });

  it("detects an inserted event, even one with a correct own hash", async () => {
    const sink = await chainOf(3);
    const forged = new HashChain(sink.events[0]!.hash, () => uuid(77)).build(inputFor(77));
    const events = clone([sink.events[0]!, forged, ...sink.events.slice(1)]);
    expect(verifyChain(events)).toMatchObject({ ok: false, index: 2 });
  });

  it("detects an edit whose author recomputed that event's hash (the next link breaks)", async () => {
    const events = clone((await chainOf(4)).events);
    const target = events[1]!;
    target.decision.action = "allow";
    const { hash: _old, ...body } = target;
    target.hash = hashEvent(body);
    expect(verifyChain(events)).toMatchObject({ ok: false, index: 2, reason: expect.stringContaining("prevHash") });
  });

  it("detects a decisionId that no longer matches the embedded decision", async () => {
    const events = clone((await chainOf(2)).events);
    events[0]!.decisionId = uuid(5);
    expect(verifyChain(events)).toMatchObject({ ok: false, index: 0 });
  });

  it("rejects malformed events", () => {
    expect(verifyChain([{ nonsense: true }])).toMatchObject({ ok: false, index: 0, reason: expect.stringContaining("malformed") });
  });

  it("documents its limit: dropping the tail is not detectable from the log alone", async () => {
    const sink = await chainOf(4);
    const truncated = verifyChain(sink.events.slice(0, 2));
    expect(truncated.ok).toBe(true);
    // ...which is why the head hash should be anchored somewhere the log writer cannot rewrite.
    expect(truncated.ok && truncated.headHash).not.toBe(sink.headHash);
  });

  it("does not move the head until the event is committed", () => {
    const chain = new HashChain(GENESIS_HASH, () => uuid(1));
    const event = chain.build(inputFor(1));
    expect(chain.headHash).toBe(GENESIS_HASH);
    chain.commit(event);
    expect(chain.headHash).toBe(event.hash);
  });
});

describe("redaction", () => {
  it("masks secret-named keys and secret-shaped values", () => {
    const out = redactEvidence({
      password: "hunter2",
      user: { Authorization: "Bearer abcdefghijklmnop", name: "kim" },
      note: "token was eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl here",
      awsKey: "AKIAIOSFODNN7EXAMPLE",
      url: "https://bob:s3cret@example.com/path",
      apiKey: { nested: "x" },
      cookie: "a=b",
    });
    expect(out).toEqual({
      password: REDACTED,
      user: { Authorization: REDACTED, name: "kim" },
      note: `token was ${REDACTED} here`,
      awsKey: REDACTED,
      url: `https://${REDACTED}@example.com/path`,
      apiKey: REDACTED,
      cookie: REDACTED,
    });
  });

  it("keeps numbers and booleans even under secret-looking keys, and ordinary keys", () => {
    expect(redactEvidence({ tokens: 3.5, secretive: true, footprint: "fine", bypassReason: "fine" })).toEqual({
      tokens: 3.5,
      secretive: true,
      footprint: "fine",
      bypassReason: "fine",
    });
  });

  it("bounds string length, depth, keys and array items", () => {
    const out = redactEvidence({
      big: "a".repeat(10_000),
      deep: { a: { b: { c: { d: { e: { f: { g: 1 } } } } } } },
      list: Array.from({ length: 50 }, (_, i) => i),
      many: Object.fromEntries(Array.from({ length: 100 }, (_, i) => [`k${i}`, i])),
    });
    expect((out.big as string).length).toBe(256);
    expect(JSON.stringify(out.deep)).toContain("[max-depth]");
    expect((out.list as unknown[]).length).toBe(21);
    expect((out.list as unknown[])[20]).toBe("[+30 more]");
    expect(Object.keys(out.many as object)).toHaveLength(41);
  });

  it("makes odd values JSON-safe", () => {
    const out = redactEvidence({
      big: 10n,
      fn: () => 1,
      date: new Date(Date.UTC(2026, 11, 7)),
      bytes: new Uint8Array(4),
      err: new Error("boom"),
      nan: Number.NaN,
      undef: undefined,
    });
    expect(out).toEqual({
      big: "10",
      fn: "[function]",
      date: "2026-12-07T00:00:00.000Z",
      bytes: "[bytes:4]",
      err: { name: "Error", message: "boom" },
      nan: "NaN",
    });
    expect(() => JSON.stringify(out)).not.toThrow();
  });

  it("is idempotent (property)", () => {
    const arbValue = fc.letrec((tie) => ({
      value: fc.oneof(
        { depthSize: "small" },
        fc.string({ maxLength: 400 }),
        fc.double({ noNaN: true }),
        fc.boolean(),
        fc.constant(null),
        fc.array(tie("value"), { maxLength: 25 }),
        fc.dictionary(fc.string({ maxLength: 12 }), tie("value"), { maxKeys: 45 }),
      ),
    })).value;
    fc.assert(
      fc.property(fc.dictionary(fc.string({ maxLength: 12 }), arbValue, { maxKeys: 8 }), (evidence) => {
        const once = redactEvidence(evidence);
        expect(redactEvidence(once)).toEqual(once);
      }),
    );
  });

  it("is applied to the evidence that reaches the log", async () => {
    const sink = new MemoryAuditSink();
    const event = await sink.append(inputFor(1, { password: "hunter2", note: "Bearer abcdefghijklmnop" }));
    const logged = JSON.stringify(event);
    expect(logged).not.toContain("hunter2");
    expect(logged).not.toContain("abcdefghijklmnop");
    expect(event.signals[0]?.evidence).toEqual({ password: REDACTED, note: REDACTED });
    expect(verifyChain([event]).ok).toBe(true);
  });
});

describe("FileAuditSink", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "cm-audit-"));
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it("writes one JSON object per line and verifies", async () => {
    const path = join(dir, "nested", "audit.jsonl");
    const sink = await FileAuditSink.open(path);
    await sink.append(inputFor(1));
    await sink.append(inputFor(2));
    const lines = (await readFile(path, "utf8")).trimEnd().split("\n");
    expect(lines).toHaveLength(2);
    expect(await verifyAuditFile(path)).toMatchObject({ ok: true, count: 2, headHash: sink.headHash });
  });

  it("resumes the chain when reopened", async () => {
    const path = join(dir, "audit.jsonl");
    const first = await FileAuditSink.open(path);
    await first.append(inputFor(1));
    await first.append(inputFor(2));
    const second = await FileAuditSink.open(path);
    expect(second.headHash).toBe(first.headHash);
    await second.append(inputFor(3));
    expect(await verifyAuditFile(path)).toMatchObject({ ok: true, count: 3 });
  });

  it("keeps the chain valid under concurrent appends", async () => {
    const path = join(dir, "audit.jsonl");
    const sink = await FileAuditSink.open(path);
    await Promise.all(Array.from({ length: 40 }, (_, i) => sink.append(inputFor(i + 1))));
    expect(await verifyAuditFile(path)).toMatchObject({ ok: true, count: 40 });
  });

  it("detects tampering on disk", async () => {
    const path = join(dir, "audit.jsonl");
    const sink = await FileAuditSink.open(path);
    for (let i = 1; i <= 3; i++) await sink.append(inputFor(i));
    const text = await readFile(path, "utf8");
    const tampered = text.replace('"action":"throttle"', '"action":"allow"');
    expect(tampered).not.toBe(text); // guard: the edit must really change the file
    await writeFile(path, tampered);
    expect(await verifyAuditFile(path)).toMatchObject({ ok: false });
  });

  it("refuses to continue a log whose last line is incomplete or corrupt", async () => {
    const path = join(dir, "audit.jsonl");
    const sink = await FileAuditSink.open(path);
    await sink.append(inputFor(1));
    const good = await readFile(path, "utf8");

    await writeFile(path, good + '{"id":"half-writ');
    await expect(FileAuditSink.open(path)).rejects.toBeInstanceOf(AuditLogCorruptError);

    await writeFile(path, good.replace('"policyVersion":"test.1"', '"policyVersion":"evil"'));
    await expect(FileAuditSink.open(path)).rejects.toBeInstanceOf(AuditLogCorruptError);
  });

  it("does not advance the chain when a write fails", async () => {
    const path = join(dir, "audit.jsonl");
    const sink = await FileAuditSink.open(path);
    await sink.append(inputFor(1));
    const head = sink.headHash;
    await rm(dir, { recursive: true, force: true }); // make the next append fail
    await expect(sink.append(inputFor(2))).rejects.toThrow();
    expect(sink.headHash).toBe(head);
  });
});

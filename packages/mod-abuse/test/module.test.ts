import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { Signal } from "@novavey/cm-contracts";
import { AbuseModule, createAbuseModule } from "../src";
import { HASH_KEY, IP, NOW, ctx, decisionOf, kindsOf, makeModule, maxScore, only, proofFor, sendMany } from "./helpers";

const SMALL = { buckets: [{ key: "ip" as const, capacity: 5, refillPerSec: 1 }] };

describe("rate limiting", () => {
  it("lets a client use its whole burst and says nothing", async () => {
    const abuse = makeModule(SMALL);
    const results = await sendMany(abuse, 5, () => ctx());
    expect(results.flat()).toEqual([]);
  });

  it("refuses the request after the burst, and says how long to wait", async () => {
    const abuse = makeModule(SMALL);
    await sendMany(abuse, 5, () => ctx());
    const signal = only(await abuse.inspect(ctx()), "rate_exceeded");
    expect(signal.module).toBe("abuse");
    expect(signal.subject).toEqual({ type: "ip", id: IP });
    expect(signal.score).toBeCloseTo(0.7);
    expect(signal.severity).toBe("medium");
    expect(signal.evidence).toMatchObject({ bucket: "ip", capacity: 5, refillPerSec: 1, retryAfterMs: 1000 });
  });

  it("scores a first refusal low and sustained pushing high, and says when it has maxed out", async () => {
    const abuse = makeModule(SMALL);
    await sendMany(abuse, 5, () => ctx());
    const refusals = await sendMany(abuse, 8, () => ctx());
    const scores = refusals.map(maxScore);
    expect(scores[0]).toBeCloseTo(0.7);
    expect(scores).toEqual([...scores].sort((a, b) => a - b));
    expect(scores[4]).toBeCloseTo(0.7 + (0.3 * 4) / 5);
    expect(scores[5]).toBe(1); // load 6: capacity reached
    expect(refusals[5]?.[0]?.severity).toBe("high");
    expect(refusals[1]?.[0]?.severity).toBe("medium");
  });

  it("lets the client back in as tokens refill", async () => {
    const abuse = makeModule(SMALL);
    await sendMany(abuse, 6, () => ctx());
    expect(kindsOf(await abuse.inspect(ctx({ now: NOW + 500 })))).toEqual(["rate_exceeded"]);
    expect(await abuse.inspect(ctx({ now: NOW + 1_000 }))).toEqual([]);
    expect(kindsOf(await abuse.inspect(ctx({ now: NOW + 1_001 })))).toEqual(["rate_exceeded"]);
  });

  it("forgives past refusals: a client that backs off scores low again", async () => {
    const abuse = makeModule({ ...SMALL, denialHalfLifeSeconds: 10 });
    await sendMany(abuse, 40, () => ctx());
    const later = NOW + 5 * 60_000;
    // Five minutes later the bucket is full again, and 35 refusals have faded to nothing: the first refusal is a first refusal.
    await sendMany(abuse, 5, () => ctx({ now: later }));
    expect(maxScore(await abuse.inspect(ctx({ now: later })))).toBeCloseTo(0.7, 3);
  });

  it("keeps clients apart", async () => {
    const abuse = makeModule(SMALL);
    await sendMany(abuse, 8, () => ctx({ ip: "198.51.100.1" }));
    expect(await abuse.inspect(ctx({ ip: "198.51.100.2" }))).toEqual([]);
  });

  it("charges what a request costs, and never more than the whole bucket", async () => {
    const abuse = makeModule(SMALL);
    expect(await abuse.inspect(ctx({ cost: 3 }))).toEqual([]);
    expect(kindsOf(await abuse.inspect(ctx({ cost: 3 })))).toEqual(["rate_exceeded"]);
    expect(await abuse.inspect(ctx({ cost: 2 }))).toEqual([]);
    const huge = makeModule(SMALL);
    expect(await huge.inspect(ctx({ cost: 1_000 }))).toEqual([]); // clamped to the bucket: it can be served once, and empties it
    expect(kindsOf(await huge.inspect(ctx()))).toEqual(["rate_exceeded"]);
  });

  it.each([Number.NaN, -3, Number.POSITIVE_INFINITY, "5" as unknown as number])("charges a request of cost %s as an ordinary request", async (cost) => {
    const abuse = makeModule(SMALL);
    await sendMany(abuse, 5, () => ctx({ cost }));
    expect(kindsOf(await abuse.inspect(ctx()))).toEqual(["rate_exceeded"]);
  });

  describe("with several buckets", () => {
    const MANY = {
      buckets: [
        { key: "ip" as const, capacity: 10, refillPerSec: 0.001 },
        { key: "session" as const, capacity: 2, refillPerSec: 0.001 },
        { key: "principal" as const, capacity: 4, refillPerSec: 0.001 },
      ],
    };

    it("refuses a request if any applicable bucket is empty, and then charges none of them", async () => {
      const abuse = makeModule(MANY);
      await sendMany(abuse, 2, () => ctx({ session: "s1" }));
      const refused = await abuse.inspect(ctx({ session: "s1" }));
      expect(refused.map((signal) => signal.subject.type)).toEqual(["session"]);
      // The refused request left the address bucket alone: 8 of 10 remain, not 7.
      const rest = await sendMany(abuse, 9, () => ctx());
      expect(rest.slice(0, 8).flat()).toEqual([]);
      expect(kindsOf(rest[8] ?? [])).toEqual(["rate_exceeded"]);
    });

    it("says which buckets refused, one signal for each", async () => {
      const abuse = makeModule(MANY);
      await sendMany(abuse, 2, () => ctx({ session: "s1", principal: "u1" }));
      const refused = await abuse.inspect(ctx({ session: "s1", principal: "u1" }));
      expect(refused.map((signal) => signal.subject.type)).toEqual(["session"]);
      await sendMany(abuse, 2, () => ctx({ session: "s2", principal: "u1" }));
      const both = await abuse.inspect(ctx({ session: "s1", principal: "u1" }));
      expect(both.map((signal) => signal.subject.type).sort()).toEqual(["principal", "session"]);
    });

    it("ignores a session or principal the host did not give", async () => {
      const abuse = makeModule(MANY);
      const results = await sendMany(abuse, 10, () => ctx());
      expect(results.flat()).toEqual([]);
      expect(abuse.stats().tracked.buckets).toEqual({ ip: 1, session: 0, principal: 0 });
    });

    it("ignores keys it was not configured to limit", async () => {
      const abuse = makeModule(SMALL);
      await sendMany(abuse, 20, (i) => ctx({ session: `s${i}`, principal: `u${i}` }).now === NOW ? ctx({ ip: `10.0.0.${i}`, session: `s${i}` }) : ctx());
      expect(abuse.stats().tracked.buckets).toEqual({ ip: 20 });
    });
  });

  it("gives each subject a threshold of its own, within the jitter", async () => {
    const abuse = makeModule({ buckets: [{ key: "ip", capacity: 100, refillPerSec: 0.001 }], jitter: 0.1 });
    const limits = new Set<number>();
    for (let subject = 0; subject < 60; subject += 1) {
      const ip = `10.1.${Math.floor(subject / 250)}.${subject % 250}`;
      let allowed = 0;
      while ((await abuse.inspect(ctx({ ip }))).length === 0) allowed += 1;
      expect(allowed).toBeGreaterThanOrEqual(90);
      expect(allowed).toBeLessThanOrEqual(110);
      limits.add(allowed);
    }
    expect(limits.size).toBeGreaterThan(8);
  });

  it("gives a subject the same threshold every time, and a different one under another key", async () => {
    const probe = async (abuse: AbuseModule): Promise<number> => {
      let allowed = 0;
      while ((await abuse.inspect(ctx({ ip: "192.0.2.55" }))).length === 0) allowed += 1;
      return allowed;
    };
    const config = { buckets: [{ key: "ip" as const, capacity: 1000, refillPerSec: 0.001 }], jitter: 0.5 };
    const first = await probe(makeModule(config));
    expect(await probe(makeModule(config))).toBe(first);
    const others = new Set<number>();
    for (let seed = 1; seed <= 8; seed += 1) others.add(await probe(makeModule(config, { hashKey: Uint8Array.from({ length: 32 }, (_, i) => (i + seed * 17) & 255) })));
    expect(others.size).toBeGreaterThan(3);
  });

  it("is exact when the jitter is off", async () => {
    const abuse = makeModule({ buckets: [{ key: "ip", capacity: 100, refillPerSec: 0.001 }], jitter: 0 });
    let allowed = 0;
    while ((await abuse.inspect(ctx())).length === 0) allowed += 1;
    expect(allowed).toBe(100);
  });
});

describe("what signals say about who", () => {
  it("never puts a session id in a signal", async () => {
    const abuse = makeModule({ buckets: [{ key: "session", capacity: 1, refillPerSec: 0.001 }] });
    const secret = "session-cookie-3f9a8c7e-do-not-log";
    await abuse.inspect(ctx({ session: secret }));
    const signals = await abuse.inspect(ctx({ session: secret }));
    const signal = only(signals, "rate_exceeded");
    expect(signal.subject.type).toBe("session");
    expect(signal.subject.id).toMatch(/^sid:[0-9a-f]{16}$/);
    expect(JSON.stringify(signals)).not.toContain(secret);
    // The same session is the same fingerprint, so a log can still follow it.
    const again = only(await abuse.inspect(ctx({ session: secret })), "rate_exceeded");
    expect(again.subject.id).toBe(signal.subject.id);
    const other = only(await abuse.inspect(ctx({ session: `${secret}-2` })).then(async () => abuse.inspect(ctx({ session: `${secret}-2` }))), "rate_exceeded");
    expect(other.subject.id).not.toBe(signal.subject.id);
  });

  it("gives the address and the principal as they are", async () => {
    const abuse = makeModule({ buckets: [{ key: "principal", capacity: 1, refillPerSec: 0.001 }, { key: "ip", capacity: 1, refillPerSec: 0.001 }] });
    await abuse.inspect(ctx({ principal: "acct-42" }));
    const signals = await abuse.inspect(ctx({ principal: "acct-42" }));
    expect(signals.map((signal) => signal.subject).sort((a, b) => a.type.localeCompare(b.type))).toEqual([
      { type: "ip", id: IP },
      { type: "principal", id: "acct-42" },
    ]);
  });

  it("gives every spelling of an address the same bucket and the same name", async () => {
    const abuse = makeModule({ buckets: [{ key: "ip", capacity: 1, refillPerSec: 0.001 }] });
    await abuse.inspect(ctx({ ip: "2001:db8::1" }));
    const signal = only(await abuse.inspect(ctx({ ip: "2001:0DB8:0:0:0:0:0:ffff" })), "rate_exceeded");
    expect(signal.subject).toEqual({ type: "ip", id: "2001:db8:0:0::/64" });
  });

  it("replaces an id too long to be one with a fingerprint, and does not fail", async () => {
    const abuse = makeModule({ buckets: [{ key: "principal", capacity: 1, refillPerSec: 0.001 }] });
    const long = "u".repeat(100_000);
    await abuse.inspect(ctx({ principal: long }));
    const signal = only(await abuse.inspect(ctx({ principal: long })), "rate_exceeded");
    expect(signal.subject.id).toMatch(/^h:[0-9a-f]{16}$/);
  });

  it.each([["an empty address", ""], ["no address", undefined], ["a number", 42], ["null", null]])("refuses %s, loudly, so a broken host is noticed", async (_, ip) => {
    const abuse = makeModule();
    await expect(abuse.inspect({ now: NOW, ip: ip as unknown as string })).rejects.toThrow(TypeError);
  });

  it("produces signals that satisfy the contract", async () => {
    const abuse = makeModule(SMALL);
    const all = (await sendMany(abuse, 20, () => ctx())).flat();
    expect(all.length).toBeGreaterThan(0);
    for (const signal of all) expect(Signal.safeParse(signal).success).toBe(true);
  });

  it("stamps signals with the time of the request", async () => {
    const abuse = makeModule(SMALL);
    const signals = await sendMany(abuse, 6, () => ctx({ now: NOW + 123 }));
    expect(signals[5]?.[0]?.ts).toBe(new Date(NOW + 123).toISOString());
  });
});

describe("proof of work", () => {
  const challengeAction = async (abuse: AbuseModule, ip = IP, now = NOW): Promise<void> => abuse.mitigate(ctx({ ip, now }), decisionOf("challenge"));

  it("asks a client that was challenged for a proof, on every request, until it gives one", async () => {
    const abuse = makeModule();
    await challengeAction(abuse);
    for (let i = 0; i < 3; i += 1) {
      const signal = only(await abuse.inspect(ctx({ now: NOW + i })), "pow_required");
      expect(signal).toMatchObject({ severity: "medium", subject: { type: "ip", id: IP }, evidence: { reason: "challenged" } });
      expect(signal.score).toBeCloseTo(0.7);
    }
  });

  it("stops asking once it has the proof, and does not ask other clients", async () => {
    const abuse = makeModule();
    await challengeAction(abuse);
    expect(await abuse.inspect(ctx({ ip: "198.51.100.9" }))).toEqual([]);
    const proof = proofFor(abuse, IP, NOW);
    expect(await abuse.inspect(ctx({ pow: proof }))).toEqual([]);
    expect(await abuse.inspect(ctx({ now: NOW + 1 }))).toEqual([]);
  });

  it("stops asking when the time to answer is up", async () => {
    const abuse = makeModule();
    await challengeAction(abuse);
    expect(kindsOf(await abuse.inspect(ctx({ now: NOW + 119_000 })))).toEqual(["pow_required"]);
    expect(await abuse.inspect(ctx({ now: NOW + 121_000 }))).toEqual([]);
  });

  it("does nothing for a decision that was not enforced", async () => {
    const abuse = makeModule();
    await abuse.mitigate(ctx(), decisionOf("challenge", { enforced: false }));
    await abuse.mitigate(ctx(), decisionOf("block", { enforced: false }));
    expect(await abuse.inspect(ctx())).toEqual([]);
    expect(abuse.stats().tracked.challenged).toBe(0);
  });

  it("takes the length of the challenge from the decision", async () => {
    const abuse = makeModule();
    await abuse.mitigate(ctx(), decisionOf("challenge", { ttlSeconds: 10 }));
    expect(kindsOf(await abuse.inspect(ctx({ now: NOW + 9_000 })))).toEqual(["pow_required"]);
    expect(await abuse.inspect(ctx({ now: NOW + 11_000 }))).toEqual([]);
    await abuse.mitigate(ctx({ now: NOW + 20_000 }), decisionOf("challenge", { ttlSeconds: 0 }));
    expect(kindsOf(await abuse.inspect(ctx({ now: NOW + 100_000 })))).toEqual(["pow_required"]); // falls back to the configured 120 s
  });

  it("reports a proof that does not check out as a failure, and says only why", async () => {
    const abuse = makeModule();
    const signal = only(await abuse.inspect(ctx({ pow: { challenge: "v1.garbage", nonce: "x" } })), "pow_failed");
    expect(signal).toMatchObject({ severity: "high", score: 1, evidence: { reason: "malformed" } });
    expect(Object.keys(signal.evidence)).toEqual(["reason"]);
  });

  it("calls an expired proof a request to do it again, not a failure", async () => {
    const abuse = makeModule({ pow: { ttlSeconds: 10 } });
    const proof = proofFor(abuse, IP, NOW);
    const signals = await abuse.inspect(ctx({ now: NOW + 11_000, pow: proof }));
    expect(kindsOf(signals)).toEqual(["pow_required"]);
    expect(signals[0]?.evidence).toEqual({ reason: "expired" });
  });

  it("calls a proof from before a restart a request to do it again, too", async () => {
    const before = makeModule();
    const proof = proofFor(before, IP, NOW);
    const after = makeModule({}, { powKey: Uint8Array.from({ length: 32 }, (_, i) => i + 100) });
    expect(only(await after.inspect(ctx({ pow: proof })), "pow_required").evidence).toEqual({ reason: "superseded" });
  });

  it("ignores a proof sent twice by someone who owes none, and asks again of someone who does", async () => {
    const abuse = makeModule();
    const proof = proofFor(abuse, IP, NOW);
    expect(await abuse.inspect(ctx({ pow: proof }))).toEqual([]);
    expect(await abuse.inspect(ctx({ pow: proof }))).toEqual([]);
    await challengeAction(abuse);
    expect(only(await abuse.inspect(ctx({ pow: proof })), "pow_required").evidence).toEqual({ reason: "replayed" });
  });

  it("says so when it cannot take a proof because it has no room to remember it", async () => {
    const abuse = makeModule({ maxReplayEntries: 1, pow: { issueCapacity: 5 } });
    expect(await abuse.inspect(ctx({ pow: proofFor(abuse, IP, NOW) }))).toEqual([]);
    const signals = await abuse.inspect(ctx({ pow: proofFor(abuse, IP, NOW) }));
    expect(only(signals, "pow_required").evidence).toEqual({ reason: "busy" });
  });

  it("does not ask twice in one request", async () => {
    const abuse = makeModule({ pow: { ttlSeconds: 10 } });
    const proof = proofFor(abuse, IP, NOW);
    await challengeAction(abuse, IP, NOW + 11_000);
    expect(kindsOf(await abuse.inspect(ctx({ now: NOW + 11_000, pow: proof })))).toEqual(["pow_required"]);
  });

  it("asks for a proof and refuses the request in the same breath if both are the case", async () => {
    const abuse = makeModule(SMALL);
    await sendMany(abuse, 5, () => ctx());
    await challengeAction(abuse);
    expect(kindsOf(await abuse.inspect(ctx()))).toEqual(["rate_exceeded", "pow_required"]);
  });

  describe("credit", () => {
    const TIGHT = { buckets: [{ key: "ip" as const, capacity: 3, refillPerSec: 0.001 }], pow: { creditPerSolve: 4, issueCapacity: 20 } };

    it("lets a client that solved a challenge past an empty bucket, up to what it bought", async () => {
      const abuse = makeModule(TIGHT);
      await sendMany(abuse, 3, () => ctx());
      expect(kindsOf(await abuse.inspect(ctx()))).toEqual(["rate_exceeded"]);
      // The request that carries the proof is itself the first to be paid for.
      expect(await abuse.inspect(ctx({ pow: proofFor(abuse, IP, NOW) }))).toEqual([]);
      const rest = await sendMany(abuse, 4, () => ctx());
      expect(rest.slice(0, 3).flat()).toEqual([]);
      expect(kindsOf(rest[3] ?? [])).toEqual(["rate_exceeded"]);
      expect(abuse.stats().paidWithCredit).toBe(4);
    });

    it("does not touch credit while the buckets can serve the request", async () => {
      const abuse = makeModule(TIGHT);
      await abuse.inspect(ctx({ pow: proofFor(abuse, IP, NOW) })); // served by the bucket: 2 of 3 tokens left
      expect(abuse.stats().paidWithCredit).toBe(0);
      await sendMany(abuse, 2, () => ctx());
      expect(abuse.stats().paidWithCredit).toBe(0);
      await abuse.inspect(ctx()); // now the bucket is empty, and credit pays
      expect(abuse.stats().paidWithCredit).toBe(1);
    });

    it("adds up, to a limit", async () => {
      const abuse = makeModule({ ...TIGHT, pow: { ...TIGHT.pow, creditPerSolve: 4, maxCredit: 10 } });
      await sendMany(abuse, 3, () => ctx());
      for (let i = 0; i < 5; i += 1) await abuse.inspect(ctx({ pow: proofFor(abuse, IP, NOW) }));
      // Five solves bought 20, but 10 is all it can hold. Five requests already spent 5 of it on the way.
      const rest = await sendMany(abuse, 10, () => ctx());
      expect(rest.flat().length).toBeGreaterThan(0);
      expect(abuse.stats().paidWithCredit).toBeLessThanOrEqual(10 + 5);
    });

    it("runs out with time", async () => {
      const abuse = makeModule({ ...TIGHT, pow: { ...TIGHT.pow, creditTtlSeconds: 60 } });
      await sendMany(abuse, 3, () => ctx());
      await abuse.inspect(ctx({ pow: proofFor(abuse, IP, NOW) }));
      expect(await abuse.inspect(ctx({ now: NOW + 59_000 }))).toEqual([]);
      expect(kindsOf(await abuse.inspect(ctx({ now: NOW + 61_000 })))).toEqual(["rate_exceeded"]);
    });

    it("belongs to the address that solved it", async () => {
      const abuse = makeModule(TIGHT);
      await sendMany(abuse, 3, () => ctx({ ip: "198.51.100.1" }));
      await abuse.inspect(ctx({ ip: IP, pow: proofFor(abuse, IP, NOW) }));
      expect(kindsOf(await abuse.inspect(ctx({ ip: "198.51.100.1" })))).toEqual(["rate_exceeded"]);
    });

    it("pays in the units of the cost", async () => {
      const abuse = makeModule({ ...TIGHT, pow: { ...TIGHT.pow, creditPerSolve: 10 } });
      await sendMany(abuse, 3, () => ctx());
      await abuse.inspect(ctx({ cost: 1, pow: proofFor(abuse, IP, NOW) }));
      expect(await abuse.inspect(ctx({ cost: 9 }))).toEqual([]); // all of what was left
      expect(kindsOf(await abuse.inspect(ctx()))).toEqual(["rate_exceeded"]);
    });
  });

  describe("the challenge endpoint", () => {
    it("is rate limited per address", () => {
      const abuse = makeModule({ pow: { issueCapacity: 2, issueRefillPerSec: 0.1 } });
      expect(abuse.issueChallenge({ now: NOW, ip: IP })).toBeDefined();
      expect(abuse.issueChallenge({ now: NOW, ip: IP })).toBeDefined();
      expect(abuse.issueChallenge({ now: NOW, ip: IP })).toBeUndefined();
      expect(abuse.issueChallenge({ now: NOW, ip: "198.51.100.1" })).toBeDefined();
      expect(abuse.issueChallenge({ now: NOW + 10_000, ip: IP })).toBeDefined();
      expect(abuse.issueChallenge({ now: NOW + 10_000, ip: IP })).toBeUndefined();
      expect(abuse.stats()).toMatchObject({ challengesIssued: 4, challengesRefused: 2 });
    });

    it("hands out challenges at the configured difficulty", () => {
      const challenge = makeModule({ pow: { difficultyBits: 12 } }).issueChallenge({ now: NOW, ip: IP });
      expect(challenge?.difficultyBits).toBe(12);
      expect(challenge?.expiresAt).toBe(NOW + 120_000);
    });

    it("refuses an address it cannot make sense of", () => {
      expect(() => makeModule().issueChallenge({ now: NOW, ip: "" })).toThrow(TypeError);
    });
  });
});

describe("mitigation", () => {
  const TEN = { buckets: [{ key: "ip" as const, capacity: 10, refillPerSec: 1 }], pow: { issueCapacity: 20 } };

  it("does nothing for an allow or a throttle", async () => {
    const abuse = makeModule(TEN);
    await abuse.mitigate(ctx(), decisionOf("allow"));
    await abuse.mitigate(ctx(), decisionOf("throttle"));
    expect(await sendMany(abuse, 10, () => ctx())).toEqual(Array.from({ length: 10 }, () => []));
  });

  it("does nothing at all for a block that was only advice", async () => {
    const abuse = makeModule(TEN);
    await abuse.mitigate(ctx(), decisionOf("block", { enforced: false }));
    expect((await sendMany(abuse, 10, () => ctx())).flat()).toEqual([]);
  });

  it("holds a blocked client's buckets empty until the block ends, then lets it earn from nothing", async () => {
    const abuse = makeModule(TEN);
    await abuse.mitigate(ctx(), decisionOf("block", { ttlSeconds: 60 }));
    expect(kindsOf(await abuse.inspect(ctx({ now: NOW + 30_000 })))).toEqual(["rate_exceeded"]);
    expect(kindsOf(await abuse.inspect(ctx({ now: NOW + 59_000 })))).toEqual(["rate_exceeded"]);
    // One second after the block ends: one token's worth, not a full burst of ten.
    const after = await sendMany(abuse, 3, () => ctx({ now: NOW + 61_000 }));
    expect(after[0]).toEqual([]);
    expect(kindsOf(after[1] ?? [])).toEqual(["rate_exceeded"]);
  });

  it("freezes the session and principal buckets too, so the client cannot just change which it is", async () => {
    const abuse = makeModule({
      buckets: [
        { key: "ip", capacity: 10, refillPerSec: 1 },
        { key: "session", capacity: 10, refillPerSec: 1 },
        { key: "principal", capacity: 10, refillPerSec: 1 },
      ],
    });
    await abuse.mitigate(ctx({ session: "s", principal: "u" }), decisionOf("block", { ttlSeconds: 60 }));
    const later = NOW + 10_000;
    expect(only(await abuse.inspect(ctx({ now: later, ip: "198.51.100.1", session: "s", principal: "u2" })), "rate_exceeded").subject.type).toBe("session");
    expect(only(await abuse.inspect(ctx({ now: later, ip: "198.51.100.2", session: "s2", principal: "u" })), "rate_exceeded").subject.type).toBe("principal");
    expect(only(await abuse.inspect(ctx({ now: later, ip: IP, session: "s3", principal: "u3" })), "rate_exceeded").subject.type).toBe("ip");
  });

  it("takes away what a blocked client had bought, and what it owed", async () => {
    const abuse = makeModule({ ...TEN, buckets: [{ key: "ip", capacity: 2, refillPerSec: 0.001 }] });
    await sendMany(abuse, 2, () => ctx());
    await abuse.inspect(ctx({ pow: proofFor(abuse, IP, NOW) }));
    expect(abuse.stats().tracked.credits).toBe(1);
    await abuse.mitigate(ctx(), decisionOf("challenge"));
    await abuse.mitigate(ctx(), decisionOf("block"));
    expect(abuse.stats().tracked).toMatchObject({ credits: 0, challenged: 0 });
  });

  it("applies to a block that another module asked for: the abuse module does not know or care who did", async () => {
    const abuse = makeModule(TEN);
    await abuse.mitigate(ctx(), decisionOf("block", { reasons: [{ signalId: globalThis.crypto.randomUUID(), weight: 0.9, rule: "complexity-high-block" }] }));
    expect(kindsOf(await abuse.inspect(ctx({ now: NOW + 1_000 })))).toEqual(["rate_exceeded"]);
  });
});

describe("burst anomaly", () => {
  const WATCHED = { buckets: [{ key: "ip" as const, capacity: 100_000, refillPerSec: 1000 }], anomaly: { window: "30s", warmupSlots: 6, minRequests: 10 } };

  async function steady(abuse: AbuseModule, seconds: number, perSecond: number): Promise<number> {
    let now = NOW;
    for (let s = 0; s < seconds; s += 1) {
      for (let i = 0; i < perSecond; i += 1) await abuse.inspect(ctx({ now: now + Math.floor((i * 1000) / perSecond) }));
      now += 1000;
    }
    return now;
  }

  it("flags a burst far above the client's own normal, though no bucket is anywhere near empty", async () => {
    const abuse = makeModule(WATCHED);
    const start = await steady(abuse, 40, 1);
    const results = await sendMany(abuse, 40, (i) => ctx({ now: start + i * 10 }));
    const flagged = results.flat().filter((signal) => signal.kind === "burst_anomaly");
    expect(flagged.length).toBeGreaterThan(0);
    const last = flagged[flagged.length - 1];
    expect(last?.subject).toEqual({ type: "ip", id: IP });
    expect(last?.score).toBe(1);
    expect(last?.severity).toBe("high");
    expect(last?.evidence).toMatchObject({ method: "ewma-zscore", window: "30s", threshold: 3.5, count: 40, baseline: 1 });
  });

  it("scores a mild burst low, and a heavy one high", async () => {
    const abuse = makeModule(WATCHED);
    const start = await steady(abuse, 40, 10);
    const results = await sendMany(abuse, 22, (i) => ctx({ now: start + i * 10 }));
    const signal = only(results[21] ?? [], "burst_anomaly");
    expect(signal.score).toBeGreaterThan(0.65);
    expect(signal.score).toBeLessThan(0.7);
    expect(signal.severity).toBe("medium");
  });

  it("says nothing about a client that is merely busy", async () => {
    const abuse = makeModule(WATCHED);
    await steady(abuse, 120, 20);
    expect(abuse.stats().denied).toBe(0);
  });

  it("can watch sessions instead of addresses", async () => {
    const abuse = makeModule({ ...WATCHED, buckets: [...WATCHED.buckets], anomaly: { ...WATCHED.anomaly, key: "session" } });
    let now = NOW;
    for (let s = 0; s < 40; s += 1) {
      await abuse.inspect(ctx({ now, ip: `10.0.0.${s}`, session: "s" }));
      now += 1000;
    }
    const results = await sendMany(abuse, 40, (i) => ctx({ now: now + i * 10, ip: `10.9.0.${i}`, session: "s" }));
    const flagged = only(results[39]?.filter((signal) => signal.kind === "burst_anomaly") ?? [], "burst_anomaly");
    expect(flagged.subject.type).toBe("session");
    expect(flagged.subject.id).toMatch(/^sid:/);
  });

  it("does not watch a key the request does not have", async () => {
    const abuse = makeModule({ ...WATCHED, anomaly: { ...WATCHED.anomaly, key: "session" } });
    await sendMany(abuse, 100, (i) => ctx({ now: NOW + i }));
    expect(abuse.stats().tracked.baselines).toBe(0);
  });
});

describe("the module", () => {
  it("is what the engine expects", async () => {
    const abuse = createAbuseModule();
    expect(abuse.name).toBe("abuse");
    expect(abuse.version).toBe("0.1.0");
    expect(await abuse.health()).toMatchObject({ ok: true });
    expect(typeof (await abuse.health()).detail).toBe("string");
  });

  it("reports itself unhealthy when it cannot take more proofs", async () => {
    const abuse = makeModule({ maxReplayEntries: 10, pow: { issueCapacity: 20 } });
    for (let i = 0; i < 9; i += 1) await abuse.inspect(ctx({ pow: proofFor(abuse, IP, NOW) }));
    expect((await abuse.health()).ok).toBe(false);
  });

  it("starts with nothing and refuses nonsense configuration", () => {
    expect(makeModule().stats()).toMatchObject({ denied: 0, evictions: 0, tracked: { baselines: 0, credits: 0, challenged: 0, replay: 0 } });
    expect(() => new AbuseModule({ buckets: [] })).toThrow();
    expect(() => new AbuseModule({}, { hashKey: new Uint8Array(4) })).toThrow(RangeError);
    expect(() => new AbuseModule({}, { powKey: new Uint8Array(4) })).toThrow(RangeError);
  });

  it("works with random keys, as it will in production", async () => {
    const abuse = createAbuseModule({ pow: { difficultyBits: 8 } });
    const proof = proofFor(abuse, IP, NOW);
    expect(await abuse.inspect(ctx({ pow: proof }))).toEqual([]);
    const other = createAbuseModule({ pow: { difficultyBits: 8 } });
    expect(kindsOf(await other.inspect(ctx({ pow: proofFor(abuse, IP, NOW + 1) })))).toEqual(["pow_required"]);
  });

  it("does not fail, whatever the client put in the proof", async () => {
    const abuse = makeModule();
    let run = 0;
    await fc.assert(
      fc.asyncProperty(fc.anything(), fc.anything(), async (challenge, nonce) => {
        run += 1;
        // A new second each time, so the bucket never runs dry and the only signals are about the proof.
        const signals = await abuse.inspect(ctx({ now: NOW + run * 1_000, pow: { challenge, nonce } }));
        for (const signal of signals) expect(["pow_failed", "pow_required"]).toContain(signal.kind);
      }),
      { numRuns: 300 },
    );
  });

  it("does not fail, whatever the host's clock does", async () => {
    const abuse = makeModule(SMALL);
    for (const now of [Number.NaN, Number.POSITIVE_INFINITY, -1, 0, 1e300, NOW, NOW - 3_600_000]) {
      await expect(abuse.inspect(ctx({ now }))).resolves.toBeDefined();
    }
  });

  it("keys its fingerprints with the key it was given", async () => {
    const config = { buckets: [{ key: "session" as const, capacity: 1, refillPerSec: 0.001 }] };
    const idFor = async (abuse: AbuseModule): Promise<string> => {
      await abuse.inspect(ctx({ session: "s" }));
      return only(await abuse.inspect(ctx({ session: "s" })), "rate_exceeded").subject.id;
    };
    expect(await idFor(makeModule(config))).toBe(await idFor(makeModule(config, { hashKey: HASH_KEY })));
    expect(await idFor(makeModule(config))).not.toBe(await idFor(makeModule(config, { hashKey: Uint8Array.from({ length: 32 }, () => 9) })));
  });
});

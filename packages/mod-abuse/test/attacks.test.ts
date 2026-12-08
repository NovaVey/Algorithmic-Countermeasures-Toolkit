/**
 * Attack tests: each one plays the attacker. The assertions are about what the
 * attacker is made to pay and what the defender is made to hold, not only about
 * what gets reported.
 *
 * Time is passed in, so a ten-minute attack runs in milliseconds and never flakes.
 */
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { leadingZeroBits, solveChallenge } from "../src";
import { IP, NOW, ctx, decisionOf, kindsOf, makeModule, maxScore, only, proofFor, sendMany } from "./helpers";

/** A distinct dotted-quad for every `i` below about 16 million. */
const address = (i: number): string => `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;
const allowed = (results: ReadonlyArray<ReadonlyArray<unknown>>): number => results.filter((signals) => signals.length === 0).length;

describe("attack: a flood from one address", () => {
  const config = { buckets: [{ key: "ip" as const, capacity: 60, refillPerSec: 5 }] };

  it("gets its burst and what the limit earns, and no more", async () => {
    const abuse = makeModule(config);
    const results = await sendMany(abuse, 400, (i) => ctx({ now: NOW + i * 5 })); // 200 a second, for two seconds
    // 60 tokens to start with, and five a second for two seconds.
    expect(allowed(results)).toBeGreaterThanOrEqual(60);
    expect(allowed(results)).toBeLessThanOrEqual(71);
    expect(abuse.stats().tracked.buckets.ip).toBe(1);
  });

  it("is seen to be pushing: the refusals climb to the top of the scale", async () => {
    const abuse = makeModule(config);
    const results = await sendMany(abuse, 400, (i) => ctx({ now: NOW + i * 5 }));
    const scores = results.map(maxScore).filter((score) => score > 0);
    expect(scores[0]).toBeCloseTo(0.7);
    expect(Math.max(...scores)).toBe(1);
  });

  it("still escalates when it keeps to twice what the limit sustains, for ten minutes", async () => {
    const abuse = makeModule(config);
    const results = await sendMany(abuse, 6_000, (i) => ctx({ now: NOW + i * 100 })); // 10 a second against 5
    // It is served exactly what the limit grants: the burst plus 5 a second for 600 s.
    expect(allowed(results)).toBeLessThanOrEqual(60 + 5 * 600 + 1);
    expect(allowed(results)).toBeGreaterThanOrEqual(5 * 600);
    // And never gets to look like a slightly keen client: by the end it is at the top of the scale.
    expect(maxScore(results.slice(-100).flat())).toBe(1);
  });

  it("is cheap to refuse: a flood costs the defender about what it costs the attacker to send", async () => {
    const abuse = makeModule(config);
    const started = performance.now();
    await sendMany(abuse, 20_000, (i) => ctx({ now: NOW + i }));
    expect(performance.now() - started).toBeLessThan(10_000);
    expect(abuse.stats().tracked.buckets.ip).toBe(1);
  });
});

describe("attack: rotating addresses against a shared identity", () => {
  it("is not stopped by limits on the address alone, which is why there are limits on identities", async () => {
    const abuse = makeModule({ buckets: [{ key: "ip", capacity: 10, refillPerSec: 1 }] });
    const results = await sendMany(abuse, 300, (i) => ctx({ ip: address(i), principal: "acct-1" }));
    expect(allowed(results)).toBe(300);
  });

  it("is stopped by a limit on the principal, however many addresses it comes from", async () => {
    const abuse = makeModule({
      buckets: [
        { key: "ip", capacity: 10, refillPerSec: 1 },
        { key: "principal", capacity: 40, refillPerSec: 1 },
      ],
    });
    const results = await sendMany(abuse, 300, (i) => ctx({ ip: address(i), principal: "acct-1" }));
    expect(allowed(results)).toBe(40);
    const refused = results.slice(40).flat();
    expect(refused).toHaveLength(260);
    expect(new Set(refused.map((signal) => signal.subject.type))).toEqual(new Set(["principal"]));
  });

  it("is stopped by a limit on the session in the same way, and does not name the session", async () => {
    const abuse = makeModule({
      buckets: [
        { key: "ip", capacity: 10, refillPerSec: 1 },
        { key: "session", capacity: 25, refillPerSec: 1 },
      ],
    });
    const results = await sendMany(abuse, 100, (i) => ctx({ ip: address(i), session: "the-stolen-cookie" }));
    expect(allowed(results)).toBe(25);
    expect(JSON.stringify(results)).not.toContain("the-stolen-cookie");
  });

  it("does not let an attacker spend a victim's allowance by sending requests from elsewhere with different identities", async () => {
    const abuse = makeModule({ buckets: [{ key: "principal", capacity: 5, refillPerSec: 0.001 }] });
    await sendMany(abuse, 100, (i) => ctx({ ip: address(i), principal: `attacker-${i}` }));
    expect(await abuse.inspect(ctx({ principal: "victim" }))).toEqual([]);
  });
});

describe("attack: IPv6 rotation inside one allocation", () => {
  const config = { buckets: [{ key: "ip" as const, capacity: 20, refillPerSec: 0.001 }] };
  const hex = (n: number): string => n.toString(16);

  it("shares one allowance across every address of a /64, however they are written", async () => {
    const abuse = makeModule(config);
    const spell = (i: number): string => {
      const groups = [0x2001, 0xdb8, 1, 2, (i * 7919) & 0xffff, (i * 104729) & 0xffff, i & 0xffff, 1];
      return i % 3 === 0 ? groups.map(hex).join(":") : i % 3 === 1 ? groups.map((g) => hex(g).padStart(4, "0")).join(":").toUpperCase() : `2001:db8:1:2:${hex(groups[4] ?? 0)}::${hex(i & 0xffff)}`;
    };
    const results = await sendMany(abuse, 1_000, (i) => ctx({ ip: spell(i) }));
    expect(allowed(results)).toBe(20);
    expect(abuse.stats().tracked.buckets.ip).toBe(1);
  });

  it("does not punish the neighbouring /64", async () => {
    const abuse = makeModule(config);
    await sendMany(abuse, 100, (i) => ctx({ ip: `2001:db8:1:2:${hex(i)}::1` }));
    expect(await abuse.inspect(ctx({ ip: "2001:db8:1:3::1" }))).toEqual([]);
  });

  it("does not let a new source port start a new allowance", async () => {
    const abuse = makeModule(config);
    const results = await sendMany(abuse, 1_000, (i) => ctx({ ip: i % 2 === 0 ? `203.0.113.7:${40_000 + i}` : `[2001:db8:1:2::1]:${40_000 + i}` }));
    expect(allowed(results)).toBe(40); // one allowance of 20 for the IPv4 client and one for the IPv6 client
    expect(abuse.stats().tracked.buckets.ip).toBe(2);
  });

  it("does not let writing an IPv4 address as an IPv6 one start a second allowance", async () => {
    const abuse = makeModule(config);
    await sendMany(abuse, 20, () => ctx({ ip: "203.0.113.7" }));
    expect(kindsOf(await abuse.inspect(ctx({ ip: "::ffff:203.0.113.7" })))).toEqual(["rate_exceeded"]);
    expect(kindsOf(await abuse.inspect(ctx({ ip: "::FFFF:cb00:7107" })))).toEqual(["rate_exceeded"]);
  });
});

describe("attack: state exhaustion with endless fresh identities", () => {
  const LIMIT = 1_000;
  const config = {
    buckets: [
      { key: "ip" as const, capacity: 60, refillPerSec: 5 },
      { key: "session" as const, capacity: 100, refillPerSec: 2 },
    ],
    maxTrackedSubjects: LIMIT,
    maxReplayEntries: LIMIT,
  };

  it("holds no more than it was allowed, and a client that keeps pushing keeps its place", async () => {
    const abuse = makeModule(config);
    const requests = 200_000;
    const flooder = "198.51.100.200";
    let flooderAllowed = 0;
    let flooderRequests = 0;
    for (let i = 0; i < requests; i += 1) {
      const now = NOW + i; // 200 seconds
      if (i % 10 === 0) {
        flooderRequests += 1;
        if ((await abuse.inspect(ctx({ now, ip: flooder }))).length === 0) flooderAllowed += 1;
      } else {
        await abuse.inspect(ctx({ now, ip: address(i), session: `session-${i}` }));
      }
    }
    const { tracked, evictions } = abuse.stats();
    expect(tracked.buckets.ip).toBeLessThanOrEqual(LIMIT);
    expect(tracked.buckets.session).toBeLessThanOrEqual(LIMIT);
    expect(tracked.baselines).toBeLessThanOrEqual(LIMIT);
    expect(evictions).toBeGreaterThan(300_000); // the churn really happened
    // Had the flooder been forgotten it would have been given a new burst of 60 each time. It got what 5 a second earns.
    expect(flooderRequests).toBe(20_000);
    expect(flooderAllowed).toBeLessThanOrEqual(60 + 5 * 200 + 5);
  }, 60_000);

  it("holds no more than it was allowed of the other tables either", async () => {
    // Easy proofs: this is about memory, not about work.
    const abuse = makeModule({ ...config, pow: { issueCapacity: 5, difficultyBits: 4 } });
    for (let i = 0; i < 4_000; i += 1) {
      const ip = address(i);
      abuse.issueChallenge({ now: NOW, ip });
      await abuse.mitigate(ctx({ ip }), decisionOf("challenge"));
      await abuse.mitigate(ctx({ ip }), decisionOf("block"));
      await abuse.inspect(ctx({ ip, pow: proofFor(abuse, ip, NOW) }));
    }
    const { tracked } = abuse.stats();
    expect(tracked.issueLimits).toBeLessThanOrEqual(LIMIT);
    expect(tracked.credits).toBeLessThanOrEqual(LIMIT);
    expect(tracked.challenged).toBeLessThanOrEqual(LIMIT);
    expect(tracked.replay).toBeLessThanOrEqual(LIMIT);
  }, 60_000);
});

describe("attack: manipulating time", () => {
  const config = { buckets: [{ key: "ip" as const, capacity: 10, refillPerSec: 1 }] };

  it("cannot earn extra tokens by having requests arrive out of order", async () => {
    const abuse = makeModule({ buckets: [{ key: "ip", capacity: 100, refillPerSec: 1 }] });
    await sendMany(abuse, 100, () => ctx()); // empty
    // Thirty seconds ahead, then back to the start, over and over. If each swing paid out, 200 requests would all be served.
    const results = await sendMany(abuse, 200, (i) => ctx({ now: i % 2 === 0 ? NOW + 30_000 : NOW }));
    expect(allowed(results)).toBe(30); // what thirty seconds earn, once
  });

  it("is not locked out for an hour by the host's clock stepping back an hour, nor refilled twice", async () => {
    const abuse = makeModule(config);
    await sendMany(abuse, 10, () => ctx());
    const stepped = NOW - 3_600_000;
    expect(kindsOf(await abuse.inspect(ctx({ now: stepped })))).toEqual(["rate_exceeded"]); // no free tokens
    // Ten seconds of the new clock is ten seconds.
    const results = await sendMany(abuse, 40, (i) => ctx({ now: stepped + 10_000 + i }));
    expect(allowed(results)).toBeGreaterThanOrEqual(10);
    expect(allowed(results)).toBeLessThanOrEqual(11);
  });

  it("earns nothing from times that are not times", async () => {
    const abuse = makeModule(config);
    await sendMany(abuse, 10, () => ctx());
    for (const now of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 1e300, -1e300, 9e15]) {
      expect(kindsOf(await abuse.inspect(ctx({ now })))).toEqual(["rate_exceeded"]);
    }
  });
});

describe("attack: proofs that are forged, borrowed, replayed or cheap", () => {
  const TIGHT = { buckets: [{ key: "ip" as const, capacity: 3, refillPerSec: 0.001 }], pow: { creditPerSolve: 4, issueCapacity: 20 } };

  it("a forged challenge, solved honestly, is still a failure", async () => {
    const abuse = makeModule();
    const real = abuse.issueChallenge({ now: NOW, ip: IP })?.challenge ?? "";
    const forged = `${real.slice(0, real.lastIndexOf(".") + 1)}${"ab".repeat(16)}`;
    const nonce = solveChallenge(forged);
    const signal = only(await abuse.inspect(ctx({ pow: { challenge: forged, nonce } })), "pow_failed");
    expect(signal.evidence).toEqual({ reason: "bad_mac" });
  });

  it("a challenge made for another address is no use to this one", async () => {
    const abuse = makeModule();
    const theirs = proofFor(abuse, "198.51.100.1", NOW);
    expect(only(await abuse.inspect(ctx({ ip: IP, pow: theirs })), "pow_failed").evidence).toEqual({ reason: "bad_mac" });
  });

  it("a challenge cannot be made easier, longer-lived or moved to another salt", async () => {
    const abuse = makeModule({ pow: { difficultyBits: 12, ttlSeconds: 10 } });
    const real = abuse.issueChallenge({ now: NOW, ip: IP })?.challenge ?? "";
    const [v, kid, expires, bits, salt, mac] = real.split(".");
    const tampered = [
      [v, kid, expires, "1", salt, mac],
      [v, kid, String(Number(expires) + 86_400_000), bits, salt, mac],
      [v, kid, expires, bits, "0".repeat(16), mac],
    ].map((parts) => parts.join("."));
    for (const challenge of tampered) {
      const signals = await abuse.inspect(ctx({ pow: { challenge, nonce: solveChallenge(challenge) } }));
      expect(only(signals, "pow_failed").evidence).toEqual({ reason: "bad_mac" });
    }
  });

  it("a solution cannot be sold twice: replaying it buys nothing", async () => {
    const abuse = makeModule(TIGHT);
    await sendMany(abuse, 3, () => ctx());
    const proof = proofFor(abuse, IP, NOW);
    for (let i = 0; i < 25; i += 1) await abuse.inspect(ctx({ pow: proof }));
    // One solve is worth 4; however often it was shown, no more than that was spent.
    expect(abuse.stats().paidWithCredit).toBe(4);
    expect(abuse.stats().proofsAccepted).toBe(1);
  });

  it("a replayed solution does not satisfy a challenge", async () => {
    const abuse = makeModule();
    const proof = proofFor(abuse, IP, NOW);
    await abuse.inspect(ctx({ pow: proof }));
    await abuse.mitigate(ctx(), decisionOf("challenge"));
    expect(only(await abuse.inspect(ctx({ pow: proof })), "pow_required").evidence).toEqual({ reason: "replayed" });
  });

  it("a cheap solution to an expensive challenge is a failure", async () => {
    const abuse = makeModule({ pow: { difficultyBits: 18 } });
    const challenge = abuse.issueChallenge({ now: NOW, ip: IP })?.challenge ?? "";
    let cheap: string | undefined;
    for (let i = 0; i < 2_000_000 && cheap === undefined; i += 1) {
      const bits = leadingZeroBits(createHash("sha256").update(`${challenge}:${i.toString(36)}`).digest());
      if (bits >= 10 && bits < 18) cheap = i.toString(36);
    }
    expect(cheap).toBeDefined();
    const signal = only(await abuse.inspect(ctx({ pow: { challenge, nonce: cheap } })), "pow_failed");
    expect(signal.evidence).toEqual({ reason: "insufficient_work" });
    // The same challenge, done properly, still works afterwards.
    expect(await abuse.inspect(ctx({ pow: { challenge, nonce: solveChallenge(challenge) } }))).toEqual([]);
  });

  it("a solution to a challenge that has expired is a request to start again, not a punishment", async () => {
    const abuse = makeModule({ pow: { ttlSeconds: 5 } });
    const proof = proofFor(abuse, IP, NOW);
    const signals = await abuse.inspect(ctx({ now: NOW + 6_000, pow: proof }));
    expect(kindsOf(signals)).toEqual(["pow_required"]);
    expect(maxScore(signals)).toBeLessThan(1);
  });

  it("malformed proofs, of every length and shape, are cheap to refuse and leave nothing behind", async () => {
    const abuse = makeModule();
    const real = abuse.issueChallenge({ now: NOW, ip: IP })?.challenge ?? "";
    const started = performance.now();
    for (let i = 0; i < 20_000; i += 1) {
      const challenge = [real.slice(0, i % real.length), `${real}${"0".repeat(i % 7)}`, "v1." + "f".repeat(i % 300), String(i)][i % 4];
      const signals = await abuse.inspect(ctx({ now: NOW + i, pow: { challenge, nonce: "x".repeat(1 + (i % 100)) } }));
      expect(kindsOf(signals)).toContain("pow_failed");
    }
    expect(performance.now() - started).toBeLessThan(15_000);
    expect(abuse.stats().tracked.replay).toBe(0);
  }, 60_000);

  it("a proof with a huge nonce is refused without hashing it", async () => {
    const abuse = makeModule();
    const challenge = abuse.issueChallenge({ now: NOW, ip: IP })?.challenge ?? "";
    const started = performance.now();
    for (let i = 0; i < 50; i += 1) await abuse.inspect(ctx({ now: NOW + i, pow: { challenge, nonce: "a".repeat(5_000_000) } }));
    expect(performance.now() - started).toBeLessThan(2_000);
  });
});

describe("attack: farming credit", () => {
  const TIGHT = {
    buckets: [{ key: "ip" as const, capacity: 1, refillPerSec: 0.001 }],
    pow: { creditPerSolve: 50, maxCredit: 120, creditTtlSeconds: 600, issueCapacity: 5, issueRefillPerSec: 0.05 },
  };

  it("cannot hold more than the cap, however many challenges it solves", async () => {
    const abuse = makeModule(TIGHT);
    // Free requests (cost 0) that carry a proof but spend nothing: every solve is saved up.
    for (let i = 0; i < 5; i += 1) await abuse.inspect(ctx({ cost: 0, pow: proofFor(abuse, IP, NOW) }));
    expect(abuse.stats().proofsAccepted).toBe(5);
    await sendMany(abuse, 500, () => ctx());
    expect(abuse.stats().paidWithCredit).toBe(120);
  });

  it("cannot keep it past its expiry", async () => {
    const abuse = makeModule(TIGHT);
    await abuse.inspect(ctx({ cost: 0, pow: proofFor(abuse, IP, NOW) }));
    const results = await sendMany(abuse, 10, (i) => ctx({ now: NOW + 601_000 + i }));
    expect(allowed(results)).toBeLessThanOrEqual(1); // the single token the bucket has earned; no credit
    expect(abuse.stats().paidWithCredit).toBe(0);
  });

  it("cannot solve in advance: challenges are rationed", async () => {
    const abuse = makeModule(TIGHT);
    let issued = 0;
    for (let i = 0; i < 1_000; i += 1) if (abuse.issueChallenge({ now: NOW + i, ip: IP })) issued += 1;
    // Five at once, and one more every 20 seconds: 1000 ms of requests earn nothing.
    expect(issued).toBe(5);
    let later = 0;
    for (let i = 0; i < 100; i += 1) if (abuse.issueChallenge({ now: NOW + 1_000 + i * 1_000, ip: IP })) later += 1;
    expect(later).toBeLessThanOrEqual(5); // 100 seconds at one per 20
  });

  it("cannot use one address's work for another's requests", async () => {
    const abuse = makeModule(TIGHT);
    await abuse.inspect(ctx({ ip: "198.51.100.1", cost: 0, pow: proofFor(abuse, "198.51.100.1", NOW) }));
    await sendMany(abuse, 3, () => ctx({ ip: IP }));
    expect(abuse.stats().paidWithCredit).toBe(0);
  });
});

describe("attack: hammering the challenge endpoint", () => {
  it("gets a handful of challenges, then nothing, and the defender keeps nothing for them", () => {
    const abuse = makeModule({ pow: { issueCapacity: 5, issueRefillPerSec: 0.05 } });
    let issued = 0;
    for (let i = 0; i < 50_000; i += 1) if (abuse.issueChallenge({ now: NOW + (i % 1_000), ip: IP })) issued += 1;
    expect(issued).toBe(5);
    expect(abuse.stats().tracked.replay).toBe(0); // issuing is stateless
    expect(abuse.stats().tracked.issueLimits).toBe(1);
  });

  it("from a hundred thousand addresses is bounded by what it is allowed to remember", () => {
    const abuse = makeModule({ maxTrackedSubjects: 1_000 });
    for (let i = 0; i < 100_000; i += 1) abuse.issueChallenge({ now: NOW, ip: address(i) });
    expect(abuse.stats().tracked.issueLimits).toBeLessThanOrEqual(1_000);
    expect(abuse.stats().tracked.replay).toBe(0);
  });
});

describe("attack: probing for the exact limit", () => {
  const config = { buckets: [{ key: "session" as const, capacity: 100, refillPerSec: 0.001 }], jitter: 0.1 };

  async function probe(abuse: ReturnType<typeof makeModule>, session: string): Promise<number> {
    let served = 0;
    while ((await abuse.inspect(ctx({ session }))).length === 0) served += 1;
    return served;
  }

  it("finds that every identity has a different limit, within the jitter and without bias", async () => {
    const abuse = makeModule(config);
    const limits: number[] = [];
    for (let i = 0; i < 200; i += 1) limits.push(await probe(abuse, `account-${i}`));
    expect(Math.min(...limits)).toBeGreaterThanOrEqual(90);
    expect(Math.max(...limits)).toBeLessThanOrEqual(110);
    expect(new Set(limits).size).toBeGreaterThanOrEqual(15);
    const mean = limits.reduce((sum, limit) => sum + limit, 0) / limits.length;
    expect(Math.abs(mean - 100)).toBeLessThan(2); // jitter spreads the limit; it does not lower it
  });

  it("cannot learn the limit of one identity from another", async () => {
    const abuse = makeModule(config);
    const learned = await probe(abuse, "attacker-account");
    const others: number[] = [];
    for (let i = 0; i < 100; i += 1) others.push(await probe(abuse, `victim-${i}`));
    // Running every identity at exactly the learned limit would trip some of them and leave headroom on others.
    expect(others.filter((limit) => limit < learned).length).toBeGreaterThan(0);
    expect(others.filter((limit) => limit > learned).length).toBeGreaterThan(0);
  });
});

describe("attack: escaping the penalty box", () => {
  const config = {
    buckets: [
      { key: "ip" as const, capacity: 10, refillPerSec: 1 },
      { key: "session" as const, capacity: 10, refillPerSec: 1 },
    ],
  };

  it("does not get its burst back by waiting out part of the block, or by changing session", async () => {
    const abuse = makeModule(config);
    await abuse.mitigate(ctx({ session: "s1" }), decisionOf("block", { ttlSeconds: 300 }));
    for (const [seconds, session] of [[1, "s1"], [60, "s2"], [150, "s3"], [299, undefined]] as const) {
      const signals = await abuse.inspect(ctx({ now: NOW + seconds * 1_000, ...(session ? { session } : {}) }));
      expect(kindsOf(signals)).toContain("rate_exceeded");
    }
  });

  it("earns tokens from nothing when the block ends, not a full burst", async () => {
    const abuse = makeModule(config);
    await abuse.mitigate(ctx(), decisionOf("block", { ttlSeconds: 300 }));
    const results = await sendMany(abuse, 20, () => ctx({ now: NOW + 302_000 }));
    expect(allowed(results)).toBe(2); // two seconds of earning
  });

  it("does not get out by being refused more: pressing against the box does not shorten it", async () => {
    const abuse = makeModule(config);
    await abuse.mitigate(ctx(), decisionOf("block", { ttlSeconds: 300 }));
    await sendMany(abuse, 1_000, (i) => ctx({ now: NOW + i * 100 })); // 100 seconds of hammering
    expect(kindsOf(await abuse.inspect(ctx({ now: NOW + 200_000 })))).toContain("rate_exceeded");
  });
});

describe("attack: teaching the baseline that a flood is normal", () => {
  const config = { buckets: [{ key: "ip" as const, capacity: 100_000, refillPerSec: 1_000 }], anomaly: { window: "30s", warmupSlots: 6, minRequests: 10 } };

  async function slots(abuse: ReturnType<typeof makeModule>, from: number, count: number, perSlot: number): Promise<{ end: number; flagged: number }> {
    let flagged = 0;
    for (let s = 0; s < count; s += 1) {
      let hit = false;
      for (let i = 0; i < perSlot; i += 1) {
        const signals = await abuse.inspect(ctx({ now: from + s * 1_000 + Math.floor((i * 1_000) / perSlot) }));
        if (signals.some((signal) => signal.kind === "burst_anomaly")) hit = true;
      }
      if (hit) flagged += 1;
    }
    return { end: from + count * 1_000, flagged };
  }

  it("is flagged in every slot of a flood shorter than the baseline's memory, and is as easy to catch afterwards", async () => {
    const abuse = makeModule(config);
    const quiet = await slots(abuse, NOW, 60, 1);
    const flood = await slots(abuse, quiet.end, 25, 50);
    expect(flood.flagged).toBe(25);
    const calm = await slots(abuse, flood.end, 60, 1);
    expect(calm.flagged).toBe(0); // the baseline did not drift: nothing about ordinary traffic is news
    const again = await slots(abuse, calm.end, 1, 30);
    expect(again.flagged).toBe(1); // and a smaller burst is caught as easily as it would have been
  });

  it("is flagged for a whole window even if it keeps the flood up", async () => {
    const abuse = makeModule(config);
    const quiet = await slots(abuse, NOW, 60, 1);
    const flood = await slots(abuse, quiet.end, 30, 100);
    expect(flood.flagged).toBe(30);
  });

  it("learns nothing from a flood that starts and stops to keep itself under the window", async () => {
    const abuse = makeModule(config);
    let t = (await slots(abuse, NOW, 60, 1)).end;
    let flagged = 0;
    for (let cycle = 0; cycle < 12; cycle += 1) {
      const flood = await slots(abuse, t, 10, 60);
      flagged += flood.flagged;
      t = (await slots(abuse, flood.end, 2, 1)).end;
    }
    expect(flagged).toBe(120);
  });
});

describe("not an attack: clients that behave", () => {
  const config = { buckets: [{ key: "ip" as const, capacity: 60, refillPerSec: 5 }] };

  it("never sees a client that keeps to the sustained rate, however long it goes on", async () => {
    const abuse = makeModule(config);
    const results = await sendMany(abuse, 3_000, (i) => ctx({ now: NOW + i * 200 })); // 5 a second for 10 minutes
    expect(results.flat()).toEqual([]);
  });

  it("never sees a client that works in bursts that its allowance covers", async () => {
    const abuse = makeModule(config);
    // Ten seconds at 10 a second, then ten seconds quiet: it uses 50 net of its 60, then recovers.
    const results = await sendMany(abuse, 6_000, (i) => {
      const cycle = Math.floor(i / 100);
      return ctx({ now: NOW + cycle * 20_000 + (i % 100) * 100 });
    });
    expect(results.flat()).toEqual([]);
  });

  it("never sees a thousand different clients that each ask once", async () => {
    const abuse = makeModule(config);
    const results = await sendMany(abuse, 1_000, (i) => ctx({ ip: address(i), now: NOW + i }));
    expect(results.flat()).toEqual([]);
  });

  it("serves a client that was challenged for as long as it keeps solving", async () => {
    const abuse = makeModule({ ...config, pow: { creditPerSolve: 50, issueCapacity: 10 } });
    await sendMany(abuse, 60, () => ctx());
    await abuse.mitigate(ctx(), decisionOf("challenge"));
    const proof = proofFor(abuse, IP, NOW);
    expect(await abuse.inspect(ctx({ pow: proof }))).toEqual([]);
    expect((await sendMany(abuse, 40, () => ctx())).flat()).toEqual([]);
  });
});

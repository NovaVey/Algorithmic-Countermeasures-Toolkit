import { createHash } from "node:crypto";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { PowService, leadingZeroBits, solveChallenge, type PowOptions } from "../src";
import { POW_KEY, counterBytes } from "./helpers";

const T = Date.parse("2026-01-01T00:00:00Z");
const BASE: PowOptions = { key: POW_KEY, difficultyBits: 8, ttlMs: 120_000, maxReplayEntries: 100, randomBytes: counterBytes() };
const service = (overrides: Partial<PowOptions> = {}): PowService => new PowService({ ...BASE, randomBytes: counterBytes(), ...overrides });

const sha = (text: string): Buffer => createHash("sha256").update(text).digest();

/** A nonce with at least `min` and fewer than `max` leading zero bits for this challenge. */
function nonceBetween(challenge: string, min: number, max: number): string {
  for (let i = 0; i < 5_000_000; i += 1) {
    const nonce = i.toString(36);
    const bits = leadingZeroBits(sha(`${challenge}:${nonce}`));
    if (bits >= min && bits < max) return nonce;
  }
  throw new Error("no such nonce");
}

describe("leadingZeroBits", () => {
  it("counts zero bits from the left", () => {
    expect(leadingZeroBits(Uint8Array.of(0xff))).toBe(0);
    expect(leadingZeroBits(Uint8Array.of(0x80))).toBe(0);
    expect(leadingZeroBits(Uint8Array.of(0x40))).toBe(1);
    expect(leadingZeroBits(Uint8Array.of(0x01))).toBe(7);
    expect(leadingZeroBits(Uint8Array.of(0x00, 0x20))).toBe(10);
    expect(leadingZeroBits(Uint8Array.of(0x00, 0x00))).toBe(16);
    expect(leadingZeroBits(new Uint8Array(0))).toBe(0);
  });
});

describe("PowService", () => {
  it("accepts a solved challenge from the subject it was issued to", () => {
    const pow = service();
    const { challenge } = pow.issue("ip:1.2.3.4", T);
    const nonce = solveChallenge(challenge);
    expect(nonce).toBeDefined();
    expect(pow.verify("ip:1.2.3.4", challenge, nonce, T + 1_000)).toEqual({ status: "ok" });
  });

  it("issues challenges that say when they expire and how hard they are", () => {
    const issued = service({ ttlMs: 60_000, difficultyBits: 12 }).issue("ip:1.2.3.4", T);
    expect(issued.expiresAt).toBe(T + 60_000);
    expect(issued.difficultyBits).toBe(12);
    expect(issued.challenge).toMatch(/^v1\.[0-9a-f]{8}\.\d+\.12\.[0-9a-f]{16}\.[0-9a-f]{32}$/);
  });

  it("gives every challenge its own salt", () => {
    const pow = service();
    const first = pow.issue("ip:1.2.3.4", T).challenge;
    expect(pow.issue("ip:1.2.3.4", T).challenge).not.toBe(first);
  });

  it("accepts a solution only once", () => {
    const pow = service();
    const { challenge } = pow.issue("ip:1.2.3.4", T);
    const nonce = solveChallenge(challenge);
    expect(pow.verify("ip:1.2.3.4", challenge, nonce, T).status).toBe("ok");
    expect(pow.verify("ip:1.2.3.4", challenge, nonce, T + 1).status).toBe("replayed");
    // A different nonce that also works is the same challenge solved twice, and is refused too.
    const another = nonceBetween(challenge, 8, 99);
    expect(pow.verify("ip:1.2.3.4", challenge, another, T + 2).status).toBe("replayed");
  });

  it("is bound to the subject it was issued for", () => {
    const pow = service();
    const { challenge } = pow.issue("ip:1.2.3.4", T);
    const nonce = solveChallenge(challenge);
    expect(pow.verify("ip:5.6.7.8", challenge, nonce, T)).toEqual({ status: "invalid", reason: "bad_mac" });
    expect(pow.verify("ip:1.2.3.4", challenge, nonce, T).status).toBe("ok");
  });

  it("does not tell subjects apart by where one subject's text ends and the next begins", () => {
    const pow = service();
    const { challenge } = pow.issue("ab", T);
    expect(pow.verify("a", challenge, solveChallenge(challenge), T).status).toBe("invalid");
  });

  it("is valid up to the moment it expires and stale after", () => {
    const pow = service({ ttlMs: 10_000 });
    const { challenge, expiresAt } = pow.issue("ip:1.2.3.4", T);
    const nonce = solveChallenge(challenge);
    expect(pow.verify("ip:1.2.3.4", challenge, nonce, expiresAt + 1)).toEqual({ status: "stale", reason: "expired" });
    expect(pow.verify("ip:1.2.3.4", challenge, nonce, expiresAt).status).toBe("ok");
  });

  describe("rejects a challenge that was changed", () => {
    const pow = service();
    const subject = "ip:1.2.3.4";
    const { challenge } = pow.issue(subject, T);
    const parts = challenge.split(".");
    const edits: Array<[string, (p: string[]) => string[]]> = [
      ["a later expiry", (p) => p.map((part, i) => (i === 2 ? String(Number(part) + 3_600_000) : part))],
      ["fewer bits of work", (p) => p.map((part, i) => (i === 3 ? "1" : part))],
      ["another salt", (p) => p.map((part, i) => (i === 4 ? "0".repeat(16) : part))],
      ["one flipped bit of the mac", (p) => p.map((part, i) => (i === 5 ? (part.startsWith("0") ? "1" : "0") + part.slice(1) : part))],
      ["a mac of zeros", (p) => p.map((part, i) => (i === 5 ? "0".repeat(32) : part))],
    ];
    for (const [name, edit] of edits) {
      it(name, () => {
        const forged = edit(parts).join(".");
        const verdict = service().verify(subject, forged, solveChallenge(forged), T);
        expect(verdict).toEqual({ status: "invalid", reason: "bad_mac" });
      });
    }
  });

  it("refuses work that is not enough", () => {
    const pow = service({ difficultyBits: 16 });
    const { challenge } = pow.issue("ip:1.2.3.4", T);
    const cheap = nonceBetween(challenge, 6, 16);
    expect(pow.verify("ip:1.2.3.4", challenge, cheap, T)).toEqual({ status: "invalid", reason: "insufficient_work" });
    // A failed attempt does not use the challenge up.
    expect(pow.verify("ip:1.2.3.4", challenge, solveChallenge(challenge), T).status).toBe("ok");
  });

  it("calls a challenge from another key stale, not forged: that is what a restart looks like", () => {
    const old = service({ key: Uint8Array.from({ length: 32 }, (_, i) => 255 - i) });
    const { challenge } = old.issue("ip:1.2.3.4", T);
    expect(service().verify("ip:1.2.3.4", challenge, solveChallenge(challenge), T)).toEqual({ status: "stale", reason: "superseded" });
  });

  it("calls a challenge issued at an easier difficulty stale once the difficulty has been raised", () => {
    const easy = service({ difficultyBits: 4 });
    const { challenge } = easy.issue("ip:1.2.3.4", T);
    expect(service({ difficultyBits: 12 }).verify("ip:1.2.3.4", challenge, solveChallenge(challenge), T)).toEqual({ status: "stale", reason: "superseded" });
  });

  describe("treats whatever the client sent as hostile", () => {
    const pow = service();
    const { challenge } = pow.issue("ip:1.2.3.4", T);
    const bad: Array<[string, unknown, unknown]> = [
      ["no challenge", undefined, "x"],
      ["a number for a challenge", 42, "x"],
      ["an object for a challenge", { challenge }, "x"],
      ["no nonce", challenge, undefined],
      ["a number for a nonce", challenge, 7],
      ["an empty nonce", challenge, ""],
      ["a nonce with a space", challenge, "a b"],
      ["a nonce with a colon", challenge, "a:b"],
      ["a very long nonce", challenge, "a".repeat(1_000_000)],
      ["an empty challenge", "", "x"],
      ["a very long challenge", "v1." + "a".repeat(1_000_000), "x"],
      ["a mac one byte short", challenge.slice(0, -2), "x"],
      ["a mac one byte long", `${challenge}00`, "x"],
      ["a mac that is not hex", `${challenge.slice(0, -32)}${"z".repeat(32)}`, "x"],
      ["an expiry that does not fit", challenge.replace(/\.\d+\./, ".99999999999999999."), "x"],
    ];
    for (const [name, c, n] of bad) {
      it(`refuses ${name}, without throwing`, () => {
        const verdict = pow.verify("ip:1.2.3.4", c, n, T);
        expect(verdict.status).toBe("invalid");
      });
    }

    it("never throws, for any strings at all", () => {
      fc.assert(
        fc.property(fc.string({ unit: "binary", maxLength: 200 }), fc.string({ unit: "binary", maxLength: 100 }), (c, n) => {
          expect(["invalid", "stale"]).toContain(pow.verify("ip:1.2.3.4", c, n, T).status);
        }),
        { numRuns: 500 },
      );
    });

    it("never throws for values that are not strings", () => {
      fc.assert(fc.property(fc.anything(), fc.anything(), (c, n) => typeof pow.verify("ip:1.2.3.4", c, n, T).status === "string"));
    });
  });

  describe("remembers the solutions it accepted, but only so many", () => {
    it("refuses to accept more once the memory is full of solutions that have not expired", () => {
      const pow = service({ maxReplayEntries: 3, ttlMs: 60_000 });
      const issue = (): { challenge: string; nonce: string } => {
        const { challenge } = pow.issue("ip:1.2.3.4", T);
        return { challenge, nonce: solveChallenge(challenge) ?? "" };
      };
      for (let i = 0; i < 3; i += 1) {
        const { challenge, nonce } = issue();
        expect(pow.verify("ip:1.2.3.4", challenge, nonce, T).status).toBe("ok");
      }
      expect(pow.replaySize).toBe(3);
      const fourth = issue();
      expect(pow.verify("ip:1.2.3.4", fourth.challenge, fourth.nonce, T)).toEqual({ status: "busy" });
      expect(pow.replaySize).toBe(3);
    });

    it("forgets a solution when the challenge it answered could no longer be used anyway, and so makes room", () => {
      const pow = service({ maxReplayEntries: 2, ttlMs: 10_000 });
      for (let i = 0; i < 2; i += 1) {
        const { challenge } = pow.issue("ip:1.2.3.4", T);
        expect(pow.verify("ip:1.2.3.4", challenge, solveChallenge(challenge), T).status).toBe("ok");
      }
      const later = T + 10_001;
      const { challenge } = pow.issue("ip:1.2.3.4", later);
      expect(pow.verify("ip:1.2.3.4", challenge, solveChallenge(challenge), later).status).toBe("ok");
      expect(pow.replaySize).toBe(1);
    });

    it("is never reduced to refusing a replay by running out of memory: a spent solution stays spent while it is remembered", () => {
      const pow = service({ maxReplayEntries: 2, ttlMs: 60_000 });
      const first = pow.issue("ip:1.2.3.4", T).challenge;
      const nonce = solveChallenge(first);
      expect(pow.verify("ip:1.2.3.4", first, nonce, T).status).toBe("ok");
      expect(pow.verify("ip:1.2.3.4", first, nonce, T + 1).status).toBe("replayed");
    });
  });

  it("refuses a key that is too short to be a key", () => {
    expect(() => service({ key: new Uint8Array(31) })).toThrow(RangeError);
  });
});

describe("solveChallenge", () => {
  it("finds a nonce that does enough work", () => {
    const { challenge } = service({ difficultyBits: 12 }).issue("ip:1.2.3.4", T);
    const nonce = solveChallenge(challenge);
    expect(nonce).toBeDefined();
    expect(leadingZeroBits(sha(`${challenge}:${nonce}`))).toBeGreaterThanOrEqual(12);
  });

  it("gives up after the attempts it was allowed", () => {
    const { challenge } = service({ difficultyBits: 32 }).issue("ip:1.2.3.4", T);
    expect(solveChallenge(challenge, { maxAttempts: 100 })).toBeUndefined();
  });

  it("will not work on something that is not a challenge", () => {
    expect(() => solveChallenge("hello")).toThrow(RangeError);
  });
});

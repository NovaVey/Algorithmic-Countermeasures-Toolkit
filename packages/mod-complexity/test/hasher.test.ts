import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { SeededHasher, collisionProfile } from "../src/hasher";
import { HASH_KEY, collidingKeys, javaHashCode } from "./helpers";

describe("SeededHasher", () => {
  it("is deterministic for one key and different across keys", () => {
    const a = new SeededHasher(HASH_KEY);
    const b = new SeededHasher(HASH_KEY.map((byte) => byte ^ 0xff));
    expect(a.hash32("hello")).toBe(a.hash32("hello"));
    expect(a.hash32("hello")).not.toBe(b.hash32("hello"));
    expect(a.hash32("hello")).not.toBe(a.hash32("hellp"));
  });

  it("returns an unsigned 32-bit hash and a bucket in range", () => {
    const hasher = new SeededHasher(HASH_KEY);
    fc.assert(
      fc.property(fc.string({ unit: "binary" }), fc.integer({ min: 1, max: 5_000 }), (text, buckets) => {
        const hash = hasher.hash32(text);
        expect(Number.isInteger(hash) && hash >= 0 && hash <= 0xffffffff).toBe(true);
        const bucket = hasher.bucket(text, buckets);
        expect(bucket).toBeGreaterThanOrEqual(0);
        expect(bucket).toBeLessThan(buckets);
      }),
    );
  });

  it("refuses a key too short to be secret, and a table with no buckets", () => {
    expect(() => new SeededHasher(new Uint8Array(15))).toThrow(RangeError);
    expect(() => new SeededHasher(new Uint8Array(16))).not.toThrow();
    expect(() => new SeededHasher(HASH_KEY).bucket("x", 0)).toThrow(RangeError);
    expect(() => new SeededHasher(HASH_KEY).bucket("x", 1.5)).toThrow(RangeError);
  });

  it("gives every process its own key", () => {
    expect(SeededHasher.random().hash32("hello")).not.toBe(SeededHasher.random().hash32("hello"));
  });

  it("copies its key, so changing the array later changes nothing", () => {
    const key = HASH_KEY.slice();
    const hasher = new SeededHasher(key);
    const before = hasher.hash32("x");
    key.fill(0);
    expect(hasher.hash32("x")).toBe(before);
  });

  describe("fingerprint", () => {
    it("is 16 hex characters, stable for one key, and tells inputs apart", () => {
      const hasher = new SeededHasher(HASH_KEY);
      expect(hasher.fingerprint("(a+)+$")).toMatch(/^[0-9a-f]{16}$/);
      expect(hasher.fingerprint("(a+)+$")).toBe(hasher.fingerprint("(a+)+$"));
      expect(hasher.fingerprint("(a+)+$")).not.toBe(hasher.fingerprint("(a+)+"));
    });

    it("cannot be checked against a guess without the key", () => {
      const guess = "hunter2";
      const theirs = new SeededHasher(Uint8Array.from({ length: 32 }, (_, i) => 255 - i));
      expect(new SeededHasher(HASH_KEY).fingerprint(guess)).not.toBe(theirs.fingerprint(guess));
    });
  });
});

describe("collisionProfile", () => {
  it("measures how keys fill buckets", () => {
    const profile = collisionProfile(["a", "b", "c", "d"], (key) => (key <= "b" ? 0 : 1), 2);
    expect(profile).toEqual({ keys: 4, buckets: 2, occupied: 2, maxLoad: 2 });
  });

  it("files negative hash codes into a valid bucket", () => {
    expect(collisionProfile(["x"], () => -1, 4)).toMatchObject({ occupied: 1, maxLoad: 1 });
  });

  it("is empty for no keys, and refuses a table with no buckets", () => {
    expect(collisionProfile([], () => 0, 8)).toEqual({ keys: 0, buckets: 8, occupied: 0, maxLoad: 0 });
    expect(() => collisionProfile(["x"], () => 0, 0)).toThrow(RangeError);
  });
});

describe("the colliding-key construction the attack tests rely on", () => {
  it("makes 2^k distinct keys that share one Java hash code", () => {
    const keys = collidingKeys(10);
    expect(keys).toHaveLength(1_024);
    expect(new Set(keys).size).toBe(1_024);
    expect(new Set(keys.map(javaHashCode)).size).toBe(1);
  });

  it("piles all of them into one bucket of a table keyed by the weak hash", () => {
    expect(collisionProfile(collidingKeys(10), javaHashCode, 1_024)).toMatchObject({ keys: 1_024, occupied: 1, maxLoad: 1_024 });
  });
});

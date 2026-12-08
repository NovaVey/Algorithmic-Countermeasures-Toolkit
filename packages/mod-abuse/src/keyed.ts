import { createHmac, randomBytes } from "node:crypto";

/**
 * A keyed hash, for the two jobs this module has for one: thresholds that vary
 * per subject in a way the subject cannot work out, and fingerprints that let a
 * log say "the same session again" without printing the session id.
 *
 * Both need the key to be secret and per process. HMAC-SHA256 is chosen for
 * being unquestionably a PRF, not for speed: it runs once when a subject is
 * first seen, not on every request.
 */
export class KeyedHash {
  private readonly key: Buffer;

  constructor(key: Uint8Array) {
    if (key.byteLength < 16) throw new RangeError("the hash key must be at least 16 bytes");
    this.key = Buffer.from(key);
  }

  static random(): KeyedHash {
    return new KeyedHash(randomBytes(32));
  }

  private digest(input: string): Buffer {
    return createHmac("sha256", this.key).update(input, "utf8").digest();
  }

  /** 16 hex characters. Stable for one key; meaningless without it. */
  fingerprint(input: string): string {
    return this.digest(input).toString("hex").slice(0, 16);
  }

  /** Uniform in [0, 1), and the same every time for the same input and key. */
  unit(input: string): number {
    return this.digest(input).readUInt32BE(0) / 2 ** 32;
  }
}

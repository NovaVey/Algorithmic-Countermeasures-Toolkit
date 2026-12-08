import { makeSignal, type CounterMeasureModule, type Decision, type Severity, type Signal, type SubjectType } from "@novavey/cm-contracts";
import { BurstDetector } from "./anomaly";
import { canTake, createBucket, deny, penalize, refill, retryAfterMs, take, type Bucket } from "./bucket";
import { MonotonicClock } from "./clock";
import { AbuseConfig, parseDurationMs, type AbuseConfigInput } from "./config";
import { normalizeIp } from "./ip";
import { KeyedHash } from "./keyed";
import { BoundedMap } from "./lru";
import { PowService, type Challenge } from "./pow";

type Key = "ip" | "session" | "principal";
/** The table keys of one request. An address is always present; the others only if the host supplied them. */
type Ids = Record<Key, string | undefined> & { ip: string };
type Emit = (kind: string, type: Key, severity: Severity, score: number, evidence: Record<string, unknown>) => void;

/** What the host tells the module about one request. */
export interface AbuseCtx {
  /** Milliseconds since the epoch, from the host's own clock. Never take it from the client. */
  now: number;
  /** The client address, as the host resolved it. Behind a proxy that means after the host's own trust rules, not a raw header. */
  ip: string;
  /**
   * Pass only identifiers the host has authenticated. Whoever can name another
   * client's session or principal can spend that client's allowance.
   */
  session?: string;
  principal?: string;
  /** A solved challenge, as the client sent it back. Anything may be here: it is checked, not trusted. */
  pow?: { challenge: unknown; nonce: unknown };
  /** What the request costs, in tokens. Defaults to 1. */
  cost?: number;
}

export interface AbuseModuleOptions {
  /** Signs challenges. At least 32 bytes. Random per process unless given; instances that should accept each other's challenges must share one. */
  powKey?: Uint8Array;
  /** Keys the per-subject jitter and the fingerprints in signals. At least 16 bytes. Random per process unless given. */
  hashKey?: Uint8Array;
  /** Salt source for challenges. Tests only. */
  randomBytes?: (size: number) => Uint8Array;
}

export interface AbuseStats {
  tracked: { buckets: Record<string, number>; baselines: number; credits: number; challenged: number; issueLimits: number; replay: number };
  evictions: number;
  denied: number;
  paidWithCredit: number;
  challengesIssued: number;
  challengesRefused: number;
  proofsAccepted: number;
  proofsRejected: number;
}

// How hard to push is how the score grows; the severity just says whether it has maxed out.
// Scores are chosen against the shipped policy (abuse weighs 0.8): the first denial lands in
// `any-throttle`, and only sustained pressure (a raw 1.0) reaches `abuse-persistent-challenge`.
const RATE_FLOOR = 0.7;
const BURST_FLOOR = 0.65;
const PROOF_REQUIRED_SCORE = 0.7;
const PROOF_FAILED_SCORE = 1;
const MAX_ID_LENGTH = 128;

function round1(value: number): number {
  return Math.round(value * 10) / 10;
}

/** Three significant figures: enough to read, and a refill rate of 0.05 stays 0.05. */
function sig3(value: number): number {
  return Number(value.toPrecision(3));
}

interface Credit {
  remaining: number;
  expiresAt: number;
}

interface Limit {
  key: Key;
  capacity: number;
  refillPerSec: number;
  table: BoundedMap<string, Bucket>;
}

/**
 * Detects clients that use more than their share, and gives the ones who need
 * more a way to pay for it.
 *
 * - Token buckets per address, session and principal. A request is refused if
 *   any applicable bucket is empty, and then none is charged.
 * - A per-subject burst detector: a rate far above the subject's own recent
 *   normal, even while it is below every bucket.
 * - Proof of work: an overloaded client can buy more requests by solving a
 *   challenge. Challenges are stateless (signed, bound to the address, expiring)
 *   and a solution can be used once.
 *
 * Detects only (`inspect`). The local actions (`mitigate`) change this module's
 * own memory and nothing else: a block drains and freezes the subject's
 * buckets so a blocked client does not return to a full burst, and a challenge
 * marks the address as owing a proof. Applying the decision to the request is the host's job.
 *
 * Every table is keyed by something a client chooses, so every table is
 * bounded. Time comes from the host and is never allowed to run backwards.
 */
export class AbuseModule implements CounterMeasureModule<AbuseCtx> {
  readonly name = "abuse";
  readonly version = "0.1.0";
  readonly config: AbuseConfig;
  private readonly clock = new MonotonicClock();
  private readonly hash: KeyedHash;
  private readonly pow: PowService;
  private readonly anomaly: BurstDetector;
  private readonly limits: Limit[];
  private readonly issueLimits: BoundedMap<string, Bucket>;
  private readonly credits: BoundedMap<string, Credit>;
  private readonly challenged: BoundedMap<string, number>;
  private readonly halfLifeMs: number;
  private denied = 0;
  private paidWithCredit = 0;
  private challengesIssued = 0;
  private challengesRefused = 0;
  private proofsAccepted = 0;
  private proofsRejected = 0;

  constructor(config: AbuseConfigInput = {}, options: AbuseModuleOptions = {}) {
    this.config = AbuseConfig.parse(config);
    const cfg = this.config;
    this.hash = options.hashKey ? new KeyedHash(options.hashKey) : KeyedHash.random();
    this.pow = new PowService({
      key: options.powKey ?? globalThis.crypto.getRandomValues(new Uint8Array(32)),
      difficultyBits: cfg.pow.difficultyBits,
      ttlMs: cfg.pow.ttlSeconds * 1000,
      maxReplayEntries: cfg.maxReplayEntries,
      ...(options.randomBytes ? { randomBytes: options.randomBytes } : {}),
    });
    const windowMs = parseDurationMs(cfg.anomaly.window);
    const slotMs = Math.max(1000, Math.floor(windowMs / 30));
    this.anomaly = new BurstDetector({
      slotMs,
      windowSlots: Math.max(2, Math.round(windowMs / slotMs)),
      zThreshold: cfg.anomaly.zThreshold,
      warmupSlots: cfg.anomaly.warmupSlots,
      minRequests: cfg.anomaly.minRequests,
      maxTracked: cfg.maxTrackedSubjects,
    });
    this.limits = cfg.buckets.map((spec) => ({ ...spec, table: new BoundedMap<string, Bucket>(cfg.maxTrackedSubjects) }));
    this.issueLimits = new BoundedMap(cfg.maxTrackedSubjects);
    this.credits = new BoundedMap(cfg.maxTrackedSubjects);
    this.challenged = new BoundedMap(cfg.maxTrackedSubjects);
    this.halfLifeMs = cfg.denialHalfLifeSeconds * 1000;
  }

  async inspect(ctx: AbuseCtx): Promise<Signal[]> {
    // Nothing here awaits, so no other request can run between this one reading the tables and writing them.
    const now = this.clock.tick(ctx.now);
    const ids = this.identify(ctx);
    const ip = ids.ip;
    const found: Signal[] = [];
    const emit: Emit = (kind, type, severity, score, evidence) => {
      found.push(makeSignal({ module: this.name, kind, subject: { type, id: this.shown(type, ids[type]) }, score, severity, evidence, ts: now }));
    };
    const needProof = (reason: string): void => emit("pow_required", "ip", "medium", PROOF_REQUIRED_SCORE, { reason });

    // 1. A proof sent with this request.
    let proved = false;
    let asked = false;
    if (ctx.pow) {
      const verdict = this.pow.verify(this.powSubject(ip), ctx.pow.challenge, ctx.pow.nonce, now);
      switch (verdict.status) {
        case "ok":
          proved = true;
          this.proofsAccepted += 1;
          this.grant(ip, now);
          break;
        case "stale":
          asked = true;
          needProof(verdict.reason);
          break;
        case "busy":
          asked = true;
          needProof("busy");
          break;
        case "replayed":
          // Resending a spent solution is what a retry looks like; it only matters to someone who owes a proof.
          if (this.owesProof(ip, now)) {
            asked = true;
            needProof("replayed");
          }
          break;
        case "invalid":
          this.proofsRejected += 1;
          emit("pow_failed", "ip", "high", PROOF_FAILED_SCORE, { reason: verdict.reason });
          break;
      }
    }

    // 2. The buckets: all or nothing.
    this.charge(ctx, ids, now, emit);

    // 3. Whoever was told to prove themselves, and has not, is asked again.
    if (!proved && !asked && this.owesProof(ip, now)) needProof("challenged");

    // 4. Rate relative to the subject's own past.
    const watched = ids[this.config.anomaly.key];
    if (watched !== undefined) {
      const burst = this.anomaly.observe(`${this.config.anomaly.key}:${watched}`, now);
      if (burst) {
        const threshold = this.config.anomaly.zThreshold;
        const score = Math.min(1, BURST_FLOOR + (0.35 * (burst.z - threshold)) / threshold);
        emit("burst_anomaly", this.config.anomaly.key, score >= 0.9 ? "high" : "medium", score, {
          method: this.config.anomaly.method,
          window: this.config.anomaly.window,
          z: round1(burst.z),
          threshold,
          count: burst.count,
          baseline: round1(burst.mean),
        });
      }
    }
    return found;
  }

  async mitigate(ctx: AbuseCtx, decision: Decision): Promise<void> {
    if (!decision.enforced) return;
    const now = this.clock.tick(ctx.now);
    const ids = this.identify(ctx);
    if (decision.action === "block") {
      // Hold the buckets empty for as long as the block lasts, so that it ends with the client earning tokens again from nothing.
      const ms = decision.ttlSeconds * 1000;
      for (const limit of this.limits) {
        const id = ids[limit.key];
        if (id === undefined) continue;
        const bucket = this.bucketFor(limit, id, now);
        refill(bucket, now, this.halfLifeMs);
        penalize(bucket, now, ms);
      }
      this.credits.delete(ids.ip);
      this.challenged.delete(ids.ip);
    } else if (decision.action === "challenge") {
      const seconds = decision.ttlSeconds > 0 ? decision.ttlSeconds : this.config.pow.ttlSeconds;
      this.challenged.set(ids.ip, now + seconds * 1000);
    }
  }

  /**
   * A challenge for the host to hand to this client, or undefined if the address
   * has asked for too many: the challenge endpoint is rate limited like any other.
   */
  issueChallenge(ctx: Pick<AbuseCtx, "now" | "ip">): Challenge | undefined {
    const now = this.clock.tick(ctx.now);
    const ip = this.ipKey(ctx.ip);
    const { issueCapacity, issueRefillPerSec } = this.config.pow;
    let bucket = this.issueLimits.get(ip);
    if (!bucket) {
      bucket = createBucket(issueCapacity, issueRefillPerSec, now);
      this.issueLimits.set(ip, bucket);
    }
    refill(bucket, now, this.halfLifeMs);
    if (!canTake(bucket, 1)) {
      this.challengesRefused += 1;
      return undefined;
    }
    take(bucket, 1);
    this.challengesIssued += 1;
    return this.pow.issue(this.powSubject(ip), now);
  }

  async health(): Promise<{ ok: boolean; detail?: string }> {
    const replay = this.pow.replaySize / this.config.maxReplayEntries;
    return {
      ok: replay < 0.9,
      detail: `replay set ${Math.round(replay * 100)}% full, ${this.tableEvictions()} evictions, ${this.denied} denied, ${this.paidWithCredit} paid with credit`,
    };
  }

  stats(): AbuseStats {
    return {
      tracked: {
        buckets: Object.fromEntries(this.limits.map((limit) => [limit.key, limit.table.size])),
        baselines: this.anomaly.tracked,
        credits: this.credits.size,
        challenged: this.challenged.size,
        issueLimits: this.issueLimits.size,
        replay: this.pow.replaySize,
      },
      evictions: this.tableEvictions(),
      denied: this.denied,
      paidWithCredit: this.paidWithCredit,
      challengesIssued: this.challengesIssued,
      challengesRefused: this.challengesRefused,
      proofsAccepted: this.proofsAccepted,
      proofsRejected: this.proofsRejected,
    };
  }

  /** Charge every applicable bucket, or none. A refused request that has credit uses a credit instead. */
  private charge(ctx: AbuseCtx, ids: Ids, now: number, emit: Emit): void {
    const cost = typeof ctx.cost === "number" && Number.isFinite(ctx.cost) && ctx.cost >= 0 ? ctx.cost : 1;
    const applicable: Array<{ limit: Limit; bucket: Bucket }> = [];
    for (const limit of this.limits) {
      const id = ids[limit.key];
      if (id === undefined) continue;
      const bucket = this.bucketFor(limit, id, now);
      refill(bucket, now, this.halfLifeMs);
      applicable.push({ limit, bucket });
    }
    const refused = applicable.filter(({ bucket }) => !canTake(bucket, cost));
    if (refused.length === 0) {
      for (const { bucket } of applicable) take(bucket, cost);
      return;
    }
    if (this.spend(ids.ip, cost, now)) {
      this.paidWithCredit += 1;
      return;
    }
    this.denied += 1;
    for (const { limit, bucket } of refused) {
      const load = deny(bucket);
      const score = Math.min(1, RATE_FLOOR + (0.3 * (load - 1)) / bucket.capacity);
      emit("rate_exceeded", limit.key, score >= 1 ? "high" : "medium", score, {
        bucket: limit.key,
        capacity: sig3(bucket.capacity),
        refillPerSec: sig3(bucket.refillPerSec),
        load: round1(load),
        retryAfterMs: retryAfterMs(bucket, cost, now),
      });
    }
  }

  private bucketFor(limit: Limit, id: string, now: number): Bucket {
    let bucket = limit.table.get(id);
    if (!bucket) {
      // Keyed rather than random, so a subject cannot get a fresh draw by being forgotten and returning.
      const jitter = this.config.jitter;
      const spread = (salt: string): number => (jitter === 0 ? 1 : 1 + jitter * (2 * this.hash.unit(`${salt}|${limit.key}|${id}`) - 1));
      bucket = createBucket(limit.capacity * spread("capacity"), limit.refillPerSec * spread("refill"), now);
      limit.table.set(id, bucket);
    }
    return bucket;
  }

  /** The table keys for a request, and the one every proof and challenge is bound to. */
  private identify(ctx: AbuseCtx): Ids {
    return { ip: this.ipKey(ctx.ip), session: this.idOf(ctx.session), principal: this.idOf(ctx.principal) };
  }

  private ipKey(ip: unknown): string {
    if (typeof ip !== "string" || ip.length === 0) throw new TypeError("abuse: ctx.ip must be a non-empty string");
    return this.idOf(normalizeIp(ip.length > 256 ? ip.slice(0, 256) : ip)) ?? "unknown";
  }

  private idOf(value: unknown): string | undefined {
    if (typeof value !== "string" || value.length === 0) return undefined;
    return value.length > MAX_ID_LENGTH ? `h:${this.hash.fingerprint(value)}` : value;
  }

  /** Session ids are credentials: signals carry a fingerprint, never the id. */
  private shown(type: SubjectType, id: string | undefined): string {
    if (id === undefined) return "unknown";
    return type === "session" ? `sid:${this.hash.fingerprint(id)}` : id;
  }

  private powSubject(ip: string): string {
    return `ip:${ip}`;
  }

  private owesProof(ip: string, now: number): boolean {
    const until = this.challenged.get(ip);
    if (until === undefined) return false;
    if (until < now) {
      this.challenged.delete(ip);
      return false;
    }
    return true;
  }

  /** A solved challenge buys credit, up to a cap, and settles any debt of proof. */
  private grant(ip: string, now: number): void {
    const { creditPerSolve, maxCredit, creditTtlSeconds } = this.config.pow;
    const held = this.credits.get(ip);
    const remaining = held && held.expiresAt >= now ? held.remaining : 0;
    this.credits.set(ip, { remaining: Math.min(maxCredit, remaining + creditPerSolve), expiresAt: now + creditTtlSeconds * 1000 });
    this.challenged.delete(ip);
  }

  private spend(ip: string, cost: number, now: number): boolean {
    const held = this.credits.get(ip);
    if (!held) return false;
    if (held.expiresAt < now) {
      this.credits.delete(ip);
      return false;
    }
    const price = Math.min(cost, this.config.pow.maxCredit);
    if (held.remaining < price) return false;
    held.remaining -= price;
    return true;
  }

  private tableEvictions(): number {
    return this.limits.reduce((sum, limit) => sum + limit.table.evictions, 0) + this.anomaly.evictions + this.credits.evictions + this.challenged.evictions + this.issueLimits.evictions;
  }
}

export function createAbuseModule(config: AbuseConfigInput = {}, options: AbuseModuleOptions = {}): AbuseModule {
  return new AbuseModule(config, options);
}

import { createHash, randomUUID } from "node:crypto";
import { appendFile, mkdir, readFile } from "node:fs/promises";
import { dirname } from "node:path";
import { AuditEvent, GENESIS_HASH, type Decision, type Mode, type Signal } from "@novavey/cm-contracts";
import { canonicalJson } from "./canonical";
import { redactSignal } from "./redact";

export interface AuditInput {
  decision: Decision;
  signals: readonly Signal[];
  policyVersion: string;
  mode: Mode;
}

export interface AuditSink {
  append(input: AuditInput): Promise<AuditEvent>;
}

type EventBody = Omit<AuditEvent, "hash">;
const EventBody = AuditEvent.omit({ hash: true });

/** SHA-256 over the canonical JSON of everything except `hash` (so including `prevHash`). */
export function hashEvent(body: EventBody): string {
  return createHash("sha256").update(canonicalJson(body)).digest("hex");
}

/**
 * Builds the next event in a chain. `build` does not move the head: call
 * `commit` once the event is safely stored, so a failed write can't fork the chain.
 */
export class HashChain {
  private head: string;
  private readonly newId: () => string;

  constructor(head: string = GENESIS_HASH, newId: () => string = randomUUID) {
    this.head = head;
    this.newId = newId;
  }

  get headHash(): string {
    return this.head;
  }

  build(input: AuditInput): AuditEvent {
    const body = EventBody.parse({
      id: this.newId(),
      decisionId: input.decision.id,
      decision: input.decision,
      // Redacted here as well as in the registry: the log boundary must not rely on callers.
      signals: input.signals.map((signal) => redactSignal(signal)),
      policyVersion: input.policyVersion,
      mode: input.mode,
      prevHash: this.head,
    });
    return { ...body, hash: hashEvent(body) };
  }

  commit(event: AuditEvent): void {
    this.head = event.hash;
  }
}

export type ChainVerification =
  | { ok: true; count: number; headHash: string }
  | { ok: false; index: number; reason: string };

/**
 * Check that every event is well-formed, links to its predecessor and still
 * hashes to its recorded hash. Reports the first bad index.
 *
 * Detects edits, removals from the middle, reordering and insertions. Cannot
 * detect truncation of the tail, or a rewrite of the whole chain by someone
 * who can recompute every hash: anchor `headHash` somewhere they can't write.
 */
export function verifyChain(events: readonly unknown[], startHash: string = GENESIS_HASH): ChainVerification {
  let prev = startHash;
  for (const [index, raw] of events.entries()) {
    const parsed = AuditEvent.safeParse(raw);
    if (!parsed.success) {
      return { ok: false, index, reason: `malformed event: ${parsed.error.issues[0]?.message ?? "invalid"}` };
    }
    const event = parsed.data;
    if (event.prevHash !== prev) return { ok: false, index, reason: "prevHash does not match the previous event" };
    if (event.decisionId !== event.decision.id) return { ok: false, index, reason: "decisionId does not match the embedded decision" };
    const { hash, ...body } = event;
    if (hashEvent(body) !== hash) return { ok: false, index, reason: "hash does not match the event contents" };
    prev = hash;
  }
  return { ok: true, count: events.length, headHash: prev };
}

export class MemoryAuditSink implements AuditSink {
  readonly events: AuditEvent[] = [];
  private readonly chain: HashChain;

  constructor(newId?: () => string) {
    this.chain = new HashChain(GENESIS_HASH, newId);
  }

  get headHash(): string {
    return this.chain.headHash;
  }

  async append(input: AuditInput): Promise<AuditEvent> {
    const event = this.chain.build(input);
    this.events.push(event);
    this.chain.commit(event);
    return event;
  }
}

export class AuditLogCorruptError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuditLogCorruptError";
  }
}

function parseLines(text: string, path: string): unknown[] {
  const events: unknown[] = [];
  const lines = text.split("\n");
  for (const [i, line] of lines.entries()) {
    if (line.trim() === "") continue;
    try {
      events.push(JSON.parse(line));
    } catch {
      throw new AuditLogCorruptError(`${path}: line ${i + 1} is not valid JSON`);
    }
  }
  return events;
}

export async function readAuditFile(path: string): Promise<unknown[]> {
  return parseLines(await readFile(path, "utf8"), path);
}

/** Read a JSONL audit log and verify its chain end to end. */
export async function verifyAuditFile(path: string): Promise<ChainVerification> {
  try {
    return verifyChain(await readAuditFile(path));
  } catch (error) {
    if (error instanceof AuditLogCorruptError) return { ok: false, index: -1, reason: error.message };
    throw error;
  }
}

/**
 * Append-only JSONL audit log. Appends are serialised, and the chain head only
 * advances after the write succeeds.
 *
 * `open` resumes an existing log from its last event. It reads the whole file
 * (fine for v0.1; rotate logs or checkpoint the head if they get large) and
 * refuses to continue a log whose last line is unreadable, because silently
 * starting a new chain would hide a truncated or tampered log.
 */
export class FileAuditSink implements AuditSink {
  private tail: Promise<unknown> = Promise.resolve();

  private constructor(
    private readonly path: string,
    private readonly chain: HashChain,
  ) {}

  static async open(path: string, newId?: () => string): Promise<FileAuditSink> {
    await mkdir(dirname(path), { recursive: true });
    let head = GENESIS_HASH;
    let existing: string | undefined;
    try {
      existing = await readFile(path, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    if (existing !== undefined) {
      if (existing.length > 0 && !existing.endsWith("\n")) {
        throw new AuditLogCorruptError(`${path}: last line is incomplete (missing newline)`);
      }
      const events = parseLines(existing, path);
      const last = events[events.length - 1];
      if (last !== undefined) {
        const parsed = AuditEvent.safeParse(last);
        if (!parsed.success) throw new AuditLogCorruptError(`${path}: last event is malformed`);
        const { hash, ...body } = parsed.data;
        if (hashEvent(body) !== hash) throw new AuditLogCorruptError(`${path}: last event fails its hash check`);
        head = hash;
      }
    }
    return new FileAuditSink(path, new HashChain(head, newId));
  }

  get headHash(): string {
    return this.chain.headHash;
  }

  append(input: AuditInput): Promise<AuditEvent> {
    const run = this.tail.then(async () => {
      const event = this.chain.build(input);
      await appendFile(this.path, `${JSON.stringify(event)}\n`, "utf8");
      this.chain.commit(event);
      return event;
    });
    this.tail = run.catch(() => {});
    return run;
  }
}

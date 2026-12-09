/**
 * The victim application, reduced to what matters for module-level attacks:
 * given a request body, what work will the app do that a countermeasure should
 * vet first? The range hands that description to every module through the
 * request, the way a real host would hand its pending regex jobs to a sandbox.
 */

export interface RegexJob {
  pattern: string;
  flags: string;
  input: string;
}

export interface Work {
  regexes: RegexJob[];
  /**
   * Set for `/tool-call`, and only there: the call an agent runtime reports, exactly as sent. It may be
   * anything, including nothing (`body` is undefined when the wire text was not JSON). The agent module
   * checks it; nothing in the range does.
   */
  toolCall?: { body: unknown };
}

export type EndpointModel = (body: unknown) => Work;

/** Largest `payload_len` the model will materialise, so a scenario can't allocate without bound. */
export const MAX_PAYLOAD_LEN = 100_000;

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
}

function own(record: Record<string, unknown> | undefined, key: string): unknown {
  return record !== undefined && Object.hasOwn(record, key) ? record[key] : undefined;
}

/**
 * `POST /search` compiles the caller's `q` as a regular expression and tests it
 * against a stored document: `payload_len` letters "a" followed by "!". With
 * `(a+)+$` that document is the classic catastrophic-backtracking input.
 */
const search: EndpointModel = (body) => {
  const record = asRecord(body);
  const q = own(record, "q");
  if (typeof q !== "string") return { regexes: [] };
  const requested = own(record, "payload_len");
  const length = typeof requested === "number" && Number.isInteger(requested) && requested >= 0 ? Math.min(requested, MAX_PAYLOAD_LEN) : 0;
  return { regexes: [{ pattern: q, flags: "", input: `${"a".repeat(length)}!` }] };
};

/** `POST /ingest` stores a JSON document. It runs no regular expressions: its risk is the body itself. */
const ingest: EndpointModel = () => ({ regexes: [] });

/**
 * `POST /tool-call`: an agent runtime asks to run a tool. It runs no regular expressions and its body is small:
 * its risk is what the agent has read and what the tool can do, which only the agent module looks at.
 */
const toolCall: EndpointModel = (body) => ({ regexes: [], toolCall: { body } });

export const ENDPOINTS: Readonly<Record<string, EndpointModel>> = Object.freeze({
  "/search": search,
  "/ingest": ingest,
  "/tool-call": toolCall,
});

export const ENDPOINT_PATHS: readonly string[] = Object.freeze(Object.keys(ENDPOINTS).sort());

export function isKnownEndpoint(path: string): boolean {
  return Object.hasOwn(ENDPOINTS, path);
}

export function workFor(path: string, body: unknown): Work {
  const model = Object.hasOwn(ENDPOINTS, path) ? ENDPOINTS[path] : undefined;
  if (!model) throw new Error(`unknown endpoint "${path}" (known: ${ENDPOINT_PATHS.join(", ")})`);
  return model(body);
}

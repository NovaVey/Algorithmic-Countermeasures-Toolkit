export interface JsonLimits {
  maxDepth: number;
  maxArrayLength: number;
  maxObjectKeys: number;
}

export type JsonViolation =
  /** `depth` is the level that broke the limit (so `limit + 1`), not how deep the document really goes. */
  | { kind: "depth"; depth: number; offset: number }
  /** `length` is the count at the moment the limit broke: scanning stops there. */
  | { kind: "array_length"; length: number; offset: number }
  | { kind: "object_members"; length: number; offset: number };

export interface JsonScan {
  violation: JsonViolation | undefined;
  /** Characters examined. A hostile document is abandoned at the first violation, so this stays small. */
  scanned: number;
}

const QUOTE = 0x22;
const BACKSLASH = 0x5c;
const COMMA = 0x2c;
const OPEN_ARRAY = 0x5b;
const CLOSE_ARRAY = 0x5d;
const OPEN_OBJECT = 0x7b;
const CLOSE_OBJECT = 0x7d;

/**
 * Check a document's shape against depth and size limits without parsing it.
 *
 * A single pass over the characters with a stack that never grows past
 * `maxDepth`: no recursion (so no stack overflow on a million `[`), no
 * allocation per element (so no memory blow-up on a billion), and a return at
 * the first violation (so the cost of rejecting a hostile document is bounded
 * by the limits, not by its size).
 *
 * It is a lexer, not a validator. Malformed input is not an error here: the
 * parser downstream will say so. Brackets inside strings do not count.
 */
export function scanJson(text: string, limits: JsonLimits): JsonScan {
  const isArray: boolean[] = []; // one entry per open container
  const commas: number[] = []; // commas seen directly inside each, so elements = commas + 1
  let inString = false;
  const length = text.length;

  for (let i = 0; i < length; i += 1) {
    const c = text.charCodeAt(i);
    if (inString) {
      if (c === BACKSLASH) i += 1; // skip the escaped character, which may be a quote
      else if (c === QUOTE) inString = false;
      continue;
    }
    switch (c) {
      case QUOTE:
        inString = true;
        break;
      case OPEN_ARRAY:
      case OPEN_OBJECT:
        if (isArray.length >= limits.maxDepth) {
          return { violation: { kind: "depth", depth: isArray.length + 1, offset: i }, scanned: i + 1 };
        }
        isArray.push(c === OPEN_ARRAY);
        commas.push(0);
        break;
      case CLOSE_ARRAY:
      case CLOSE_OBJECT:
        if (isArray.length > 0) {
          isArray.pop();
          commas.pop();
        }
        break;
      case COMMA: {
        const top = commas.length - 1;
        if (top < 0) break; // a comma outside any container
        const seen = (commas[top] ?? 0) + 1;
        commas[top] = seen;
        const array = isArray[top] === true;
        // `seen` commas mean at least `seen + 1` elements, so reaching the limit in commas is one over in elements.
        if (seen >= (array ? limits.maxArrayLength : limits.maxObjectKeys)) {
          return { violation: { kind: array ? "array_length" : "object_members", length: seen + 1, offset: i }, scanned: i + 1 };
        }
        break;
      }
      default:
        break;
    }
  }
  return { violation: undefined, scanned: length };
}

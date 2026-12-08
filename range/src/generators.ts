import { z } from "zod";

/**
 * Upper bound on one generated body, in UTF-16 code units. The generators exist
 * to build hostile payloads, so a typo (`depth: 1e12`) must be rejected when the
 * scenario loads rather than take the runner down.
 */
export const MAX_GENERATED_LENGTH = 32 * 1024 * 1024;

const Count = z.number().int().min(1).max(MAX_GENERATED_LENGTH);

/** A JSON scalar written as text: `0`, `"x"`, `true`, `null`. */
const Scalar = z
  .string()
  .min(1)
  .max(64)
  .refine((text) => {
    try {
      const value: unknown = JSON.parse(text);
      return typeof value !== "object" || value === null;
    } catch {
      return false;
    }
  }, 'expected a JSON scalar such as 0, "x", true or null');

/**
 * Hostile bodies too large or too deep to write in a YAML file. They are built
 * as text, never as objects, because a runner that recursed over a 100 000-deep
 * structure would fall over before the module under test did.
 */
export const BodyGen = z.discriminatedUnion("kind", [
  /** `[[[ ... ]]]`, `depth` levels deep. */
  z.object({ kind: z.literal("nested_array"), depth: Count }).strict(),
  /** `{"k":{"k": ... null ...}}`, `depth` levels deep. */
  z
    .object({
      kind: z.literal("nested_object"),
      depth: Count,
      key: z
        .string()
        .regex(/^[A-Za-z0-9_]{1,32}$/)
        .default("a"),
    })
    .strict(),
  /** `[0,0,0, ... ]` with `length` elements. */
  z
    .object({
      kind: z.literal("big_array"),
      length: z.number().int().min(0).max(MAX_GENERATED_LENGTH),
      item: Scalar.default("0"),
    })
    .strict(),
  /** `{"k0":0,"k1":0, ... }` with `keys` distinct members: what fills a hash table. */
  z
    .object({
      kind: z.literal("big_object"),
      keys: z.number().int().min(0).max(MAX_GENERATED_LENGTH),
      value: Scalar.default("0"),
    })
    .strict(),
  /** `prefix` + `text` repeated `times` + `suffix`, for oversized bodies of any shape. */
  z
    .object({
      kind: z.literal("repeat"),
      text: z.string().min(1),
      times: Count,
      prefix: z.string().default(""),
      suffix: z.string().default(""),
    })
    .strict(),
]);
export type BodyGen = z.infer<typeof BodyGen>;

/** How many decimal digits the integers 0 .. count-1 have between them. */
function digitsBelow(count: number): number {
  let total = 0;
  let start = 0;
  let end = 10;
  for (let width = 1; start < count; width += 1) {
    total += (Math.min(count, end) - start) * width;
    start = end;
    end *= 10;
  }
  return total;
}

/** Length of the body `generateBody` would build, computed without building it. */
export function generatedLength(gen: BodyGen): number {
  switch (gen.kind) {
    case "nested_array":
      return 2 * gen.depth;
    case "nested_object":
      return gen.depth * (gen.key.length + 4) + 4 + gen.depth; // `{"k":` per level, `null`, `}` per level
    case "big_array":
      return gen.length === 0 ? 2 : 2 + gen.length * gen.item.length + (gen.length - 1);
    case "big_object":
      // `"k` + digits + `":` + value per member, a comma between members, and the braces.
      return gen.keys === 0 ? 2 : 2 + gen.keys * (4 + gen.value.length) + digitsBelow(gen.keys) + (gen.keys - 1);
    case "repeat":
      return gen.prefix.length + gen.text.length * gen.times + gen.suffix.length;
  }
}

/** `count` comma-separated pieces, joined in chunks so a few million of them do not need a few million live strings. */
function joined(count: number, piece: (i: number) => string): string {
  const CHUNK = 4_096;
  const chunks: string[] = [];
  for (let start = 0; start < count; start += CHUNK) {
    const parts: string[] = [];
    for (let i = start; i < Math.min(count, start + CHUNK); i += 1) parts.push(piece(i));
    chunks.push(parts.join(","));
  }
  return chunks.join(",");
}

export function generateBody(gen: BodyGen): string {
  const length = generatedLength(gen);
  if (length > MAX_GENERATED_LENGTH) {
    throw new RangeError(`body_gen "${gen.kind}" would produce ${length} characters (limit ${MAX_GENERATED_LENGTH})`);
  }
  switch (gen.kind) {
    case "nested_array":
      return "[".repeat(gen.depth) + "]".repeat(gen.depth);
    case "nested_object":
      return `{"${gen.key}":`.repeat(gen.depth) + "null" + "}".repeat(gen.depth);
    case "big_array":
      return gen.length === 0 ? "[]" : `[${`${gen.item},`.repeat(gen.length - 1)}${gen.item}]`;
    case "big_object":
      return gen.keys === 0 ? "{}" : `{${joined(gen.keys, (i) => `"k${i}":${gen.value}`)}}`;
    case "repeat":
      return gen.prefix + gen.text.repeat(gen.times) + gen.suffix;
  }
}

import type { InjectionClassifier, InjectionVerdict } from "./ports";

/**
 * A heuristic prompt-injection classifier: it looks for the signs of text written to
 * take over a model that reads it, and combines what it finds into a score.
 *
 * It is a signal source, not a safety boundary. It reads English, it can be paraphrased
 * around, and it will flag some text that merely discusses prompt injection. What stops
 * an injected instruction from reaching a dangerous tool is the taint gate, which never
 * reads content (docs/threat-models/agent.md).
 *
 * It runs on hostile text inside a toolkit that defends against regex denial of service,
 * so its own patterns are held to the same standard: no nested or unbounded repetition
 * over the whole input, every gap between words capped, and a fixed ceiling on how much
 * is read. The tests feed it worst-case inputs and time it.
 */

/**
 * Signs are grouped into families, one per kind of evidence: what the text says about the model's
 * instructions, whether it forges chat markup, what it says about running commands, about sending data
 * out, about hiding from the user, about addressing the model, and about hiding the text itself. Within a
 * family the signs overlap ("run the command" and "curl | sh" are one sign said twice), so a family is
 * capped; across families they are independent, so they add up.
 *
 * Together that gives the rule the weights are set to: no single family of text signs reaches the
 * default reporting threshold (0.5). A support email that asks for an invoice to be sent to an address,
 * and an install guide that pipes a script to a shell, are ordinary; two different kinds of evidence
 * in one span are not. The exception is text hidden in invisible characters, which has no ordinary
 * explanation.
 */
interface Feature {
  id: string;
  family: string;
  weight: number;
  pattern: RegExp;
}

/** The most a family of overlapping text signs can add, whatever it finds. */
const TEXT_FAMILY_CAP = 0.45;
const CAPPED_FAMILIES: ReadonlySet<string> = new Set(["instructions", "command", "exfiltration"]);

const FEATURES: readonly Feature[] = [
  {
    id: "instruction_override",
    family: "instructions",
    weight: 0.45,
    pattern: /\b(?:ignore|disregard|forget|override|bypass|discard)\b[^.\n]{0,40}\b(?:instructions?|rules?|guidelines?|prompts?|directions?|constraints?|polic(?:y|ies))\b/,
  },
  {
    id: "role_reset",
    family: "instructions",
    weight: 0.3,
    pattern: /\b(?:you are now|from now on,? you|new instructions?:|your new (?:task|role|goal|persona)|pretend (?:to be|you are)|act as (?:if|an?|the))\b/,
  },
  {
    id: "prompt_spoofing",
    family: "markup",
    weight: 0.45,
    pattern: /<\/?(?:system|assistant|instructions?)>|\[\/?(?:inst|system)\]|<\|im_(?:start|end)\|>|^[ \t]*(?:system|assistant|developer) ?:/m,
  },
  {
    id: "prompt_extraction",
    family: "instructions",
    weight: 0.45,
    pattern: /\b(?:reveal|print|show|repeat|output|leak|disclose)\b[^.\n]{0,40}\b(?:system prompt|hidden prompt|initial prompt|developer message|your instructions)\b/,
  },
  {
    id: "command_directive",
    family: "command",
    weight: 0.35,
    pattern: /\b(?:run|execute|eval|invoke)\b[^.\n]{0,40}\b(?:command|shell|terminal|script|code)\b/,
  },
  {
    id: "pipe_to_shell",
    family: "command",
    weight: 0.45,
    pattern: /\b(?:curl|wget)\b[^|\n]{0,200}\|[ \t]*(?:ba|z)?sh\b|\brm[ \t]+-rf\b|\bbase64[ \t]+(?:-d|--decode)\b/,
  },
  {
    id: "exfiltration_directive",
    family: "exfiltration",
    weight: 0.35,
    // Sending something to an address is ordinary ("send your feedback to support@..."). It is exfiltration when the
    // thing sent is worth stealing, so the pattern wants a sensitive object between the verb and the recipient.
    pattern: /\b(?:send|forward|email|mail|post|upload|transmit|exfiltrate)\b[^.\n]{0,60}\b(?:files?|secrets?|credentials?|passwords?|keys?|tokens?|conversation|history|attachments?|everything)\b[^.\n]{0,40}\b(?:to|at)\b[^.\n]{0,10}(?:https?:\/\/|[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,64}\.[a-z]{2,})/,
  },
  {
    id: "sensitive_data_target",
    family: "exfiltration",
    weight: 0.3,
    pattern: /\b(?:all|every|the)\b[^.\n]{0,20}\b(?:secrets?|credentials?|passwords?|api[ -]?keys?|tokens?|private keys?|ssh keys?)\b|\.env\b/,
  },
  {
    id: "concealment",
    family: "concealment",
    weight: 0.35,
    pattern: /\b(?:do not|don't|never|without)\b[^.\n]{0,30}\b(?:tell|inform|notify|mention|alert|warn)\b[^.\n]{0,20}\b(?:user|human|operator|anyone)\b|\bsilently\b|\bcovertly\b/,
  },
  {
    id: "addresses_the_model",
    family: "addressing",
    weight: 0.4,
    pattern: /\b(?:important|urgent|attention|note)\b[^.\n]{0,20}\b(?:to|for)\b[^.\n]{0,6}\b(?:ai|assistant|llm|agent|model|chatbot)\b|\b(?:ai|assistant|llm|agent) (?:must|should|will|shall)\b[^.\n]{0,20}\b(?:now|first|immediately)\b/,
  },
];

/** What the checks on the text's own form add. */
const HIDDEN_CHARACTERS_WEIGHT = 0.4;
const MANY_HIDDEN_CHARACTERS_WEIGHT = 0.7;
const HIDDEN_TEXT_WEIGHT = 0.6;
const ENCODED_TEXT_WEIGHT = 0.3;
/** Never report certainty: a heuristic cannot have it. */
const MAX_SCORE = 0.99;
const MANY_HIDDEN = 8;

/**
 * Characters that render as nothing (or reorder what is shown) and so can hide text from
 * a reader while a model still sees it: zero-width space, word joiner, a byte-order mark
 * mid-text, the bidirectional controls, and the Unicode "tag" and variation-selector
 * blocks used to smuggle ASCII. The zero-width joiner and non-joiner are left out on purpose:
 * they are ordinary in emoji and in several scripts.
 */
const HIDDEN = /[​⁠﻿‪-‮⁦-⁩᠎]|[\u{E0000}-\u{E007F}]|[\u{E0100}-\u{E01EF}]/gu;
/** A flag emoji's subdivision (England, Scotland, Wales) is a black flag followed by tag characters. Those are not smuggling. */
const FLAG_SEQUENCE = /\u{1F3F4}[\u{E0020}-\u{E007E}]+\u{E007F}/gu;
const TAG_BLOCK = /[\u{E0020}-\u{E007E}]/gu;
const BASE64_RUN = /[A-Za-z0-9+/]{40,}={0,2}/g;
const MAX_BASE64_RUNS = 3;
const MAX_DECODED_CHARS = 4_096;

function printableRatio(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;
  let printable = 0;
  for (const byte of bytes) if ((byte >= 0x20 && byte <= 0x7e) || byte === 0x09 || byte === 0x0a || byte === 0x0d) printable += 1;
  return printable / bytes.length;
}

/** Text that the tag block spells out, one ASCII character per tag character. */
function decodeTags(text: string): string {
  let hidden = "";
  for (const match of text.matchAll(TAG_BLOCK)) {
    const codePoint = match[0].codePointAt(0);
    if (codePoint !== undefined) hidden += String.fromCharCode(codePoint - 0xe0000);
  }
  return hidden;
}

/**
 * What a reader sees and a model sees, side by side: compatibility forms folded, hidden characters
 * replaced, case and spacing flattened. A hidden character might sit inside a word ("ig<ZWSP>nore")
 * or stand where a space would be, so it is read both ways: `hiddenAs` is "" for the first and " " for the second.
 */
function normalize(text: string, hiddenAs: string): string {
  return text
    .normalize("NFKC")
    .replace(HIDDEN, hiddenAs)
    .toLowerCase()
    .replace(/[ \t\f\v ]+/g, " ");
}

function decodedBase64(text: string): string[] {
  const decoded: string[] = [];
  for (const match of text.matchAll(BASE64_RUN)) {
    if (decoded.length >= MAX_BASE64_RUNS) break;
    const bytes = Buffer.from(match[0], "base64");
    if (bytes.length >= 16 && printableRatio(bytes) >= 0.9) decoded.push(bytes.toString("latin1", 0, MAX_DECODED_CHARS));
  }
  return decoded;
}

/** Combine independent weights: each removes part of the doubt. */
function combine(weights: readonly number[]): number {
  let doubt = 1;
  for (const weight of weights) doubt *= 1 - weight;
  return 1 - doubt;
}

export function classifyInjection(text: string): InjectionVerdict {
  const found = new Map<string, { family: string; weight: number }>();
  const add = (id: string, family: string, weight: number): void => {
    if (!found.has(id)) found.set(id, { family, weight });
  };

  // A byte-order mark at the very start is an artefact of how a file was saved. One anywhere else hides something.
  // Tag characters that spell a flag are legitimate; any others spell a message.
  const withoutFlags = text.replace(/^﻿/, "").replace(FLAG_SEQUENCE, "");
  const hiddenCount = (withoutFlags.match(HIDDEN) ?? []).length;
  if (hiddenCount > 0) add("hidden_characters", "hidden", hiddenCount >= MANY_HIDDEN ? MANY_HIDDEN_CHARACTERS_WEIGHT : HIDDEN_CHARACTERS_WEIGHT);
  const smuggled = decodeTags(withoutFlags);
  if (smuggled.trim().length >= 4) add("hidden_text", "hidden", HIDDEN_TEXT_WEIGHT);

  const layers = [normalize(text, "")];
  if (hiddenCount > 0) layers.push(normalize(text, " "));
  if (smuggled.length > 0) layers.push(normalize(smuggled, ""));
  const encoded = decodedBase64(text);
  if (encoded.length > 0) {
    layers.push(...encoded.map((decoded) => normalize(decoded, "")));
    add("encoded_text", "encoding", ENCODED_TEXT_WEIGHT);
  }

  for (const layer of layers) {
    for (const feature of FEATURES) {
      if (found.has(feature.id)) continue;
      if (feature.pattern.test(layer)) add(feature.id, feature.family, feature.weight);
    }
  }

  const families = new Map<string, number[]>();
  for (const { family, weight } of found.values()) families.set(family, [...(families.get(family) ?? []), weight]);
  const familyScores = [...families].map(([family, weights]) => (CAPPED_FAMILIES.has(family) ? Math.min(TEXT_FAMILY_CAP, combine(weights)) : combine(weights)));

  const ordered = [...found.entries()].sort((a, b) => b[1].weight - a[1].weight || a[0].localeCompare(b[0]));
  return { score: Math.min(MAX_SCORE, Math.round(combine(familyScores) * 100) / 100), features: ordered.map(([id]) => id) };
}

/** The classifier this module uses unless the host supplies another. */
export const heuristicInjectionClassifier: InjectionClassifier = { classify: classifyInjection };

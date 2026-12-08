# Threat model: algorithmic complexity and resource exhaustion

Module: `packages/mod-complexity` (`@novavey/cm-mod-complexity`). Status: detector, mitigation and attack tests complete; exercised end to end by the range.

## What it protects

The availability of the host application (CPU, memory, the event loop) and of the analysis pipeline itself. The attacks in scope have one shape: **a request that costs the server far more to handle than it costs the attacker to send.** A 20-byte regex, a 200 KB nested array, a 2-byte body with a 50 MB `Content-Length`.

## Attacker model

- Remote, with no more privilege than an ordinary client. Controls the body, the `Content-Length` header, and any value the application turns into work (a search string compiled as a regex, for example).
- Can send many requests, possibly from many addresses. Limiting how often someone may ask is `mod-abuse`'s job; this module bounds what a single request may cost.
- Does not control the host's configuration, and does not know the per-process hash key.

The host is assumed to ask before it works: `inspect` runs **before** the application parses the body or runs the regex, and the host enforces the resulting decision.

## Attacks, controls and what they cost the defender

| Attack | Why it works | Control | Cost to the defender | Signal | Tests |
| --- | --- | --- | --- | --- | --- |
| Regex backtracking, exponential (`(a+)+$`) and polynomial (`\s+$`, stacked wildcards) | V8's engine backtracks, and cannot be interrupted from the thread it runs on | The regex runs in a **worker thread** with a deadline that starts when the worker takes the job; at the deadline the worker is terminated and replaced | One `regexTimeoutMs` (50 ms) of a worker's CPU, plus a worker restart (about 40 ms). The main thread is never blocked | `regex_timeout` (high, 0.95) | `attacks.test.ts` (13 patterns, event-loop stall under 100 ms), `sandbox.test.ts`; range `regex-dos-001..003` |
| Deep nesting (`[[[[...`) | Parsers may cope (V8's is iterative); recursive code downstream overflows. A 100 000-deep array parses, then `JSON.stringify` and `structuredClone` both throw `RangeError` | An **iterative** lexer with a stack bounded by `maxJsonDepth`, abandoning the document at the first violation | The scan reads 33 characters of a 5-million-character bomb | `depth_exceeded` (high, 0.9) | `json-scan.test.ts` (including a property test against `JSON.parse`), `attacks.test.ts`; range `json-depth-001/002` |
| Oversized body | Memory and parse time grow with size | Byte count against `maxBodyBytes`: exact up to the limit, and a lower bound above it, so a huge string is never encoded just to be measured | None for a body over the limit (lengths are compared); one pass to count bytes for one within it | `input_too_large` (`bytes`) | `module.test.ts`, `attacks.test.ts` (including 3-byte characters, which fit under the limit in characters and not in bytes); range `body-size-001` |
| Lying `Content-Length` | A server that trusts the header buffers or waits for what it claims | A claim over the limit is refused **from the header alone**; a claim under the real size does not excuse the body, which is measured, and the claim is recorded in the evidence | Nothing is read for the first; one size check for the second | `input_too_large` (`declared_bytes`, `bytes`) | `module.test.ts`, `attacks.test.ts`; range `content-length-001/002` |
| Container bombs | A few KB can hold tens of thousands of elements or keys; per-element work and hash tables suffer | Commas are counted per container; the scan stops one element past `maxArrayLength` / `maxObjectKeys` | Counts to the limit, not to the size | `input_too_large` (`array_length`, `object_members`) | `attacks.test.ts` (a million-element array is refused after 10 001); range `container-bomb-001/002` |
| Hash flooding | A known hash function lets an attacker precompute keys that all collide, turning O(1) lookups into O(n) | `SeededHasher`: HMAC-SHA256 under a random per-process key. Without the key, colliding keys cannot be found in advance | Nothing, unless the host uses it | none: **preventive**, not a detector | `hasher.test.ts`, `attacks.test.ts` (2^10 Java-colliding keys go to one bucket under the weak hash and spread evenly under this one; keys found by brute force against one key are harmless against another) |
| Crowding the sandbox so a regex goes unvetted | If a full sandbox said "no problem", the attacker would fill it first and then run the real regex on the host | **Fail closed:** a regex that could not be vetted is reported at the same severity as one that hung | None beyond the above | `budget_exceeded` (`sandbox_saturated`, `sandbox_unavailable`; high, 0.8) | `attacks.test.ts` (50 concurrent attackers: every answer has a high-severity signal, and "clean" answers equal the regexes that really finished) |
| One request that asks for many regex runs | Work per request multiplied by the attacker's choice | At most `maxRegexJobs` (8) are run; the rest are reported unvetted. Queue waits are capped by what is left of `cpuBudgetMs` | Bounded by the request's own allowance (about 200 ms wall) | `budget_exceeded` (`regex_jobs`) | `attacks.test.ts` |
| CPU exhaustion the module cannot see coming | Some costs only show up after the work is done | The host reports the CPU a request used (`cpuMs`); over the allowance is medium (throttle), at twice it high (block). On an **enforced block**, `mitigate` aborts the request | None | `budget_exceeded` (`cpu`) | `module.test.ts`; range `cpu-budget-001/002` |

## Design decisions

- **Detect only.** The module emits signals; the policy decides; the only local action is aborting an in-flight request on an enforced block. In shadow mode it aborts nothing.
- **A lexer, not a parser.** The cost of refusing a hostile document is bounded by the limits, not by its size, and nothing recurses. On valid JSON it agrees with `JSON.parse` (a 2 000-run property test compares depth, array width and object width). On input that is not valid JSON it makes no claim: the real parser will refuse it.
- **Evidence never carries what a user typed.** For regexes it records lengths, the outcome, the *shape* of the pattern (`(a+)+$|hunter2` becomes `(x+)+$|xxxxxx0`) and a **keyed** fingerprint. The fingerprint is HMAC under the per-process key rather than a plain hash, so a log reader cannot confirm a guess by hashing it, and it lets one process notice the same pattern twice. The core's registry redacts again when it accepts a signal, before the policy or the audit log sees it.
- **Deterministic.** Signal timestamps come from the host's clock (`ctx.now`), never the wall clock, so replaying a request gives the same signals.
- **Fail closed inside the module, fail open at the registry.** If the sandbox cannot say whether a regex is safe, the module says so, loudly. If the module itself throws or hangs, the registry turns that into a zero-score `module_error` signal and the request proceeds. The first is a judgement about one regex; the second is about the module's own health, and failing closed there would let a bug in a detector take the application down. The range counts a failing module as a **miss**, so the gate still notices.

## Configuration

Defaults are deliberately finite: a limit left unset is a limit the attacker chooses. Unknown keys are rejected, so a typo cannot silently leave a limit at its default.

| Key | Default | Meaning |
| --- | --- | --- |
| `maxBodyBytes` | 1 000 000 | Largest body, in bytes |
| `maxJsonDepth` | 32 | Deepest nesting (`[[[]]]` is 3) |
| `maxArrayLength` | 10 000 | Elements in one array |
| `regexTimeoutMs` | 50 | How long a regex may run in the sandbox |
| `hashSeed` | `per-process-random` | The only accepted value. A configured key is a key that can be learned |
| `cpuBudgetMs` | 200 | CPU allowance per request, also the module's own wall-clock allowance. `regexTimeoutMs` may not exceed it |
| `maxObjectKeys` | 10 000 | Members in one object (an addition to the spec) |
| `regexWorkers` | 2 | Worker threads (addition) |
| `maxRegexQueue` | 32 | Jobs allowed to wait for a worker (addition) |
| `maxRegexJobs` | 8 | Regexes one request may ask to have vetted (addition) |
| `maxRegexInput` | 100 000 | Longest regex input, in characters (addition) |
| `maxPatternLength` | 1 000 | Longest regex pattern (addition) |

The input cap matters on its own: a quadratic pattern such as `\s+$` takes about eight seconds on a 100 000-character input and 0.3 s on 20 000.

## What the host must do

The module can only protect what it is shown first.

1. `await module.ready()` at start-up, `await module.close()` at shutdown. A cold worker takes tens of milliseconds, which would otherwise count against the first request.
2. Pass `rawBody` **as received**, before parsing; the `Content-Length` it was sent; every regex it is about to run on request data (the module runs them first, in the sandbox); the CPU it measured; and a function that aborts the request.
3. **Cap the body while reading it.** The module needs the body in memory to scan it. A host that buffers a 4 GB body before calling `inspect` has already lost. Refuse on `declaredLength` where it exists, and enforce a hard byte cap on chunked bodies, which have no declared length.
4. Use a **strict JSON parser**. The scanner knows only double-quoted strings, so a parser that accepts more (JSON5, YAML flow style, comments) can see structure the scanner cannot. A test records this as a known gap.
5. Bound decompression yourself. If the host inflates gzip before calling, the module sees the inflated body, but the inflation itself is unprotected.
6. Do not run the regex on the host until the decision allows it.

## Known gaps and residual risk

- **Per-request limits only.** A thousand requests that each stay just under the limits are, individually, within them. That is rate limiting (`mod-abuse`). A test documents it.
- **Distributed saturation.** An attacker with many identities can keep the sandbox full, and while it is full, innocent requests that carry a regex fail closed. There is no per-subject fairness yet, so one source can take every slot. The cost to the host is bounded (about two cores' worth of workers, each restart costing tens of milliseconds), but the availability trade-off is real. Size `regexWorkers` and `maxRegexQueue` for your traffic.
- **The engine is V8's.** The sandbox shows how a pattern behaves in Node's engine. If the application matches with a different engine, the verdict does not transfer. The strongest mitigation of all is a linear-time engine such as RE2 where its feature set is enough.
- **Limits are global to a module instance.** An upload route and a search route share `maxBodyBytes`. Run one instance per limit profile, or raise the limit and rely on per-route caps in the host.
- **Memory is capped per worker (64 MB heap) and by input length, not measured.**
- **Run on Linux with Node 22** (22.23 here; `engines` asks for 22.12 or later) and, in CI, on Linux and Windows with Node 22 and 24 (the first CI run, 2026-12-08, passed, attack tests included). That worker termination interrupts a running regex is V8 behaviour, observed on those platforms, not a documented guarantee. macOS has not been run.

## Out of scope

Network-layer attacks (slow clients, connection floods), compression bombs, authentication, injection, and anything that needs state across requests (rate limits, anomaly baselines, proof of work), which belong to other modules.

## Operating it

- `stats()` exposes `timeouts`, `respawns`, `crashes` and `rejected`. A rising respawn rate means regexes are being killed: someone is probing, or a legitimate pattern is too expensive for `regexTimeoutMs`. `health()` reports workers ready, busy and queued, and goes unhealthy when the sandbox is closed or cannot start workers.
- Roll out in shadow mode (the shipped `policy.yaml` default). Decisions made in shadow mode are audited with `enforced: false`; promote `complexity-high-block` to enforce once its false-positive rate is acceptable. The range forces the policy-level `mode` to `enforce`, so the gate does not depend on the mode you run in production. A rule that sets its own `mode: shadow` stays in shadow there, and its cells regress ([ADR 0003](../adr/0003-range-grading-rules.md)).
- The range records how fast each attack is stopped. In the development container: regex attacks in about 55 ms (the 50 ms deadline plus killing the worker), everything else in under 10 ms.

# Threat model: abuse of request rate, and the proof of work that answers it

Module: `packages/mod-abuse` (`@novavey/cm-mod-abuse`). Status: detector, mitigation and attack tests complete; exercised end to end by the range.

## What it protects

The availability of the host application and the fairness of its service: one client, or one botnet, taking more than its share of a capacity everyone else shares. The attacks in scope all work by **volume**: each request is individually acceptable, and there are too many of them. Per-request cost is `mod-complexity`'s job; this module limits how often a client may ask, notices a client whose rate has suddenly changed, and gives a legitimate client that has been limited a way to pay for more.

## Attacker model

- Remote, with no more privilege than an ordinary client. Controls how fast it sends, from how many addresses, and with which session and account identifiers it presents.
- May have many addresses (a botnet, a cloud provider, an IPv6 allocation), and may use them to rotate.
- Can do arithmetic: it can solve proof-of-work challenges, and it will if it pays. It cannot forge one without the key.
- Does not control the host's clock or configuration, does not know the module's per-process keys, and cannot present a session or principal the host has not authenticated.

The host is assumed to ask before it serves: `inspect` runs first, and the host enforces the resulting decision.

## Attacks, controls and what they cost the defender

| Attack | Why it works | Control | Cost to the defender | Signal | Tests |
| --- | --- | --- | --- | --- | --- |
| Flood from one address | Nothing stops a client sending as fast as it can | A **token bucket** per address: a burst allowance, and a sustained rate. A request is refused when the bucket is empty | One table lookup and one subtraction per request; refusing a request costs about what sending it did (20 000 requests, nearly all refused, in 0.2 s) | `rate_exceeded` | `attacks.test.ts` (flood, twice the sustainable rate for ten minutes, cost); range `rate-flood-001/002` |
| A client that leans on the limit | Each second looks polite, and a counter that forgives at once never notices | Each refusal adds to a **decaying load** (half-life 30 s). The score starts at 0.7 and reaches 1.0 once the load is one more than the bucket's capacity | One float per bucket | `rate_exceeded`, score 0.7 rising to 1.0 | `module.test.ts` (scores climb, then fade after the client backs off); `attacks.test.ts` (ten minutes at twice the rate ends at 1.0) |
| Address rotation against one account or session | A limit on the address is walked around by changing it | **Buckets on session and principal** as well as address. A request is refused if *any* applicable bucket is empty, and then none is charged | One lookup per configured key | `rate_exceeded` (subject: the session or principal) | `attacks.test.ts` (500 addresses, one principal: refused after the allowance; without a principal bucket the same traffic is not caught, and a test says so); range `ip-rotation-001` |
| IPv6 rotation, respelling and ports | `2001:db8::1`, `2001:0DB8:0:0:0:0:0:1`, `::ffff:1.2.3.4` and `1.2.3.4:51234` are strings; a client holds 2^64 addresses | Addresses are **normalised**: spellings agree, IPv4-mapped addresses are IPv4, ports are dropped, and an IPv6 address is keyed by its **/64** | None | `rate_exceeded` | `ip.test.ts` (including a property test across spellings), `attacks.test.ts` (1 000 addresses in one /64: one allowance; the neighbouring /64 is untouched) |
| A burst that stays inside every bucket | The burst allowance is generous, so 30 requests in 600 ms is fine for a bucket of 60, and still ten times this client's normal | A per-subject **EWMA baseline** in 10-second slots. A slot whose count is more than 3.5 standard deviations above the baseline is flagged | One small record per subject; a few arithmetic operations per request | `burst_anomaly` | `anomaly.test.ts`, `module.test.ts`; range `burst-anomaly-001` |
| Teaching the baseline that a flood is normal | A detector that learns from everything is trained by the traffic it should detect | A slot that was anomalous is **not learned** until the subject has stayed anomalous for a whole window; after that it is learned only up to the threshold. Measured while building this: learning even the clipped value let a 200 request/second flood be absorbed in 17 slots, because the variance inflates and raises the threshold | None | `burst_anomaly` for as long as the window | `anomaly.test.ts`, `attacks.test.ts` (25 slots at 50 times normal: flagged in all 25; a burst afterwards is caught as easily as before; a flood that starts and stops to stay under the window learns nothing) |
| Probing for the exact limit | An attacker who knows the limit sends exactly that many | Each subject's capacity and rate are scaled by up to ±10 % with a **keyed hash** of the subject. The draw is the same every time for the same subject (so it cannot be re-rolled by being forgotten and returning), and different in every process | None (computed once when a subject is first seen) | none | `module.test.ts`, `attacks.test.ts` (200 subjects: limits between 90 and 110, at least 15 distinct values, mean within 2 of nominal; one subject's limit does not predict another's) |
| State exhaustion: endless fresh identities | Every table is keyed by something the client chooses | Every table is **bounded** (`maxTrackedSubjects`, least recently used goes first), and a read counts as a use | Memory fixed by configuration | none | `attacks.test.ts` (200 000 requests with fresh addresses and sessions: every table at or below the bound, 300 000+ evictions, and a flooder interleaved with the churn still got only what its rate earns, so its state was never evicted) |
| Time manipulation | Tokens refill with time: requests that arrive out of order, or a clock that steps back, can earn them twice, or lock everyone out until the clock catches up | A **monotonic clock**: small reorderings take no time; a step back of more than 60 s is absorbed so that time carries on from where it was. Input that is not a time (NaN, infinity, beyond what a `Date` can hold) is ignored | None | none | `clock.test.ts` (property test), `attacks.test.ts` (alternating 30 s ahead and back earns 30 s of tokens once, not 200 times; an hour's step back neither locks out nor refills twice) |
| Escaping a block | A blocked client that returns to a full bucket the moment the block ends has lost nothing | On an **enforced block** the buckets of the address, session and principal are emptied and **frozen** for the block's length, and credit and any debt of proof are dropped. When the block ends the client earns from nothing | None | none | `module.test.ts`, `attacks.test.ts` (waiting out part of the block, changing session, or hammering the box changes nothing; at the end it gets two seconds of tokens, not a burst) |
| Forged, borrowed, replayed or cheap proofs | A proof of work is worthless if it can be written by whoever solves it, handed to someone else, reused, or lowered in difficulty | **Stateless, signed challenges**: `v1.kid.expiry.bits.salt.mac`, with an HMAC-SHA256 over the address it was issued to. Changing any field, or presenting it from another address, invalidates the signature. A solution can be used once. Fewer bits of work than the challenge says is refused | One HMAC and one hash to check (2 to 3 µs to refuse a bad one); one entry per **accepted** solution, until it would have expired anyway | `pow_failed` (reason only) for a forgery or too little work; `pow_required` for an expired, unknown-key or spent proof | `pow.test.ts`, `attacks.test.ts` (forged, borrowed, tampered fields, replayed 25 times for one solve's worth of credit, 12 bits of work against an 18-bit challenge); range `pow-forgery-001/002` |
| Hostile proof input | The proof comes straight from the client | Type, length and character set are checked **before** anything is computed; a wrong-length signature cannot reach the constant-time comparison; a failed attempt costs the defender no memory | 20 000 malformed proofs in half a second, nothing remembered; a 5 MB nonce is refused unhashed | `pow_failed` (`malformed`) | `pow.test.ts` (including a property test over arbitrary values), `attacks.test.ts` |
| Farming credit | If solving buys requests, solving in advance, or without spending, builds a stockpile | Credit has a **cap** (`maxCredit`), an **expiry**, and belongs to the address that earned it. Challenges are **rationed** per address (5, then one every 20 s) | The ration is one bucket per address | none | `attacks.test.ts` (five solves hold 120 of a possible 250; expired credit buys nothing; 1 000 requests for challenges get 5) |
| Hammering the challenge endpoint | Issuing is free for the server, and a free endpoint is a flood target | The endpoint is **rate limited per address**, and issuing keeps no state | One bucket per address, bounded | none (`issueChallenge` returns nothing) | `attacks.test.ts` (50 000 requests from one address: 5 issued, nothing remembered; 100 000 addresses: bounded) |

## How its signals meet the shipped policy

Scores are chosen against `policy.yaml`, where `abuse` weighs 0.8 and `max-weighted` takes the largest.

| Signal | Raw score | Weighted | Rule that fires | Action |
| --- | --- | --- | --- | --- |
| `rate_exceeded`, first refusal | 0.7 | 0.56 | `any-throttle` | throttle |
| `rate_exceeded`, load reaches the bucket's capacity | 1.0 | 0.8 | `abuse-persistent-challenge` | challenge |
| `burst_anomaly`, just over the threshold | 0.65 | 0.52 | `any-throttle` | throttle |
| `burst_anomaly`, at twice the threshold or more | 1.0 | 0.8 | `abuse-persistent-challenge` | challenge |
| `pow_required` | 0.7 | 0.56 | `abuse-pow-required-challenge` | challenge |
| `pow_failed` | 1.0 | 0.8 | `abuse-pow-failed-block` | block |

So a client that is merely keen is slowed, one that keeps pushing is challenged, and only someone presenting a **forged** proof is blocked. A client that is challenged and does not answer stays challenged: it is never escalated to a block for being silent (`range/test/abuse.test.ts`).

## Design decisions

- **Detect only.** `inspect` emits signals. The one local action, `mitigate`, changes this module's own memory (empties a bucket, marks an address as owing a proof) and nothing else. Applying the decision to the request is the host's job. In shadow mode `mitigate` does nothing at all.
- **All or nothing.** If any applicable bucket is empty, no bucket is charged. Otherwise a client refused by its session bucket would also drain its address bucket for requests it never got.
- **Credit pays only for refusals.** A request the buckets can serve does not touch credit, so work done is never wasted on requests that were free.
- **A challenge means a proof, not credit.** An address that owes a proof is asked again on every request until it presents a valid one, even if it holds credit from earlier. Credit is what a proof buys; it is not a proof.
- **Challenges are bound to the address, not the session.** A session that appears or changes while the client is solving would otherwise invalidate its work.
- **Stale is not forged.** A proof that has expired, or was issued under another key (a restart, a rotation, another instance), is `pow_required`: ask again. Only a proof that is authentic-looking and wrong, or malformed, is `pow_failed`, and only that is blocked by the shipped policy.
- **Session identifiers are credentials.** Signals carry a keyed fingerprint (`sid:` and 16 hex digits), never the id. Addresses and principals are carried as they are.
- **Time comes from the host.** Signals carry the module's monotonic time, so replaying a request gives the same signals. Nothing reads the wall clock.
- **Deterministic randomness.** Jitter is a keyed hash, not a random draw, so it is reproducible given the key and cannot be re-rolled.
- **Loud on a broken host.** A missing or empty `ip` throws; the registry turns that into a `module_error`, and the range counts it as a miss. Silently putting everyone into one bucket would be worse.

## Configuration

Defaults are finite and safe to leave alone. Unknown keys are rejected, so a typo cannot silently leave a limit at its default.

| Key | Default | Meaning |
| --- | --- | --- |
| `buckets` | one `ip` bucket: 120 burst, 2 per second | Up to one bucket per `ip`, `session` and `principal` |
| `anomaly.window` | `5m` | How far back the baseline looks (slots are a thirtieth of it, at least a second) |
| `anomaly.method` | `ewma-zscore` | The only method |
| `anomaly.zThreshold` | 3.5 | Standard deviations above the baseline |
| `pow.difficultyBits` | 18 | Leading zero bits required: about 2^18 hashes of work |
| `pow.ttlSeconds` | 120 | How long a challenge may be answered |
| `anomaly.key` | `ip` | Whose baseline is kept (addition) |
| `anomaly.warmupSlots` | 6 | Slots a subject must have been seen before it can be anomalous (addition) |
| `anomaly.minRequests` | 10 | A slot with fewer requests is never a burst, however quiet the subject (addition) |
| `pow.creditPerSolve` | 50 | Credit one solved challenge buys, in units of request cost (addition) |
| `pow.maxCredit` | 500 | Most credit one address may hold (addition) |
| `pow.creditTtlSeconds` | 600 | How long unspent credit lasts (addition) |
| `pow.issueCapacity`, `pow.issueRefillPerSec` | 5, 0.05 | Challenge endpoint allowance per address (addition) |
| `jitter` | 0.1 | Per-subject scatter of capacity and rate, up to ±10 % (addition) |
| `denialHalfLifeSeconds` | 30 | How fast refusals are forgotten (addition) |
| `maxTrackedSubjects` | 100 000 | Entries per table (addition) |
| `maxReplayEntries` | 100 000 | Accepted solutions remembered (addition) |

### What proof of work costs

Measured here, single core, Node 22, mean of 10 to 200 solves each (it varies a lot from one to the next, as any search does):

| `difficultyBits` | Mean time to solve | Cost to refuse a bad proof |
| --- | --- | --- |
| 10 | 1.6 ms | 3 µs |
| 14 | 25 ms | 3 µs |
| 18 (default) | 400 ms | 2 µs |
| 20 | 930 ms | 2 µs |

Each solve buys `creditPerSolve` (50) requests, so at the default the price is about 8 ms of one core per request. That is enough to make sustained automated traffic from a **single machine** cost something, and little enough that a person solving it once will barely notice. See "Known gaps" for what it is not.

## What the host must do

1. **Pass the client's real address**, resolved by the host's own trust rules (the proxy it trusts, the hop it trusts), **never a header the client can set.** The module cannot tell a forged `X-Forwarded-For` from a real one, and a client that chooses its own address chooses its own bucket. A port is tolerated; the rest of the string must be the address.
2. **Pass only identifiers it has authenticated** as `session` and `principal`. Whoever can name another client's session can spend that client's allowance, and a block would freeze it.
3. **Give it the host's clock** (`ctx.now`), never a time the client supplied.
4. **Act on the decisions.** A `rate_exceeded` signal's `retryAfterMs` is the value for a `Retry-After` header. A `challenge` decision means: call `issueChallenge({ now, ip })`, send the result to the client, and when it comes back, pass `{ challenge, nonce }` as `ctx.pow`. If `issueChallenge` returns nothing, the client has asked for too many: refuse it.
5. **Share `powKey` across instances** that should accept each other's challenges (at least 32 random bytes). Without it each process uses its own key, and a challenge from one is `pow_required` at another, which is safe but makes clients solve again.
6. Run `solveChallenge` (exported) or an equivalent on the client. The exchange is plain: a client finds a `nonce` such that the SHA-256 of `challenge + ":" + nonce` has at least `bits` leading zero bits.

## Known gaps and residual risk

- **State is per process.** Buckets, baselines, credit and the set of spent solutions are held in memory. N instances behind a load balancer give a client N times the allowance unless it is routed to the same one, and a restart forgets everything, including penalties. A shared store is future work; the module's tables are deliberately simple so that one could replace them.
- **Proof of work is a price, not an identity.** At 18 bits it slows one machine to two or three solves a second. A botnet, or an attacker with GPUs, pays much less per request, and a legitimate user on a slow phone pays much more. It makes sustained automated traffic cost something and gives a limited legitimate client a way forward; it does not stop a well-resourced attacker, and it is not a CAPTCHA.
- **Many addresses defeat per-address limits** by design: 10 000 addresses each get their own allowance. What holds is what the attacker cannot rotate (an account, a session), and what the application can enforce globally. The module does not know what a legitimate global rate is.
- **Replay memory can be filled.** The set of spent solutions is bounded. If it fills with solutions that have not yet expired, new valid proofs are refused (`busy`, then `pow_required`) rather than risk accepting a replay, and `health()` reports it. Filling it takes `maxReplayEntries` solved challenges inside one `ttlSeconds`, each from an address that was allowed to ask for one.
- **Shared addresses share an allowance.** Many users behind one NAT (an office, a mobile carrier) are one client to an address bucket. Give them session or principal buckets, and size the address bucket for the crowd. An IPv6 /64 is likewise treated as one client, and the prefix length is not configurable.
- **Evicted subjects are forgotten.** An attacker who controls more than `maxTrackedSubjects` distinct identities can cycle the tables, which also forgets any penalty. At that scale per-subject limits are not the right tool.
- **The baseline cannot see slow growth.** A rate that grows more slowly than the baseline adapts is never anomalous; the buckets, which cap the absolute rate, are what bound it. A rate that jumps and **stays** is flagged for one window and then learned: that is a new normal, by definition.
- **Slots are coarse.** A burst is judged on the count in a 10-second slot (at the default window), not instantaneously; a burst has to accumulate to be flagged.
- **`pow_failed` is a block.** With the shipped policy, a client with a buggy solver that presents proofs that do not verify is blocked for the block's TTL. Roll out in shadow mode and read the audit log first.
- **Run on Linux with Node 22** (22.23 here) and, in CI, on Linux and Windows with Node 22 and 24 (the first CI run, 2026-12-08, passed). macOS has not been run. The PoW timings above come from one machine.

## Out of scope

Network-layer floods, slow-client attacks, credential stuffing beyond how fast it happens, bot detection by behaviour or fingerprint, and anything that needs state shared between processes.

## Operating it

- `stats()` exposes what is tracked per table, evictions, denials, how many were paid with credit, challenges issued and refused, and proofs accepted and rejected. A rising `proofsRejected` means someone is forging proofs, or a client's solver is broken. A rising `challengesRefused` means one address is asking for challenges faster than it is allowed. Evictions mean the tables are too small for the traffic, or an attack is churning them. `health()` goes unhealthy when the replay set is 90 % full or more.
- Roll out in shadow mode (the shipped `policy.yaml` default). Decisions made in shadow mode are audited with `enforced: false`, and `mitigate` does nothing for them, so the module remembers no penalties and owes no proofs until promoted. Promote `abuse-persistent-challenge` and `abuse-pow-required-challenge` once their false-positive rate is acceptable, and `abuse-pow-failed-block` last.
- The range runs the module with the policy-level `mode` forced to `enforce` (a rule with its own `mode: shadow` stays in shadow; see [ADR 0003](../adr/0003-range-grading-rules.md)), jitter off (so a scenario never depends on a draw) and 10-bit proofs (so the suite stays fast; the exchange is what it checks). Its six attack scenarios are stopped at request 1 (both forged proofs), 125 and 262 (the two floods), 310 (rotation) and 322 (burst), counting from the first request of each.

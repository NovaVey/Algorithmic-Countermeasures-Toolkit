# 0006. mod-abuse keeps its state in the process, and its challenges carry their own proof

Status: accepted (recorded 2026-12-08)

## Context

Rate limits, anomaly baselines, spent proofs and penalties all need memory. The obvious place is a shared store such as Redis. That adds a network call inside `inspect`, a new way for the module to fail, and a dependency, in a package that may import `contracts` and nothing else from this repo (ADR 0001).

## Decision

- All state lives in memory, in tables that cannot grow without bound (`BoundedMap`: the least recently used entry is evicted, and reading an entry refreshes it). A 200 000-request test, with table limits far below the number of distinct clients, checks that every table stays within its limit and that a client which keeps pushing is not evicted, so it stays limited.
- A proof-of-work challenge is a string that carries what is needed to check it: `v1.<key id>.<expiry>.<bits>.<salt>.<mac>`. The MAC is an HMAC-SHA256 over the client's address and the other fields. Issuing a challenge stores nothing, and verifying one needs only the key.
- The one piece of state a proof needs is the set of solutions already accepted, which stops a solution being replayed. That set is bounded, only accepted solutions enter it, and entries expire with their challenge.
- Time comes from the host (`ctx.now`) through a monotonic wrapper. Reordered timestamps take no time, and a clock that steps back by more than 60 s is absorbed, not trusted.

## Consequences

- Limits are per process. N instances behind a load balancer give a client N times the allowance, and a restart forgets everything, penalties included. The threat model lists this first among the known gaps.
- Challenges are portable between instances that share `powKey`. Replay protection is not, because each instance keeps its own set of spent solutions, so a solution can be accepted once per instance.
- A shared store would replace the tables behind the same interface and nothing else would need to change. That is a design intention. No second implementation exists to test it.
- An attacker who can create more distinct clients than the tables hold can evict state, their own penalties included. The table sizes are configuration (`maxTrackedSubjects`, `maxReplayEntries` and others), and the threat model says what that does and does not bound.

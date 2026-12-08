# 0002. The registry fails open; detectors fail closed about what they were asked

Status: accepted (recorded 2026-12-08)

## Context

A detector can throw, hang or return nonsense, and whatever the host does then is a security decision. Failing closed at the application level (refuse the request) turns a bug in any detector into an outage. Failing open without a trace turns it into a silent hole.

A second, different question is what a detector says about input it could not judge: a regex it had no room to test, for example.

## Decision

**At the registry (`core`), fail open and say so.** `ModuleRegistry` gives each `inspect` a latency budget (250 ms unless the registration sets one). If a module's `toCtx` or `inspect` throws, does not return an array, or overruns its budget, the registry substitutes a zero-score signal (`module_error` or `module_timeout`) and the request goes on. Signals that fail validation are dropped, the valid ones are kept, and one `module_error` records the drop. Per module, the registry counts calls, errors, timeouts, invalid signals and mitigation errors (`registry.metrics()`). The substituted signals are ordinary signals, so the audit log records them.

**Inside a detector, fail closed about the input.** A module that cannot decide whether a request is safe reports the doubt at the severity of the worst case. `mod-complexity` reports a regex it could not vet (sandbox full, sandbox unavailable, too many jobs in one request) at high severity, the same as a regex that hung. Otherwise an attacker could fill the sandbox first, and the real regex would then pass as "no problem".

**The range does not forgive failure.** A module that threw or timed out is graded `missed` for any attack it was expected to stop, and a benign scenario fails if any module failed during it (ADR 0003).

## Consequences

- A broken or overloaded detector stops protecting without stopping the application. That is only acceptable if someone notices. Watching `registry.metrics()`, `health()` and `module_error` signals in the audit log is the host's job, and nothing in this repo alerts on them.
- Failing closed on a doubt costs false positives under load, for example an innocent request that carries a regex while the sandbox is saturated. The benign scenarios and the shadow-mode rollout (ADR 0005) are how that cost is measured before it is enforced.
- "Fail closed" applies to what a detector says. It never applies to what the registry does when the detector itself breaks.

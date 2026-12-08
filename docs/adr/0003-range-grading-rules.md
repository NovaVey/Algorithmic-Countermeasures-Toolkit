# 0003. How the range grades a module

Status: accepted (recorded 2026-12-08)

## Context

The range replays attack scenarios and fills a technique × module matrix. The plan says the gate fails when a cell goes from caught to missed. Several decisions sit between "a scenario ran" and "a cell is caught", and each can make coverage look better than it is.

## Decision

1. **Solo attribution.** A module is `caught` only if the policy, evaluated on that module's own signals alone (its `module_error` and `module_timeout` signals left out), reaches the scenario's `min_action` on some request. What the whole stack did is reported as `strongest` and never credited to a module. A module cannot ride on another module's signals, and a weak one cannot hide behind a strong one.
2. **Three outcomes, and one that is not graded.** `caught`; `partial` (it signalled but its own action fell short, or it got there slower than `max_latency_ms`); `missed` (no usable signal, or the module failed or never ran). `not_applicable` marks a module that no scenario expects to cover the technique.
3. **A regression is any cell that gets worse** on caught < partial < missed, not only caught → missed as the plan has it. A baseline cell that no scenario covers any more counts too.
4. **A false positive always fails the gate.** Each benign scenario states the strongest action it may receive (`max_action`). Exceeding it fails the gate, and so does any module failure during the scenario. Benign results are never baselined. Every attacked technique must have a benign control (tested in `range/test/shipped.test.ts`), so a module that blocks everything cannot look like one that detects.
5. **`--strict` is for releases.** It also fails on an attack that is not stopped, a technique nothing catches, and any difference from the baseline (improvements and new cells included), so the baseline cannot go stale unnoticed. A scenario marked `asserts_known_gap` may fail without failing the gate; strict mode reports one that now passes.
6. **Fresh target, virtual clock.** Each scenario gets new modules, so no state carries over, and starts at 2026-01-01T00:00:00Z. The policy file is used as written, except that its policy-level `mode` is forced to `enforce`: the range measures what the policy would do once promoted. A rule that sets its own `mode: shadow` is not enforced there either.
7. **The baseline is a committed file** (`range/baseline.json`), written only by `pnpm range:baseline`, which refuses to record a regression unless given `--accept-regressions`.
8. **Latency is wall-clock.** The `max_latency_ms` limits were calibrated on Linux with Node 22 only, so the range workflow runs there only.

## Consequences

- The gate is stricter than the plan's wording: a change that only weakens a module (caught → partial) fails it. That is intended.
- Detection that exists only through a combination of modules (two weak signals under `sum-capped`, say) shows in `strongest` and earns no cell. If that matters it needs a scenario that names the combination, and the matrix does not model one yet.
- Demoting a rule to per-rule shadow mode regresses every cell it was responsible for, so the gate fails until the baseline is changed on purpose. Checked by experiment: with `complexity-high-block` set to `mode: shadow`, 11 of the 18 attack scenarios fail (the module's signals only reach throttle), and all six complexity techniques regress from `caught` to `partial`.
- A cell is only as meaningful as the `min_action` its scenario's author chose.

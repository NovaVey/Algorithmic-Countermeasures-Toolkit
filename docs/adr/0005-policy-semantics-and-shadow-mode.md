# 0005. Policy semantics: the strictest rule wins, and shadow mode is per rule

Status: accepted (recorded 2026-12-08)

## Context

The plan gives the policy file's shape (`mode`, `weights`, `rules` with `when` and `then`, `default`) but not how signals combine, nor how a rule moves from shadow to enforce. Those rules decide what happens to real traffic, so they have to be exact, deterministic and testable.

## Decision

- **Scoring.** A signal's weighted score is `score × weights[module]`, clamped to [0, 1]. A module the policy does not list weighs 1. Scores combine by `max-weighted` (the default: the largest) or `sum-capped` (the sum, capped at 1). They are sorted first, so the order signals arrive in never changes the answer.
- **Selection.** A rule's `when` selects signals by `module`, `kind`, `severity` or `severity_gte`. `score_gte` then compares the combined weighted score of only the selected signals. A `when` needs at least one condition, and unknown keys are errors: a misspelt key must not silently widen a rule.
- **Strictest wins.** The action is the strictest `then` among the rules that fired (`allow` < `throttle` < `challenge` < `block`). There are no exception rules: nothing overrides a stricter rule that fired.
- **Shadow is per rule.** The policy has a `mode`, and a rule may set its own, which wins. If any `enforce` rule fired, the decision is theirs and `enforced: true`. A shadow rule that would have been stricter is reported separately as `shadow` (`enforced: false`, audited, never applied). If only shadow rules fired, the decision is advisory (`enforced: false`). A host applies `effectiveAction(decision)`, which is `allow` for any decision that is not enforced.
- **Rule ids** are explicit, or derived from what the rule matches and does (`r-` and ten hex digits of a hash of `when` and `then`). They are not derived from position or mode, so reordering rules or promoting one keeps its audit history together, while changing what a rule matches starts a new history.
- **`default` must be `allow`.** The key exists so policy files keep the plan's shape, and any other value is rejected. A non-allow floor would need allow-list semantics that do not exist, and it would let a shadow rule lower the effective action.
- **Promotion evidence.** `shadowStats` counts each rule's hits in shadow events and its false-positive rate among reviewed hits. `promotionReadiness` checks that against a minimum number of days, a minimum number of reviewed hits and a maximum rate. Both are library functions: no command runs them, and nobody reviews hits unless the host supplies the labels.

## Consequences

- Deny-by-default is not possible: a request no rule matches is allowed. A host that wants it must build it outside the engine.
- A noisy rule can only be quietened by editing or demoting it. That is deliberate: an exception that outranks a block would itself be an attack surface.
- The shipped `policy.yaml` is in `shadow` mode with no per-rule overrides, so it enforces nothing until changed. The range forces the policy-level mode to `enforce` (ADR 0003), so the gate measures what the policy would do once promoted.
- `any-throttle` (`score_gte: 0.5`, any module) means a module with no rule of its own still throttles at a weighted score of 0.5 or more. Unlisted modules weigh 1.

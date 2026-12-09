# 0008. mod-agent reaches the taint broker, the delegation chain and the principal graph through ports

Status: accepted (recorded 2026-12-09)

## Context

The plan's Phase 3 says to wire the existing taint broker, delegation chain and principal graph in as a module behind the contracts, and to add prompt-injection detection as another signal source. It adds: do not copy code in, wrap the existing repositories behind the module interface.

Reading those repositories (their `main` branches as read on 2026-12-09) showed what "wire in" has to mean:

- **taint-tracked-tool-broker** (1.5.0) is an enforcement library, not a detector. It raises a *scope watermark* when untrusted content enters an agent's context and gates tool calls by the class of the sink. Its policy, `defaultPolicy(call, taint)`, is a pure function that answers ALLOW, ALLOW_WITH_WARNING, REQUIRE_APPROVAL, BLOCK or QUARANTINE_AND_RETRY from the watermark, the sink class and whether private data was read. Its README installs it from npm, as an ES module for Node 22 or later (not checked here against the registry).
- **attenuated-delegation-chain** is a monorepo. `@adc/core`'s `verify()` checks a token against caveats (`scope`, `sinks`, `taint_max`, `expires`, `max_depth`, `hosts`, `aud`) and a set of facts. None of the `@adc/*` packages is published: its README says the only supported way to depend on them is a git submodule with `file:` dependencies, and that build order is load-bearing. `@adc/broker` already puts `verify()` in front of the broker's gate.
- **principal-graph** (1.3.0) is a Postgres-backed grant graph and event log with policy checks. It depends on the shared protocol package by git commit.
- **`@novavey/contracts`** (stack-contracts) is the shared protocol between those repositories. It owns the `Facts` shape that `verify()` takes. The sink-capability vocabulary comes from the broker.

Three things follow. The broker decides, so the module's job is to report what the broker would say as a signal. The systems are packaged in three different ways, two of which this repository cannot consume yet: its packages are private and consumed as TypeScript source with no build step ([ADR 0007](0007-zod-4.md)). And `mod-*` may import only `cm-contracts` from this repository ([ADR 0001](0001-package-layering.md)).

## Decision

- **`mod-agent` defines four ports and imports none of the systems.** `TaintGate`, `DelegationVerifier`, `PrincipalDirectory` and `InjectionClassifier`, written in those systems' vocabulary so that an adapter is a thin pass-through: the gate's verdicts keep the broker's names; `DelegationFacts` mirrors the shared `Facts` and names the caveat that denied; sink capabilities are the broker's eleven. Lint forbids importing `taint-tracked-tool-broker`, `@adc/*` or `principal-graph` from the package (`SIBLING_SYSTEMS` in `eslint.config.js`), and `tools/test/boundaries.test.ts` checks it.
- **It ships in-memory stand-ins**, used by the tests and by the range. `StandInTaintGate` reproduces the broker's default matrix as behaviour, not code.
- **Real adapters are a separate change, outside the package**, once there is a decision on how this repository consumes the three. Each is meant to be a few lines: the gate calls `defaultPolicy`; the verifier builds the facts and calls `verify()`, translating the taint vocabulary (the broker's `CLEAN`, `DERIVED_UNTRUSTED`, `RAW_UNTRUSTED` are the chain's `TRUSTED`, `DERIVED`, `RAW_UNTRUSTED`); the directory asks a principal-graph policy check.
- **The classifier is new and lives in the package.** No sibling repository has one. It is heuristic, and it is a signal source, not the safety boundary: the gate does not read content.
- **Verdicts become the plan's three signals:**

| Source | Condition | Kind | Severity | Score |
| --- | --- | --- | --- | --- |
| taint gate | BLOCK | `untrusted_to_privileged` | critical | 0.95 |
| taint gate | QUARANTINE_AND_RETRY | `untrusted_to_privileged` | critical | 0.9 |
| taint gate | REQUIRE_APPROVAL | `untrusted_to_privileged` | high | 0.8 |
| taint gate | ALLOW_WITH_WARNING | `untrusted_to_privileged` | low | 0.3 |
| delegation verifier | no credential, or denied | `scope_exceeded` | high | 0.9 |
| principal directory | not allowed | `scope_exceeded` | high | 0.85 |
| classifier | score at or above the threshold | `injection_suspected` | medium | the score |

- **A fourth kind, `call_unvettable`, carries the doubt** ([ADR 0002](0002-fail-open-registry-fail-closed-detectors.md)): a call that cannot be read, or a port that threw, rejected, overran its deadline or returned something that is not a verdict, is reported at high severity (medium for the classifier) instead of being allowed. The plan names three kinds; folding this into one of them would hide the difference between "denied" and "could not ask".
- **Where this departs from the plan's sketch of the context.** A span gains `derived`, `private` and an optional `text`, because the broker's decision turns on quarantine and private data, and the classifier needs text. The call gains the destination host and the tool's capabilities, which the host supplies from its registry. The delegation keeps `scopes`, but they are what the agent *claims* and are never used. The policy gains four rules, shipped in shadow mode like the rest.
- **Every array in the call is bounded** (`.max()`), because 4.6.6 and later stop an oversized array before parsing it only when the schema has a limit ([ADR 0007](0007-zod-4.md)).

## Consequences

- **Compatibility is by vocabulary and by reading, not by test.** Nothing here has been run against the real systems. If the broker changes its matrix, the stand-in stays as it was until the adapter change adds a conformance test that runs one table through both.
- **The host's bookkeeping stands in for the broker's watermark.** In the real broker the watermark is raised structurally, before the model sees a result. Here `provenance` is whatever the host says, and the module believes it (except that `web` is untrusted whatever it is labelled). A host using the real broker should derive its provenance from the broker's own state.
- **What the range measures is the module's judgement of a call**, given a fixed platform of tools, credentials and agents (`range/src/agent-platform.ts`). It does not measure the three systems, which have test suites of their own.
- **Documented gaps cannot be range scenarios.** The strict gate fails on any technique nothing catches ([ADR 0003](0003-range-grading-rules.md)), and a test runs it, so a known-gap scenario cannot ship. The classifier's gaps are in the threat model and pinned by tests instead.
- **Fail closed costs availability.** In enforce mode an outage of a port blocks calls until it returns. Each port's deadline defaults to 100 ms, below the registry's 250 ms, so the module fails closed before the registry fails open.
- **A decision id, not a reason, reaches the host.** `deny` and `requireApproval` are given the decision's id. Nothing about why a call was refused goes to the agent.
- **The classifier will be wrong in both directions.** It reads English and can be paraphrased around. In writing the range, an install guide that says "send your feedback to support@..." scored as exfiltration, which led to two rules in the weights: only different kinds of evidence add up, and a request to send something to an address counts only if the thing is worth stealing.

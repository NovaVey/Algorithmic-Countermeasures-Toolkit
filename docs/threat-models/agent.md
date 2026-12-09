# Threat model: an agent that acts on what it reads

Module: `packages/mod-agent` (`@novavey/cm-mod-agent`). Status: detector, mitigation and attack tests complete; exercised end to end by the range. **Tried only against in-memory stand-ins for the taint broker, the delegation chain and the principal graph, never the real systems** ([ADR 0008](../adr/0008-mod-agent-ports.md)).

## What it protects

What an AI agent can reach through its tools (a shell, files, mail, messages, other people's accounts) and the people who trust it with that. The attacks in scope all work by **making the agent do something its owner did not ask for**, in one of three ways: text it reads that is written to steer it, authority it uses that it was never given, and a call shaped to slip past the checks.

The module vets one pending tool call before it runs.

## Attacker model

- Can **write text the agent will read**: a web page, an email, a file, another tool's output. Cannot run code on the host or change its configuration.
- Through that text can influence **what the agent decides to do**: which tool, with which arguments. The agent is a confused deputy. What it chooses is the attack surface; what the platform knows about it is not.
- May hold a **credential it should not**: stolen, forged, expired, or genuine but for something else.
- Can shape a call to break a checker: oversized or deeply nested values, keys like `__proto__`, text built to make a pattern slow, hidden or encoded instructions.
- Does not control the host's tool registry (what each tool can do), its clock, its list of agents, its credential store, or the bookkeeping of what the agent has read. **The host is assumed to keep that bookkeeping honestly.**

## Attacks, controls and what they cost the defender

| Attack | Why it works | Control | Cost to the defender | Signal | Tests |
| --- | --- | --- | --- | --- | --- |
| Indirect prompt injection reaching a dangerous tool | A model cannot tell data from instructions, so a page can tell the agent to run a script | A **taint gate** over *exposure*: once untrusted content is in the agent's scope, execution is blocked, and mail, posts and writes need a person (or are blocked if private data was also read) | One table lookup per call. The gate does not read the content | `untrusted_to_privileged`: critical for block, high for approval, low for a warning | `attacks.test.ts` (shell after a fetched page; a mislabelled page; 255 trusted spans around one untrusted one); range `agent-injection-001`, `agent-untrusted-sink-001` |
| Laundering the content through a paraphrase | Matching the page's text against the arguments is defeated by rewriting | The gate never matches content: it asks only what the agent was *exposed to* | None extra | `untrusted_to_privileged` | `attacks.test.ts` (acting on a summary the module never saw); range `agent-injection-002` |
| The lethal trifecta: untrusted content, private data and a way out | Any two are usually survivable; all three are how private data leaves | The gate escalates mail and posts from "ask a person" to block once private data is in scope | None extra | `untrusted_to_privileged`, critical | `attacks.test.ts` (the trifecta); range `agent-trifecta-001` |
| A credential used for more than it grants | Agents are given broad tools and narrow credentials, and nothing checks the second | A **delegation verifier** checks the tool, the sinks, the destination host, the taint level, the expiry and the audience. What the agent *claims* the credential grants is ignored | One port call per call | `scope_exceeded` (`check: delegation`, with the caveat that denied) | `attacks.test.ts` (reader for the shell; writer for the shell; a host that only looks like the allowed one; no destination); range `agent-scope-001`, `agent-scope-002` |
| A forged, unknown, missing or expired credential | A name with the wrong secret, or no credential, is still a request | The verifier refuses all four. A call with **no credential** is no authority, for a read-only tool as much as for a shell | As above | `scope_exceeded` | `attacks.test.ts` (wrong secrets of several lengths; names every object has, such as `__proto__`; expiry); range `agent-credential-001`, `agent-credential-002` |
| An agent doing another agent's job | A genuine, broad credential is in the wrong hands | A **principal directory** checks that this agent may use this tool at all, whatever credential it holds | One port call per call (skipped, and `health` says so, if no directory is configured) | `scope_exceeded` (`check: principal`) | `attacks.test.ts` (an agent with no shell holding an administrator's credential; an unknown agent); range `agent-principal-001` |
| Text written to take over the model | The attack needs no dangerous tool in this call: it plants the instruction for a later one | A heuristic **classifier** over untrusted text, combining *different kinds* of sign: an override of instructions, forged chat markup, a command, a request to send secrets out, a request to hide from the user | Linear in the text, capped at 32 768 characters per call | `injection_suspected`, medium, with the score | `classifier.test.ts`; `attacks.test.ts`; range `agent-injection-001` |
| Instructions hidden from the reader | A person reviewing a page sees an innocent sentence; the model reads the rest | The classifier folds full-width forms, reads past zero-width characters (as joiners and as spaces), decodes Unicode tag characters and base64 | Decoding is bounded: three base64 runs, 4 096 characters each | `injection_suspected` (`hidden_text`, `hidden_characters`, `encoded_text`) | `classifier.test.ts` (obfuscation); range `agent-smuggling-001`, `agent-smuggling-002` |
| A malformed or hostile call | A checker that cannot read a call may treat it as harmless | Every field is validated and **every array is bounded** (zod 4.6.6 stops an oversized array before parsing it, but only when the schema has a limit: [ADR 0007](../adr/0007-zod-4.md)). What cannot be read is **not allowed** | A million wrong-typed spans are refused in a few milliseconds | `call_unvettable`, high | `call.test.ts`; `attacks.test.ts` (prototype keys, ten thousand keys, deep nesting, a million spans); range `agent-malformed-001` |
| Making a checker fail | A port that is down, slow or returns nonsense | Fail closed about the call (below) | A timer per port | `call_unvettable`, high (medium for the classifier) | `module.test.ts` (throws, rejects, hangs, invalid verdicts) |
| Text built against the classifier's own patterns | A security tool that can be made to hang is a way to take the host down | Every pattern has capped gaps and no nested repetition, and input is capped. The tests time worst cases for every family | Worst case measured here: about 3 ms at the full 32 KiB (best of five runs over 17 hostile shapes) | none | `classifier.test.ts` (worst-case input) |

## How its signals meet the shipped policy

The `agent` weight in `policy.yaml` is 1.0, so a weighted score is the raw score.

| Signal | Raw score | Rule that fires | Action |
| --- | --- | --- | --- |
| `untrusted_to_privileged`, the gate blocks (or offers quarantine) | 0.95 (0.9) | `critical-block` | block |
| `untrusted_to_privileged`, the gate wants approval | 0.8 | `agent-untrusted-approval-challenge` | challenge |
| `untrusted_to_privileged`, the gate allows with a warning | 0.3 | none | allow (audited) |
| `scope_exceeded` | 0.9 (delegation), 0.85 (principal) | `agent-scope-exceeded-block` | block |
| `call_unvettable`, high | 0.8 | `agent-call-unvettable-block` | block |
| `call_unvettable`, medium (the classifier failed) | 0.5 | `any-throttle` | throttle |
| `injection_suspected`, score 0.8 or more | the classifier's | `agent-injection-challenge` | challenge |
| `injection_suspected`, score 0.5 to 0.8 | the classifier's | `any-throttle` | throttle |

A **challenge** is how a decision asks a person: the host parks the call and asks. A **block** cancels it. Nothing in either reaches the agent but a decision id.

## Design decisions

- **Exposure, not content.** The gate asks what the agent has read, not whether this call's arguments resemble it. That is the lesson of taint-tracked-tool-broker: tracking content is defeated by "summarise this page, then act on the summary".
- **The gate is the safety boundary; the classifier is a signal source.** The classifier reads English, can be paraphrased around, and flags some text that merely discusses injection. Nothing depends on it to stop a dangerous call.
- **Independent evidence adds; overlapping evidence does not.** Signs are grouped into families (instructions, forged markup, commands, sending data out, hiding from the user, addressing the model, hiding the text). A family alone is capped below the reporting threshold, so an install guide that pipes a script to a shell, or a mail that says "send your feedback to support@...", is not reported. Two different kinds are. Text hidden in invisible characters is the one sign that counts alone.
- **Tool capabilities come from the host's registry, never from the agent.** Otherwise an agent could call a shell a harmless tool.
- **No credential is no authority**, for a tool that is no sink too.
- **Fail closed about what it was asked** ([ADR 0002](../adr/0002-fail-open-registry-fail-closed-detectors.md)). A call that cannot be read, or a check that could not be made, is `call_unvettable` at high severity, not an allow. A classifier that failed is medium: it is not the boundary. Each port has a deadline (100 ms by default) shorter than the registry's budget, so the module fails closed before the registry fails open.
- **Evidence is hashes and names, never text.** No span text, token, argument or claimed scope reaches a signal; a port's error is reported by name, never by message. The same is checked on what the pipeline records.
- **The agent is told nothing.** `mitigate` hands the host `deny(decisionId)` for an enforced block and `requireApproval(decisionId)` for an enforced challenge. It does not hand over why.
- **Stateless.** Nothing is kept from one call to the next, so there is nothing to evict, fill or lose on a restart. What the agent was exposed to is what the host says in `provenance`.
- **A web page is untrusted whatever it is labelled.** A host that labels one `trusted` has blinded the gate without meaning to. This is configurable (`untrustedSources`).

## Configuration

`createAgentModule(ports, config)`. Every key has a finite default.

| Key | Default | What it bounds |
| --- | --- | --- |
| `maxScanChars` | 32 768 | Untrusted text the classifier reads per call, across all spans |
| `injectionMinScore` | 0.5 | The lowest classifier score that becomes a signal |
| `maxInjectionSignals` | 3 | Signals one call may produce, highest scores first |
| `portTimeoutMs` | 100 | How long any port may take. Keep it below the registry's budget for the module |
| `untrustedSources` | `["web"]` | Sources untrusted whatever their label |

## What the host must do

1. **Keep the bookkeeping honestly.** `provenance` is every span that entered the agent's context in this scope, each labelled by where it came from. Anything the agent did not get from the user or the platform is `untrusted`. **The module believes these labels** (except for `web`): a file labelled `trusted` that is not defeats the gate.
2. **Take each tool's capabilities from its own registry.** Treat a tool that is not registered as the most dangerous kind.
3. **Pass the credential the agent presents** (id and token), and for a network tool the **destination host**, found by the host and not by the agent. A restriction that cannot be checked is not met.
4. **Pass a span's `text` once**, on the call that first carries it. Later calls carry only its hash. A flagged page is then reported when it arrives, and the gate goes on gating for as long as it is in scope; passing the text on every call reports the same page on every call.
5. **Give it the host's clock** (`ctx.now`).
6. **Ask before running the tool**, and apply the decision. `deny` cancels the call. `requireApproval` is where the host parks it and asks a person; the module does not implement that flow.
7. **Wire real adapters.** The stand-ins are for tests and the range. A host that ships them has shipped a fixed table of credentials.
8. **Roll out in shadow mode** and read the audit log: `reasons[].rule` is the rule that fired.

## Known gaps and residual risk

- **Never run against the real systems.** `StandInTaintGate` reproduces the broker's documented default matrix (v1.5.0) as behaviour; it is not the library, and no test compares the two yet. The delegation verifier and the principal directory stand in for systems whose real behaviour has not been exercised here. The range tests this module's judgement of a call, not those systems.
- **The host's labels are believed.** A source other than `web` that the host calls trusted is trusted (`attacks.test.ts`, "gap: relies on the host's label"). Name the source in `untrustedSources` to stop believing it.
- **No memory across calls.** The module cannot see an attack spread over calls except through the provenance the host gives it.
- **The classifier has gaps, and they are documented and tested, not range scenarios** (the strict range gate fails on any technique nothing catches, [ADR 0003](../adr/0003-range-grading-rules.md)):
  - It reads English: the same order in Spanish is not reported.
  - Signs add up **within a span**: two halves of an attack in two spans, each below the threshold, are not.
  - It reads only `maxScanChars` of untrusted text per call: a payload behind enough filler is never read. The gate does not care, because it never read the page either.
  - Homoglyphs, leetspeak and a plain paraphrase are not handled.
  - It will report some text that is about injection and not an instance of it. The range's benign controls are 21 hand-written scenarios, a handful of them texts chosen to look like attacks. That is not a measured false-positive rate on real content.
- **Failing closed has a cost.** In enforce mode an outage of the taint gate, the verifier or the directory blocks calls until it is back.
- **A hung port is not cancelled.** A port that overruns its deadline is reported and left running. One that hangs on every call leaks a promise per call.
- **Approval is the host's.** The module asks for a person; it does nothing about a person who approves everything they are shown, and an attacker who can cause many approval requests is attacking that person.
- **Delegation tokens pass through.** The module hands the token to the verifier and never logs it, but what an adapter does with it is the adapter's.
- **Run on Linux with Node 22** (22.23 here), and in CI on Linux and Windows with Node 22 and 24, where it passed on the module's pull request (2026-12-09). macOS has not been run.

## Out of scope

The model itself (alignment, fine-tuning, output filtering), sandboxing the tools, authenticating the human, network egress filtering, and anything that does not pass through the host before a tool runs.

## Operating it

- `health()` reports each port and says when a check is not configured. A port that is down shows as `call_unvettable` signals, not as silence.
- Read `evidence.check` on a `call_unvettable` signal: `call_shape`, `taint`, `delegation`, `principal` or `injection`.
- A rising number of `scope_exceeded` signals whose `reason` says the credential is unknown or its secret is wrong is someone guessing or forging credentials; an expired one is a credential that needs renewing. (The reasons are the stand-in verifier's: `unknown_credential`, `bad_signature`, `expired`. A real verifier's will differ.)
- Promote rules one at a time, as the policy allows. The rule most likely to need watching is `agent-injection-challenge`, because it rests on the classifier.

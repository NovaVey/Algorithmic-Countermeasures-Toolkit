# Architecture decision records

Short records of decisions that shaped the code and that someone would otherwise have to rediscover. Each states the context, the decision and what follows from it, including the costs. A decision is changed by a new record that supersedes the old one, not by editing history; fix errors of fact in place.

| # | Decision |
| --- | --- |
| [0001](0001-package-layering.md) | Package layering, enforced by lint |
| [0002](0002-fail-open-registry-fail-closed-detectors.md) | The registry fails open; detectors fail closed about what they were asked |
| [0003](0003-range-grading-rules.md) | How the range grades a module |
| [0004](0004-zod-3-and-source-only-packages.md) | zod 3, and packages consumed as TypeScript source (superseded by 0007) |
| [0005](0005-policy-semantics-and-shadow-mode.md) | Policy semantics: the strictest rule wins, and shadow mode is per rule |
| [0006](0006-abuse-state-is-per-process.md) | mod-abuse keeps its state in the process, and its challenges carry their own proof |
| [0007](0007-zod-4.md) | zod 4, with packages still consumed as TypeScript source |
| [0008](0008-mod-agent-ports.md) | mod-agent reaches the taint broker, the delegation chain and the principal graph through ports |

Status line: `accepted`, `superseded by NNNN`, or `deprecated`. The date is when the record was written, not when the decision was first made in code.

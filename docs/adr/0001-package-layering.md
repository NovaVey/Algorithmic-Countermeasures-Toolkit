# 0001. Package layering, enforced by lint

Status: accepted (recorded 2026-12-08)

## Context

The plan says every module talks to the core only through the shared contracts, and that `mod-*` packages may import `contracts` and nothing else from this repo. A rule kept by convention lasts until the first module needs one helper from `core`.

The rule also protects something. A module that can see the policy, or another module's signals, can be tuned to pass the rules instead of reporting what it observed, and the range can no longer say which module made a catch.

## Decision

Four layers. Each may import only from the layers below it:

| Layer | May import from this repo |
| --- | --- |
| `contracts` | nothing |
| `core` | `contracts` |
| `mod-*` | `contracts` |
| `range`, `tools` | any package, through its entry point only |

The rule is checked twice:

- **`eslint.config.js`** restricts imports per layer. For `contracts`, `core` and `mod-*` it also forbids the ways of loading code that an import check cannot see: dynamic `import()`, `require()`, inline `import()` types, `import x = require()`, and a relative path that climbs out of the package (`../../`).
- **`tools/test/boundaries.test.ts`** lints snippets of source as if they lived in each layer and asserts which are rejected and which are allowed. It also checks that every directory under `packages/` is covered by a rule (a `mod-*` that does not exist yet is covered by the pattern), and that each `package.json` declares only the dependencies its layer allows, not just imports that match.

## Consequences

- A module cannot read the policy, call the engine or import another module. Anything two modules both need goes into `contracts` or is written twice. So far nothing has needed sharing.
- Evidence is redacted in two places. A module redacts what it emits, and `core`'s registry redacts the evidence of every signal it accepts, before the policy or the audit log sees it. The second copy exists because a module may not import `core`'s redactor.
- The registry also drops any signal whose `module` is not the module that returned it, so a module cannot borrow another module's policy weight.
- This is a lint, not isolation. Code can still be loaded in ways the rules do not name (a `createRequire` result bound to a name other than `require`, for one), and a module can still read files. The rules stop accidents and make a deliberate bypass visible in review.

# 0004. zod 3, and packages that are consumed as TypeScript source

Status: superseded by [0007](0007-zod-4.md) (recorded 2026-12-08). The decision to consume packages as TypeScript source is restated there and still stands.

## Context

The plan's schemas are written with zod, and its `Signal` has `evidence: z.record(z.unknown())`. That one-argument form is zod 3 syntax. Checked here against the `zod/v4` entry point that ships inside zod 3.25.76 (not against a 4.x release): `z.record(z.unknown())` builds without complaint and then throws a `TypeError` on the first `parse`.

The sibling repositories Control-Coverage-Range and taint-tracked-tool-broker depend on zod `^4.5.4`.

The packages are internal for now. Nothing is published, and a build step per package would add a place for `dist` to drift from `src`.

## Decision

- Every package that uses zod depends on `^3.25.76`: contracts, core, both modules and the range.
- Every package is `private`, and its `exports` points at `./src/index.ts`. There is no build step. vitest and `tsx` run the TypeScript directly, and `tsc --noEmit` at the root typechecks everything with `strict`, `noUncheckedIndexedAccess` and `verbatimModuleSyntax`.

## Consequences

- Schema objects are not shared across the two zod majors. Data crosses to the zod 4 repositories as JSON, and each side validates it with its own schemas.
- Moving to zod 4 can be gradual, because 3.25.x also exports `zod/v4`. It would at least mean rewriting the one-argument `z.record` in `Signal.evidence`. Other differences have not been assessed.
- Nothing here can be installed from a registry as it stands. Publishing needs a build step and compiled `exports`. Until then, a consumer must be able to load `.ts` files (tsx, vitest or a bundler).

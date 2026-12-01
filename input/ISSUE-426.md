**Related:** #423, #430 (spec-gap register), #432 (Python track), VERIFY-ORDER-001

### Problem

`docs/spec/test-vectors/authorization-precedence-v1.json` (15 cases) is normative, but only the TypeScript reference executes it. VERIFY-ORDER-001 can reach TESTED, INTEGRATION_TESTED and ADVERSARIAL_TESTED with TypeScript evidence. CONFORMANCE_TESTED needs an independent runtime: the single reference sequence (`verification-v1.md` §5) has never been implemented by someone working from the spec alone.

### Proposed change

Independent AuthorizationV1 verifiers that follow `verification-v1.md` §5, written from the normative text only. Two tracks, independent of each other:

| Track | Implementer | Where | Status |
|---|---|---|---|
| Go | open, help wanted | this repository | not started |
| Python | RagLeap | `ragleap/ragleap-core` | v0 scope agreed, #432 |

The two implementations must not read each other's code, nor the TypeScript reference.

### Base

`oxdeai/oxdeai@e288167`. Spec changes during this work go through #430. Re-pin only by agreement.

### The rule

Implement from `docs/spec/**`, `SPEC.md` §11 (key sets, until it moves under `docs/spec`, see #430 SG-012), and the locked vectors in `docs/spec/test-vectors/` only.

Do not read: `packages/`, `go-harness/`, `python-harness/`, `scripts/`, or any other verifier or harness posted in this repository or its issues. This includes canonicalization: implement it from `canonicalization-v1.md`.

If the spec is unclear, ambiguous or wrong, check #430 and add an entry with the section reference and the fail-closed reading you chose. That is a valid result, not a failure. Gaps are resolved in the spec, never by pointing at code.

### What to read

- `docs/spec/verification/verification-v1.md`: §5 (the 16-step sequence), §4.3 (replay), §9.1 (verdict and determining code)
- `docs/spec/artifacts/authorization-v1.md`: the artifact, both signature encodings, §10.1 (the registered `AUTH_*` codes)
- `docs/spec/core/canonicalization-v1.md`
- `SPEC.md` §11: key sets, currently outside the normative perimeter (#430, SG-012)
- Vectors: `canonicalization-v1.json`, `authorization-v1.json`, `authorization-precedence-v1.json`, `authorization-wire-encoding-v1.json`. In the precedence and wire corpora, each case has `artifact`, `options` (merged over the top-level `verifier_options`) and `expected`. `authorization-v1.json` states its expectations in PEP vocabulary, mapped to `AUTH_*` codes by `authorization-v1.md` §14, with no step and no verifier options (#430 SG-013, SG-014). Embedded keys are test keys only.

### Acceptance (both tracks)

1. For every in-scope case: same verdict and same determining code as the vector's `expected`. A mismatch is classified as an implementation bug, a reference bug, or a spec gap (with a #430 entry).
2. Out-of-scope cases are reported as NOT_SUPPORTED, never PASS.
3. One command runs every in-scope corpus from a clean clone, and a table per corpus: case id, verdict, determining code, step, match or mismatch.
4. An independence declaration: the inputs read, and a public commit history.
5. Differential against the reference (`verifyAuthorization` with `reportPrimaryReasonCode`) is reported as additional evidence, not as the acceptance criterion.

### Go track

- Scope: verification only (parse, issuer and key resolution, Ed25519, expiry, audience, policy, intent binding, replay as an input set). Out of scope: issuing, gateway, network, persistence.
- Corpora: precedence and wire-encoding, then authorization-v1 and canonicalization.
- Done: a small Go package and a runner; 15/15 precedence cases. Wiring the runner into `pnpm test:vectors:go` (`scripts/conformance/run.mjs`) happens after acceptance, by a maintainer or in a separate PR, so the implementation itself never reads `scripts/`.

### Python track (RagLeap)

Tracked in #432: scope, inputs and acceptance criteria for v0.
**Related:** #423, #430 (spec-gap register), #432 (Python track), VERIFY-ORDER-001

### Problem

`docs/spec/test-vectors/authorization-precedence-v1.json` (15 cases) is normative, but only the TypeScript reference executes it. VERIFY-ORDER-001 can reach TESTED, INTEGRATION_TESTED and ADVERSARIAL_TESTED with TypeScript evidence. CONFORMANCE_TESTED needs an independent runtime: the single reference sequence (`verification-v1.md` §5) has never been implemented by someone working from the spec alone.

### Proposed change

Independent AuthorizationV1 verifiers that follow `verification-v1.md` §5, written from the normative text only. Three tracks, independent of each other:

| Track | Implementer | Where | Status |
|---|---|---|---|
| Go | open, help wanted | this repository | not started |
| Python | RagLeap | `ragleap/ragleap-core` | v0 scope agreed, #432 |
| Rust | GendByteMaster | implementer's own repository | scope and timeline pending confirmation in this issue |

No implementation may read another track's code, nor the TypeScript reference.

### Base

`oxdeai/oxdeai@e288167`. Spec changes during this work go through #430. Re-pin only by agreement.

### The rule

Implement from `docs/spec/**`, `SPEC.md` §11 (key sets, until it moves under `docs/spec`, see #430 SG-012), and the locked vectors in `docs/spec/test-vectors/` only.

Do not read: `packages/`, `go-harness/`, `python-harness/`, `scripts/`, or any other verifier or harness posted in this repository, in its issues, or in another track. This includes canonicalization: implement it from `canonicalization-v1.md`.

If the spec is unclear, ambiguous or wrong, check #430 and add an entry with the section reference and the fail-closed reading you chose. That is a valid result, not a failure. Gaps are resolved in the spec, never by pointing at code.

### AI-assisted tooling

AI coding tools are allowed on every track. Independence is about what the implementation is derived from, not how it is typed. The rule above applies to the tools exactly as it applies to the implementer:

- The agent's workspace contains only the allowed inputs at `e288167` (sparse checkout or copy of `docs/spec/**`, `SPEC.md` and the vector files). Never a full clone of `oxdeai/oxdeai`.
- Web and GitHub access for the agent is disabled, or restricted so it cannot reach the excluded paths, other tracks, or this repository's issues beyond #426, #430 and the track's own issue.
- The independence declaration lists the tools and models used and how the workspace was restricted.

Known limit: this repository is public, so a model may have seen the reference in training. This cannot be excluded and is declared, not disqualifying. The vectors and cross-track agreement are the test.

### What to read

- `docs/spec/verification/verification-v1.md`: §5 (the 16-step sequence), §4.3 (replay), §9.1 (verdict and determining code)
- `docs/spec/artifacts/authorization-v1.md`: the artifact, both signature encodings, §10.1 (the registered `AUTH_*` codes)
- `docs/spec/core/canonicalization-v1.md`
- `SPEC.md` §11: key sets, currently outside the normative perimeter (#430, SG-012)
- Vectors: `canonicalization-v1.json`, `authorization-v1.json`, `authorization-precedence-v1.json`, `authorization-wire-encoding-v1.json`. In the precedence and wire corpora, each case has `artifact`, `options` (merged over the top-level `verifier_options`) and `expected`. `authorization-v1.json` states its expectations in PEP vocabulary, mapped to `AUTH_*` codes by `authorization-v1.md` §14, with no step and no verifier options (#430 SG-013, SG-014). Embedded keys are test keys only.

### Acceptance (all tracks)

1. For every in-scope case: same verdict and same determining code as the vector's `expected`. A mismatch is classified as an implementation bug, a reference bug, or a spec gap (with a #430 entry).
2. Out-of-scope cases are reported as NOT_SUPPORTED, never PASS.
3. One command runs every in-scope corpus from a clean clone, and a table per corpus: case id, verdict, determining code, step, match or mismatch.
4. An independence declaration: the inputs read, the AI tools used (if any) and how their workspace was restricted, and a public commit history.
5. Differential against the reference (`verifyAuthorization` with `reportPrimaryReasonCode`) is reported as additional evidence, not as the acceptance criterion.

### Go track

- Scope: verification only (parse, issuer and key resolution, Ed25519, expiry, audience, policy, intent binding, replay as an input set). Out of scope: issuing, gateway, network, persistence.
- Corpora: precedence and wire-encoding, then authorization-v1 and canonicalization.
- Done: a small Go package and a runner; 15/15 precedence cases. Wiring the runner into `pnpm test:vectors:go` (`scripts/conformance/run.mjs`) happens after acceptance, by a maintainer or in a separate PR, so the implementation itself never reads `scripts/`.

### Python track (RagLeap)

Tracked in #432: scope, inputs and acceptance criteria for v0.

### Rust track

- Hosted in the implementer's own repository, under a permissive license declared from the first commit. The name must not suggest an official OxDeAI implementation.
- Scope: same as the Go track (verification only).
- First milestone: 15/15 precedence cases, one command from a clean clone, and the independence declaration.
- A dedicated tracking issue is opened once scope and timeline are confirmed here.

### Security

If something looks like a vulnerability in an implementation rather than a spec gap, email security@oxdeai.dev. Do not post it here or in #430.

### Falsification criteria

Invalid if a verifier written from the spec alone already executes `authorization-precedence-v1.json` at `e288167`. The spec claim fails if two verifiers that follow §5 produce different determining codes for one case.

Comment here before starting a new track, so that two people do not duplicate the work.


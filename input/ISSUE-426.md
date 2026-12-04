**Related:** #423, #430 (spec-gap register), #432 (Python track), #447 (SG-013), VERIFY-ORDER-001

### Problem

`docs/spec/test-vectors/authorization-precedence-v1.json` (15 cases) is normative, but only the TypeScript reference executes it. VERIFY-ORDER-001 can reach TESTED, INTEGRATION_TESTED and ADVERSARIAL_TESTED with TypeScript evidence. CONFORMANCE_TESTED needs an independent runtime: the single reference sequence (`verification-v1.md` §5) has never been implemented by someone working from the spec alone.

### Proposed change

Independent AuthorizationV1 verifiers that follow `verification-v1.md` §5, written from the normative text only. Tracks, independent of each other:

| Track | Implementer | Where | Status |
|---|---|---|---|
| Go | @holistis | `holistis/oxdeai-go-verifier` (Apache-2.0) | first milestone met: 47/48 at `a31fc1f` on base `e288167`, reproduced; expected 48/48 at `65719d4` (SG-013), re-run pending |
| Java (JVM) | @kawal393 | `kawal393/oxdeai-java-verifier-independent` | first milestone met: 48/48 at `7e1251b` on base `e288167`, reproduced; rule 5 on the nested encoding pending (SG-013), re-run at `65719d4` pending |
| Python | RagLeap | separate repository, named in #432 | v0 scope agreed, #432 |
| Rust | open, help wanted | implementer's own repository | not started |

No implementation may read another track's code, nor the TypeScript reference.

### Base

`oxdeai/oxdeai@65719d4`, re-pinned from `e288167` after SG-013 (#447). Between the two, only `docs/spec/artifacts/authorization-v1.md` and `docs/spec/test-vectors/authorization-v1.json` changed. Spec changes during this work go through #430. Re-pin only by agreement.

### The rule

Implement from `docs/spec/**`, `SPEC.md` §11 (key sets, until it moves under `docs/spec`, see #430 SG-012), and the locked vectors in `docs/spec/test-vectors/` only.

Do not read: `packages/`, `go-harness/`, `python-harness/`, `scripts/`, or any other verifier or harness posted in this repository, in its issues, or in another track. This includes canonicalization: implement it from `canonicalization-v1.md`.

If the spec is unclear, ambiguous or wrong, check #430 and add an entry with the section reference and the fail-closed reading you chose. That is a valid result, not a failure. Gaps are resolved in the spec, never by pointing at code.

### AI-assisted tooling

AI coding tools are allowed on every track. Independence is about what the implementation is derived from, not how it is typed. The rule above applies to the tools exactly as it applies to the implementer:

- The agent's workspace contains only the allowed inputs at the pinned base (sparse checkout or copy of `docs/spec/**`, `SPEC.md` and the vector files). Never a full clone of `oxdeai/oxdeai`.
- Web and GitHub access for the agent is disabled, or restricted so it cannot reach the excluded paths, other tracks, or this repository's issues beyond #426, #430 and the track's own issue.
- The independence declaration lists the tools and models used and how the workspace was restricted, including whether the restriction was enforced or only instructed.

Known limit: this repository is public, so a model may have seen the reference in training. This cannot be excluded and is declared, not disqualifying. The vectors and cross-track agreement are the test.

### What to read

- `docs/spec/verification/verification-v1.md`: §5 (the 16-step sequence), §4.3 (replay), §9.1 (verdict and determining code)
- `docs/spec/artifacts/authorization-v1.md`: the artifact, both signature encodings, §10.1 (the registered `AUTH_*` codes)
- `docs/spec/core/canonicalization-v1.md`
- `SPEC.md` §11: key sets, currently outside the normative perimeter (#430, SG-012)
- Vectors: `canonicalization-v1.json`, `authorization-v1.json`, `authorization-precedence-v1.json`, `authorization-wire-encoding-v1.json`. In the precedence and wire corpora, each case has `artifact`, `options` (merged over the top-level `verifier_options`) and `expected`. `authorization-v1.json` states its expectations in PEP vocabulary, mapped to `AUTH_*` codes by `authorization-v1.md` §14, with no step and no verifier options (#430 SG-014; SG-013 applied in #447). Embedded keys are test keys only.

### Acceptance (all tracks)

1. For every in-scope case: same verdict and same determining code as the vector's `expected`. A mismatch is classified as an implementation bug, a reference bug, or a spec gap (with a #430 entry).
2. Out-of-scope cases are reported as NOT_SUPPORTED, never PASS.
3. One command runs every in-scope corpus from a clean clone, and a table per corpus: case id, verdict, determining code, step, match or mismatch.
4. An independence declaration: the inputs read, the AI tools used (if any) and how their workspace was restricted, and a public commit history.
5. Differential against the reference (`verifyAuthorization` with `reportPrimaryReasonCode`) is reported as additional evidence, not as the acceptance criterion.

### Track scope (Go, Java, Rust)

- Hosted in the implementer's own repository, under a permissive license declared from the first commit. The name must not suggest an official OxDeAI implementation.
- Scope: verification only (parse, issuer and key resolution, Ed25519, expiry, audience, policy, intent binding, replay as an input set). Out of scope: issuing, gateway, network, persistence.
- Corpora: precedence and wire-encoding, then authorization-v1 and canonicalization.
- First milestone: 15/15 precedence cases, one command from a clean clone, and the independence declaration.
- Wiring a runner into this repository's conformance scripts happens after acceptance, by a maintainer or in a separate PR, so the implementation itself never reads `scripts/`.

### Python track (RagLeap)

Tracked in #432: scope, inputs and acceptance criteria for v0.

### Status

The falsification condition below was met once: Go and Java gave two determining codes for `auth-expiry-wins-over-expires-at`. The cause was a conflict between `authorization-v1.md` §14 and Expiry field resolution rule 5. It was decided in the spec (#430, SG-013: `AUTH_SIGNATURE_INVALID` at step 5), not in either implementation, and merged in #447 (`65719d4`). VERIFY-ORDER-001 evidence is recorded once both tracks match at `65719d4`.

### Security

If something looks like a vulnerability in an implementation rather than a spec gap, email security@oxdeai.dev. Do not post it here or in #430.

### Falsification criteria

Invalid if a verifier written from the spec alone already executes `authorization-precedence-v1.json` at `e288167`. The spec claim fails if two verifiers that follow §5 produce different determining codes for one case.

Comment here before starting a new track, so that two people do not duplicate the work.

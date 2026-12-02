# oxdeai-go-verifier

An independent AuthorizationV1 verifier in Go. It was written from the normative text and the locked vectors only, for the Go track of oxdeai/oxdeai issue 426 (base commit e288167). It is not an official OxDeAI implementation.

A write-up of the run and what we learned from it is at https://tokenizen.nl/notes/we-wrote-a-verifier-from-the-spec. We wrote it ourselves, so read it as our account and check it against the commits and the public spec-gap register.

Scope is verification only: parse, issuer and key resolution, Ed25519, expiry, audience, policy, intent binding, and replay as an input set. Issuing, gateway, network and persistence are out of scope. Only the Go standard library is used. There are no external modules.

## Run it

From a clean clone, with Go 1.22 or newer (the runs below used Go 1.27.0 on Windows):

```text
go run ./cmd/verify-vectors
go test ./...
```

The first command checks the pinned input files against INPUT-MANIFEST.sha256, runs the four corpora, prints one table per corpus and a total, and exits 0 when every case is a match or a classified known finding. It exits 1 when a mismatch has no entry in KNOWN-FINDINGS.json, when a finding is stale, or when an input file differs from its pinned hash. It exits 2 when it cannot run.

Table columns: case id, verdict (ALLOW or DENY, or OK or ERROR for canonicalization), determining code, step, expected, result. A match needs the same verdict and the same determining code as the vector. The step column is the step this verifier decided at. When the corpus names a step and it differs, the result says "match (step differs)". That has not happened.

## Results

These numbers come from `go run ./cmd/verify-vectors` and are asserted by `TestLockedCorpora` in internal/vectors, so the test fails when they drift.

| Corpus | Cases | Match | Mismatch | NOT_SUPPORTED |
|---|---|---|---|---|
| authorization-precedence-v1.json | 15 | 15 | 0 | 0 |
| authorization-wire-encoding-v1.json | 10 | 10 | 0 | 0 |
| authorization-v1.json | 12 | 11 | 1 | 0 |
| canonicalization-v1.json | 11 | 11 | 0 | 0 |
| Total | 48 | 47 | 1 | 0 |

The one mismatch is auth-expiry-wins-over-expires-at in authorization-v1.json. The vector expects DENY with AUTH_EXPIRED. This verifier denies with AUTH_SIGNATURE_INVALID at step 5. Both deny. The spec texts disagree on which code determines the result, so it is classified as a spec gap (G-01 in SPEC-GAPS.md), not as an implementation bug. I could not check whether the corpus value is a stale reference value, because I did not read the reference.

What the 47 matches do and do not show:

- The three valid artifact shapes (flat, nested with top-level alg and kid, Sift form) verify with real Ed25519 signatures, so the preimage, the domain prefix and both base64 alphabets are exercised by the vectors, not only by my tests.
- The precedence corpus is decided at steps 2, 4, 6, 7, 8, 9, 10, 11, 12, 13 and 14. No vector is decided at step 15 other than two cases in authorization-v1.json, and none at step 16. Replay (AUTH_REPLAY), the atomic consume, and "a failed binding leaves the id unconsumed" are covered by unit tests, not by vectors.
- authorization-v1.json gives no verifier inputs. The values used are my choices, listed in G-02. The result of those 12 cases depends on them.
- NOT_SUPPORTED is 0 in these corpora. The code path is covered by a unit test.

## What NOT_SUPPORTED means

A case is NOT_SUPPORTED when this verifier cannot judge it, for example a verifier option it does not know, a mode other than strict, requireSignatureVerification set to false, or an option of the wrong type. Such a case is listed as NOT_SUPPORTED with the reason. It is never counted as a match and never as a pass. The reason is that guessing a verdict for a configuration the spec does not define would hide a gap. Details are in G-10.

## Not done

- No differential run against the TypeScript reference. It was not read and is not available here, so this is not evidence offered.
- The other vector files named in the specs (pep-vectors-v1.json, delegation-vectors-v1.json, clock-semantics-verification.json) are not in the pinned inputs and were not run. Delegation and the PEP gateway are out of scope.
- The deprecated HMAC-SHA256 path is not implemented. An artifact with that alg is rejected with AUTH_ALG_UNSUPPORTED.
- Wiring the runner into the OxDeAI repository is left to a maintainer, as the issue says.
- Issue 430 was not consulted. SPEC-GAPS.md uses local identifiers.

## Layout

- cmd/verify-vectors: the runner.
- internal/canon: strict JSON parser, canonicalization-v1, and NFC.
- internal/verify: the 16 steps of verification-v1.md section 5.
- internal/vectors: corpus loading, tables, classification, manifest check.
- input: the pinned spec files and vectors, byte for byte. INPUT-MANIFEST.sha256 lists their hashes relative to input.
- KNOWN-FINDINGS.json: each mismatch with its class (implementation-bug, reference-bug or spec-gap).
- SPEC-GAPS.md: every gap, with the reading used.
- INDEPENDENCE.md: what was read, in what order, and how the work was restricted.
- tools/gen-nfc: generator for the Unicode tables (see below).

## About NFC

The Go standard library has no Unicode normalization and external modules are not allowed. internal/canon/nfc_tables.go is generated by tools/gen-nfc/gen_nfc.py from the Unicode data in a local Python interpreter (Unicode 15.0.0). It is checked in, so running the verifier needs no Python. The unit test TestNFCOracle compares the Go code with 4587 input and output pairs from the same data, including Hangul and blocked combining mark cases. To regenerate: `python -I tools/gen-nfc/gen_nfc.py`.

## Tests

`go test ./...` covers canonicalization (including the error codes and the byte order of keys), NFC, every verifier step, each pair of step defects (the earlier step must decide, 105 pairs), the replay and consume rules including a concurrent run, signature encoding edge cases, key resolution, option parsing, the runner, its exit codes (0, 1 for an unclassified mismatch, a stale finding or a changed input hash, 2 when it cannot run) and the NOT_SUPPORTED path. The verifier tests also pass with the race detector (`go test -race ./internal/verify`).

## License

Apache-2.0. See LICENSE.

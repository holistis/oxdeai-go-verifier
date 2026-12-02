# Independence declaration

This verifier was written from the normative text and the locked vectors of oxdeai/oxdeai at e288167 only. This file says what was read, what was not, in which order the work was done, and how the work was restricted.

## Inputs read

Everything below input/ and nothing else from the OxDeAI project. The sha256 values are those of INPUT-MANIFEST.sha256 (paths relative to input/). The runner recomputes them on every run and exits 1 if one differs.

| File | sha256 |
|---|---|
| ISSUE-426.md | 65b8a7eb48e828df9841744c74241cdca936c7c190075b4c0c294ef0424cd0eb |
| SPEC.md | ef6823127b2bb0a0f700c6625808e13003da9f70a089f4ad6c7727c309a6f916 |
| docs/spec/artifacts/authorization-v1.md | ae9e4a807052e137513a331d57876da3ee9ba26dcc98680c49db46aec5fbaefd |
| docs/spec/core/canonicalization-v1.md | 0ab7b1afad65194d6faedf4c140dcd892214606e855b30b28f4e0e83e5b6ec75 |
| docs/spec/test-vectors/authorization-precedence-v1.json | a1e2d682a9926f9100f81e5c9afc8693bce9885c7cb64f35b812e5905f0fdd20 |
| docs/spec/test-vectors/authorization-v1.json | 0ba9761e1c31badffb21de7f5746a0b4f588c6ebc2d7113c024738448538961d |
| docs/spec/test-vectors/authorization-wire-encoding-v1.json | ad8a1d2573ded7617753f1b39040484607aade737b34dc4fe9c0fbe409c22eb7 |
| docs/spec/test-vectors/canonicalization-v1.json | 0483ce636f97f69b19a854700535d8fab6bfd8c9ec1f9d3a56423a4fa29cbe82 |
| docs/spec/verification/verification-v1.md | 232b2a5ae118b6af8e7b784e0ae0a4075e442fba8b609b5fe2cc533aaceee962 |

Checked on 2026-12-02, after the code was finished: the eight files above other than ISSUE-426.md were compared by sha256 with the same paths in oxdeai/oxdeai at e288167 and are byte-identical. On current main the seven files under docs/spec are byte-identical too. SPEC.md differs on main; only section 11 was read here. The result in this repository was not re-run on main.

Read in full: ISSUE-426.md, verification-v1.md, authorization-v1.md, canonicalization-v1.md, the four vector files. From SPEC.md only section 11 (KeySet and key rotation, lines 892 to 1040) was read in full. Its section headings were listed to find that section. Other parts of SPEC.md were not read.

## Not read

- packages/, go-harness/, python-harness/, scripts/ of the OxDeAI project, and the TypeScript reference.
- Any other verifier or harness, in this repository, in its issues, or in another track.
- Issue 430 and every issue other than the text of 426 in input/ISSUE-426.md. The spec-gap entries use local identifiers for that reason.
- While the code was written, nothing was fetched from the network by the session that wrote it: no web search, no GitHub access, no package download. The Go build uses the standard library only. The input files themselves were fetched beforehand by the repository owner, one file at a time (see "Workspace" below).
- After the code and the first run were finished (2026-12-01), issue 426 and issue 430 were read on 2026-12-02, at the maintainer's request, to file the gaps. After that reading one change was made to the verifier code, a fail-closed fix described under "Facts about the work" below. Nothing else in the verifier or the canonicalization was changed.

## Other material used

- The Go toolchain and standard library (crypto/ed25519, crypto/x509, encoding/pem, encoding/base64, crypto/sha256, encoding/json).
- The Unicode data inside a local Python 3.12 interpreter, to generate the NFC tables (tools/gen-nfc). It is general Unicode data. It contains nothing from OxDeAI.
- The Apache-2.0 license text in LICENSE was copied from the license file of an unrelated package that was already installed on the machine. It contains nothing from OxDeAI.
- Test keys: the public keys embedded in the vectors (marked test keys only in the corpora), and one fixed seed used by the unit tests.

## Order of work

The commit history is the record. In order (run `git log --reverse` to see it):

1. Add pinned spec inputs and hash manifest. The inputs went in before any code.
2. Add Apache-2.0 license and Go module.
3. Add NFC normalization with generated Unicode tables.
4. Add strict JSON parser and canonicalization-v1 serializer. The canonicalization vectors were run after this step, before the verifier existed.
5. Add AuthorizationV1 verifier following the 16 step sequence. Written from verification-v1.md section 5 and authorization-v1.md.
6. Add vector runner with per corpus tables and classified findings. The first run of all corpora gave 47 of 48 matches. The one mismatch is G-01.
7. Add unit tests for the verifier and the vector runner.
8. Tighten tests after mutation checks.
9. Document spec gaps and classify the one mismatch.
10. Make the runner testable and test its exit codes.
11. Documentation (README.md and this file).

Facts about the work that the history shows or that can be checked:

- No verifier or canonicalization code was changed after the first run of the corpora, with one exception made on 2026-12-02: a boundary that presents neither an action nor a state snapshot is now denied at step 15 (internal/verify/verify.go, bindBoundary, 7 added lines, and a test). It changes no corpus result (47 of 48 before and after). It was found when the gap entries were compared with #430 and the Java filing, and it is described in SPEC-GAPS.md G-03. Apart from that change, the non-test files of internal/canon and internal/verify are unchanged from step 5 on: `git diff d4e367d HEAD -- internal/verify internal/canon` shows test files and that one function.
- The mismatch was not tuned away. It was classified with a reasoned entry (G-01).
- The unit tests and a set of hand made mutations of the code (swapped steps, changed boundaries, removed checks) were used to check that the tests fail when the code is wrong. Mutants that survived were either equivalent (a redundant explicit check that another check already covers) or led to a stronger test, and the tests were then tightened (steps 3 and 8).

## AI tooling

Required by the second version of ISSUE-426 (section "AI-assisted tooling").

- Tool and model: Claude Code, with the model Claude Sonnet 5.5. It wrote the code, the tests and these documents in this directory, on instruction of the repository owner.
- Workspace: the repository folder (an ordinary folder on the owner's Windows machine). It held the repository's own files and input/, which has the nine files listed above and nothing else from oxdeai/oxdeai. It was not a clone of oxdeai/oxdeai and not a sparse checkout. The spec and vector files were fetched one file at a time with the GitHub contents API at e288167 into a scratch folder by another session of the owner, and then copied into input/ (see NOTICE). ISSUE-426.md is the issue text as printed by gh issue view. On 2026-12-02 the owner's code folders on both drives were searched, six levels deep, for a clone of oxdeai/oxdeai (git remotes and folder names). None was found.
- Restriction: the session that wrote the code was told in its brief to read only input/ and not to use the network. That was an instruction. It was not enforced technically: the session's shell was not confined to that folder, and web tools were available that it did not use.
- The brief for that session was written by another session of the owner. On 2026-12-01 that session had read the public text of issue 426 (the body and the first six comments, shortened) and a short summary of the repository, and had run a broad GitHub keyword search that listed oxdeai/oxdeai among many results. It read no verifier or harness code. The owner also keeps general notes on the machine. Two of them mention the OxDeAI issue. The note index that is loaded into sessions does not mention OxDeAI, and the brief did not point to the notes. I cannot show what the writing session did or did not read beyond this; the commit history and the unchanged non-test files are the evidence.
- Known limit, as the issue says: the reference repository is public, so a model may have seen the reference in training. That cannot be excluded. I am not aware of any use of such knowledge, and every rule here is traceable to a sentence in the pinned texts or is listed as a gap.

## Public commit history

The repository is a normal git history with small commits. It has been public since 2026-12-01 at github.com/holistis/oxdeai-go-verifier.

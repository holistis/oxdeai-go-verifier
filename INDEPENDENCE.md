# Independence declaration

This verifier was written from the normative text and the locked vectors of oxdeai/oxdeai at e288167 only. This file says what was read, what was not, in which order the work was done, and how the work was restricted. The sections below up to "Public commit history" describe the writing and the first run at e288167. The last section, "Re-run at 65719d4", describes the re-run of 4 December 2026 at the new base; no verifier code was written for it.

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

## Re-run at 65719d4 (2026-12-04)

Why: on 2026-12-03 at 23:52 UTC the maintainer asked in issue 426 for the corpora to be re-run at base 65719d4 (SG-013 merged) and the result table to be posted.

### Inputs now

The same nine files as above, byte for byte from oxdeai/oxdeai at the full commit 65719d491263c0b78af104e55361c287212e65ed, except ISSUE-426.md, which is the current text of issue 426 (the maintainer edited it). The hashes are those of INPUT-MANIFEST.sha256; the runner recomputes them on every run.

| File | sha256 | Against the pin at e288167 |
|---|---|---|
| ISSUE-426.md | f6e674df409f7a1e00dce2f2170f771d7f22cad2f88deb719920d63c29a26519 | text edited by the maintainer |
| SPEC.md | aa220c9133984ee9c46ebd6c1ab2472e21f4430884e69e8f0998f222c402ce3e | differs, outside section 11 (see below) |
| docs/spec/artifacts/authorization-v1.md | dfe4c40e0be53ba0dcf743a0772c6ad17c058238a986d4c14cf6ac60f2d124c4 | differs (two passages) |
| docs/spec/core/canonicalization-v1.md | 0ab7b1afad65194d6faedf4c140dcd892214606e855b30b28f4e0e83e5b6ec75 | identical |
| docs/spec/test-vectors/authorization-precedence-v1.json | a1e2d682a9926f9100f81e5c9afc8693bce9885c7cb64f35b812e5905f0fdd20 | identical |
| docs/spec/test-vectors/authorization-v1.json | b0209a08f7d2c24779b1684a9d94527ea7f7dc906134abe917b0ae616749403b | differs (one vector) |
| docs/spec/test-vectors/authorization-wire-encoding-v1.json | ad8a1d2573ded7617753f1b39040484607aade737b34dc4fe9c0fbe409c22eb7 | identical |
| docs/spec/test-vectors/canonicalization-v1.json | 0483ce636f97f69b19a854700535d8fab6bfd8c9ec1f9d3a56423a4fa29cbe82 | identical |
| docs/spec/verification/verification-v1.md | 232b2a5ae118b6af8e7b784e0ae0a4075e442fba8b609b5fe2cc533aaceee962 | identical |

The maintainer's statement that only authorization-v1.md and authorization-v1.json changed under docs/spec is confirmed by these hashes. SPEC.md also differs. Its diff was computed and only the positions of the six changed blocks were looked at (lines 768 to 889 of the old file); they all lie before section 11, which starts at line 892 of the old file and at line 890 of the new one, and nothing after them changed, so section 11 (the only part read here) is byte-identical. The changed passages of SPEC.md were not read.

The diff of the two changed files under docs/spec was read in full: rule 5 of "Expiry field resolution" now says "in either signature shape (flat or nested)"; the paragraph before the table of section 14 now says that auth-expiry-wins-over-expires-at is determined by AUTH_SIGNATURE_INVALID at step 5 and also yields AUTH_EXPIRED; the vector description and its expected.error (EXPIRED before, INVALID_SIGNATURE now) changed accordingly.

### How the files were fetched and what else was read

- Each file was fetched one at a time with the GitHub contents API at the full commit above. Before that, the listing of docs/spec and of its four subdirectories (artifacts, core, test-vectors, verification) at that commit was read: names, sizes and git hashes only, to see which files exist there.
- Issues: the whole text of issue 426, including the comment of 2026-12-03 23:52 UTC that asks for this re-run, and the comment of 2026-12-03 23:39 UTC in issue 430 ("SG-013 implementation follow-up").
- Not read: pull request 447 (the maintainer says it also aligns the project's own corpus consumers, which is harness code), any other issue or pull request, any code of the project, the TypeScript reference, and the repositories of the other tracks. Nothing was cloned.

### Order of work

1. Fetch the files and compare their hashes with the pins (the table above).
2. Pin them in input/ and INPUT-MANIFEST.sha256, with no code change. First run: 48 of 48 match, 0 mismatch. The runner exits 1 only because KNOWN-FINDINGS.json still lists G-01, a finding that no longer occurs ("stale finding").
3. Empty KNOWN-FINDINGS.json. Adjust the tests that assumed one mismatch. The runner tests now build a copy of the input with the old expectation of that one vector put back (EXPIRED) to have a real mismatch for the exit code 1 case and the classified case.
4. Mutation check on the check at step 5 of rule 5: with the conflict never rejected the locked corpora and the tests fail; with it rejected only for nested signatures the locked corpora still give 48 of 48 and only the unit test case "flat differing alias" fails. That is G-16.
5. Update README.md, SPEC-GAPS.md and this file.

No non-test Go file changed in this re-run (internal/verify and internal/canon are as in ef6da34; `git diff ef6da34 HEAD -- cmd internal ':!*_test.go'` is empty).

### AI tooling

Same as above and still required by the second version of ISSUE-426: Claude Code with the model Claude Sonnet 5.5, on instruction of the repository owner. This session did the re-run and the documentation; it wrote no verifier code. Its shell and web tools were not confined to a folder, and the session had web and GitHub access, which it used for other matters of the owner on the same day as well. For the work on oxdeai/oxdeai it was instructed to fetch only the files listed above and to read only the issue texts listed above. That was an instruction and not a technical restriction. The session knew of the earlier work from the owner's notes.

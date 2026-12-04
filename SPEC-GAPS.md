# Spec gaps

Every entry below was found while implementing from the pinned inputs only (see INDEPENDENCE.md). Each has the section, what is unclear, the fail-closed reading this verifier uses, and the vector cases it touches.

Issue #430 (the spec-gap register) was not available to me: it is not part of the allowed inputs and I used no network. The identifiers here (G-01 and up) are local. Some entries may already exist in #430 and can be merged or dropped there. The issue text names SG-012 (key sets outside the normative perimeter) and SG-013 and SG-014 (no step and no verifier options in authorization-v1.json). G-02 and G-05 relate to those. On 2026-12-02, after the build, the entries were compared with #430 and with the filing of the Java track; where an entry already exists there, our filing in #430 says so.

At base e288167 only G-01 changed a result: it was the one mismatch in the four corpora. It is resolved at base 65719d4 (see the status at the end of G-01), and since then no entry changes a result. All other entries are readings that no vector contradicts, and they are listed so that a second implementation can compare its readings with these.

## G-01 Conflicting expiry fields: AUTH_SIGNATURE_INVALID or AUTH_EXPIRED

Sections: authorization-v1.md section 5 ("Expiry field resolution" rule 5), section 10.1, section 14 (the correspondence table and the paragraph before it); verification-v1.md section 5 step 5 and step 11, section 9.1.

What is unclear: the texts disagree on the determining code of an artifact that has both `expiry` and `expires_at` with different values and an expired `expiry`.

- Rule 5 and the code registry (section 10.1, "AUTH_SIGNATURE_INVALID | 2, 5, 10: ... conflicting expiry fields") assign AUTH_SIGNATURE_INVALID at step 5.
- Section 9.1 says the determining code is the code of the first failing step, in step order. Step 5 comes before step 11 (AUTH_EXPIRED), so the determining code is AUTH_SIGNATURE_INVALID.
- Section 14 maps the corpus value EXPIRED to AUTH_EXPIRED as the determining code for auth-expiry-wins-over-expires-at, and in the same paragraph says that case "also yields AUTH_SIGNATURE_INVALID" under rule 5. That reads AUTH_SIGNATURE_INVALID as the extra code and AUTH_EXPIRED as the determining one, which is the reverse of section 9.1.
- Rule 5 itself says an expired `expiry` "additionally yields AUTH_EXPIRED", which reads the other way again.

Chosen reading: step order wins (verification-v1.md section 5 says it governs). The verifier denies at step 5 with AUTH_SIGNATURE_INVALID. The verdict is DENY under every reading.

Affected: authorization-v1.json, case auth-expiry-wins-over-expires-at. Expected DENY AUTH_EXPIRED, got DENY AUTH_SIGNATURE_INVALID at step 5. Classified as spec-gap (KNOWN-FINDINGS.json). The corpus predates the v1.2 reordering, so the expectation may also be a stale reference value. I cannot tell which without the reference, which I did not read.

How to close it: either state in section 14 that this case is determined by AUTH_SIGNATURE_INVALID, or move the conflicting-expiry check behind step 11 in section 5.

Status at base 65719d4 (checked on 2026-12-04): resolved in the spec, in the direction of the chosen reading. Rule 5 now reads "If both fields are present and differ, in either signature shape (flat or nested): reject with AUTH_SIGNATURE_INVALID". The paragraph before the table in section 14 now says that auth-expiry-wins-over-expires-at "is determined by AUTH_SIGNATURE_INVALID at step 5" and also yields AUTH_EXPIRED, and the corpus expects INVALID_SIGNATURE for that case. The first run of this verifier on the new inputs, with the code unchanged, gives DENY AUTH_SIGNATURE_INVALID at step 5 and so matches. The entry stays as the record of what the texts said at e288167. KNOWN-FINDINGS.json is empty again.

## G-02 The authorization-v1.json corpus gives no verifier inputs

Sections: authorization-v1.md section 14 (error vocabulary paragraph), verification-v1.md section 4 and section 5 preconditions.

What is unclear: the file has a flat `keys` list (kid, alg, public_key_pem) and no `now`, no expected audience, no expected issuer, and no link from a key to an issuer. Step 8 needs an issuer key set. Step 11 needs `now`. Step 13 needs an audience. (Related to SG-013 and SG-014 named in the issue.)

Chosen reading, written down in internal/vectors/auth.go:

- now is 1712448050. The description of auth-expiry-wins-over-expires-at names it ("now=1712448050"). It is consistent with every other case: auth-expired has expiry 1712447100, all valid cases expire at 1712448600.
- expected audience is pep-gateway.local, the audience of every artifact in the file.
- all three keys form one key set for the issuer issuer-1, the only issuer in the file. This takes the issuer from the corpus, not from independent configuration (verification-v1.md section 4.1), because the file offers no other source.
- no expectedIssuer, no authority pairs, no expectedPolicyId, mode strict.

Affected: all 12 cases of authorization-v1.json. The result of each case depends on these choices.

## G-03 Step 15 has no registered code, and "state binding when applicable" is undefined

Sections: verification-v1.md section 5 step 15 ("as defined in pep-gateway-v1.md"), section 3; authorization-v1.md section 10.1 and section 14.

What is unclear: pep-gateway-v1.md is not part of the inputs, and section 10.1 registers no code for step 15. INTENT_HASH_MISMATCH appears as an example in verification-v1.md section 3. STATE_HASH_MISMATCH appears only in the section 14 table, as a PEP vocabulary value. "State binding when applicable" does not say when it applies.

Chosen reading: step 15 reports INTENT_HASH_MISMATCH or STATE_HASH_MISMATCH (the PEP names, not AUTH_ codes) and the step number 15. Binding applies to the pieces the caller presents: the action is compared when an action is given, the state when a snapshot is given. Intent is checked before state. If the presented action or snapshot cannot be canonicalized, the same mismatch code is used. Without a boundary, step 15 is skipped and nothing is consumed. A boundary that presents neither an action nor a snapshot is denied at step 15 with INTENT_HASH_MISMATCH, because a missing input fails closed (verification-v1.md section 9.3). One of the two is enough: the locked vectors sb-auth-allow-valid and sb-auth-state-mismatch carry only a state_snapshot and no action, and expect ALLOW and STATE_HASH_MISMATCH. So section 9.3 and the corpus pull in different directions once an input is missing, and the text should say what an enforcement boundary must present. Until 2026-12-02 this verifier allowed and consumed an empty boundary; that was a fail-open gap found when the entries were compared with #430, and it is closed in the same change as this text.

Affected: auth-intent-mismatch and sb-auth-state-mismatch (the two denials decided at step 15), and auth-intent-action-match-1 and sb-auth-allow-valid (they present an action or a snapshot, pass step 15 and are allowed). pep-auth-forged and sb-auth-missing-state-hash also carry a snapshot but are decided earlier, at step 10 and step 2.

## G-04 Order of codes inside step 2

Section: verification-v1.md section 5 step 2; authorization-v1.md section 5 "Signed field set", section 13.

What is unclear: step 2 can fail with AUTH_MISSING_FIELD or with AUTH_SIGNATURE_INVALID (unknown field, authorization_id mismatch). When one artifact has defects of both kinds, section 9.1 defines the determining code by step, and both are step 2.

Chosen reading, in the order the step text lists the checks: unknown top-level or nested signature field (AUTH_SIGNATURE_INVALID), then required fields and types (AUTH_MISSING_FIELD), then the legacy fields (AUTH_SIGNATURE_INVALID).

The same question exists inside step 5, which can fail with AUTH_ALG_UNSUPPORTED, AUTH_MISSING_FIELD or AUTH_SIGNATURE_INVALID. Chosen reading, in this order: the algorithm for the encoding (flat form: exactly Ed25519; nested form: Ed25519 or ed25519), then the ambiguity rule when top-level alg or kid sit next to the nested ones (AUTH_ALG_UNSUPPORTED), then the expiry fields (an expiry or expires_at that is not a safe integer, none present, or a flat artifact without expiry: AUTH_MISSING_FIELD; both present and different: AUTH_SIGNATURE_INVALID). So an artifact with alg EdDSA and no expiry field gives AUTH_ALG_UNSUPPORTED here. A missing signature.alg, signature.kid or signature.sig is not checked at step 5 but at step 2, as a required field.

Affected: none. p-006 has one defect at step 2.

## G-05 Public key encoding

Section: SPEC.md section 11 ("public_key MUST be encoded in the format required by the active protocol profile"); the vectors. (Related to SG-012.)

What is unclear: no document names the format. The vectors use a PEM block with an SPKI DER Ed25519 key. The SPEC.md example uses bare base64 of an SPKI DER key.

Chosen reading: accept a PEM block of type PUBLIC KEY with nothing after it, or bare standard base64 of SPKI DER. Reject raw 32 byte keys and everything else. A key that cannot be decoded fails at step 10 with AUTH_SIGNATURE_INVALID, because the key was found and is active but cannot verify anything.

Affected: every case that reaches step 10.

## G-06 Key algorithm in lookup, duplicate kids

Sections: SPEC.md section 11 part 4 step 4 ("the key entry alg equals the artifact alg") against authorization-v1.md section 8 ("key lookup MUST use the canonical key algorithm Ed25519 regardless of whether the artifact uses Ed25519 or ed25519"); SPEC.md section 11 part 8 (multiple ambiguous matching keys).

What is unclear: a literal reading of SPEC.md would reject every Encoding B artifact against an Ed25519 key entry. authorization-v1.md section 8 says the opposite. SPEC.md section 11 is outside the normative perimeter (SG-012), so authorization-v1.md governs.

Chosen reading: the key entry must have alg exactly Ed25519 for both encodings. A kid found only in an entry with another alg, a kid that matches more than one entry, and a malformed entry that claims the kid all fail at step 8 with AUTH_KID_UNKNOWN. The other issuers' key sets are never searched. Every key set whose issuer equals the artifact issuer is searched, so a kid found only in a second set of the same issuer is accepted, and a kid found once in each of two sets of that issuer is ambiguous and fails.

Affected: w-003, w-007, w-008b. w-003 is expected to verify with an Ed25519 key entry, which confirms the authorization-v1.md reading.

## G-07 Key status values and window boundaries

Section: SPEC.md section 11 parts 3 and 7; verification-v1.md section 5 step 9.

What is unclear: `status` is described with examples (active, retired, revoked) and no rule says which values may verify. The window text says reject "before" not_before and "after" not_after, so the instants themselves are not addressed. Whether a retired key may still verify older artifacts is open.

Chosen reading: a key entry without a status field counts as active (the SPEC.md section 11 example key has none), and any status other than "active" fails at step 9. The window is inclusive at both ends (reject when now is below not_before or above not_after). A status or time field of the wrong type makes the entry malformed, and a malformed entry that claims the kid fails at step 8 with AUTH_KID_UNKNOWN, not at step 9.

Affected: none at the boundary. p-008 uses a not_after five seconds before now.

## G-08 Types of the optional signed fields

Section: authorization-v1.md section 5 "Signed field set" (version, nonce, capability: "Signed, optional").

What is unclear: no type is given. The corpus uses a string for version.

Chosen reading: any JSON value is accepted at step 2. If the value cannot be canonicalized (for example a float inside capability), the preimage cannot be built and the artifact fails at step 10 with AUTH_SIGNATURE_INVALID. The same code is used for any preimage canonicalization failure, since authorization-v1.md section 3 says only that the authorization is invalid.

Affected: all authorization-v1.json cases carry version "AuthorizationV1" and rely on this.

## G-09 Hash field format at step 2

Section: authorization-v1.md section 4 (type "hex sha256"), section 7.

What is unclear: whether a field of the wrong shape (not 64 lowercase hex characters) is a type error at step 2 or is left to the binding at step 15.

Chosen reading: the type includes the shape. intent_hash and state_hash must be 64 lowercase hex characters, otherwise AUTH_MISSING_FIELD at step 2.

Affected: none.

## G-10 Verifier configuration is defined only by the vectors

Sections: verification-v1.md section 4 and section 5 preconditions; the corpus headers (precedence and wire-encoding).

What is unclear: the option names (expectedIssuer, expectedAudience, expectedPolicyId, trustedAuthorizationAuthorities with policyId, consumedAuthIds, mode, requireSignatureVerification, maxFutureIssuedAtSkewSeconds) appear in the vectors, not in the spec. Section 9.3 settles that a missing input fails closed, and this verifier follows it for a missing expected audience. The spec does not say what a configured but empty authority list means, what happens when the mode is not strict, or when signature verification is switched off. The deprecated HMAC path needs legacyHmacSecret, which no vector supplies.

Chosen reading:

- Missing now, missing trustedKeySets in strict mode: configuration error, DENY, no code (as section 5 says).
- No expected audience: AUTH_AUDIENCE_MISMATCH at step 13, because nothing can match.
- An authority list that is present but empty: nothing is authorized, AUTH_ISSUER_POLICY_NOT_AUTHORIZED.
- mode other than strict, requireSignatureVerification false, an unknown option, or an option of the wrong type: the case is reported NOT_SUPPORTED, never PASS. A missing mode is read as strict.
- alg HMAC-SHA256 is an unsupported algorithm (AUTH_ALG_UNSUPPORTED).
- No replay store configured: step 16 is skipped.

Affected: none. No vector triggers NOT_SUPPORTED. The path is covered by unit tests.

## G-11 Canonicalization details the text does not fix

Section: canonicalization-v1.md sections 5, 6, 7, 10.

What is unclear, with the reading used:

- String escaping is not specified. Used: RFC 8259 minimal escapes (quote, backslash, \b \f \n \r \t, other control characters as lowercase \u00xx), everything else raw UTF-8.
- Number lexical forms. Used: a literal with a fraction or exponent (1.0, 1e2) is a float, rejected as FLOAT_NOT_ALLOWED, and so is -0. This differs from runtimes that parse 1.0 as the integer 1, which is the cross-language risk the spec wants to avoid, and the text does not say which side wins.
- A \u escape that is a lone surrogate. Used: rejected (INVALID_UNICODE).
- Errors with no registered code (syntax errors, depth above 256, invalid UTF-8). Used: PARSE_ERROR, DEPTH_EXCEEDED, INVALID_UTF8, INVALID_UNICODE. Section 7 allows additional errors but gives no names.
- Several errors in one input. Used: the first one in document order. Within an object, duplicate keys are reported before the values are visited.
- The "ts" rule. Used: it applies to a key that is exactly "ts" after NFC normalization, at any depth, and wins over FLOAT_NOT_ALLOWED and UNSAFE_INTEGER_NUMBER for that key's own value.
- Key order is "byte-wise UTF-8 order", used literally. This differs from UTF-16 code unit order for characters above U+FFFF.
- NFC needs a Unicode version. Used: 15.0.0 (the tables come from the Unicode data inside the Python used to generate them, see tools/gen-nfc).

Affected: i1-float-rejected, i3-string-timestamp-rejected, i4-float-timestamp-rejected and v4-unicode-nfc touch these rules, and all four match. The other readings are covered by unit tests only.

## G-12 Artifact text that is not strictly parseable

Section: verification-v1.md section 5 step 1; canonicalization-v1.md section 5.

What is unclear: step 1 says "the artifact is a JSON object". Duplicate keys, invalid UTF-8 and trailing data make the text non-deterministic to parse (canonicalization-v1.md section 5) but no step names them.

Chosen reading: any text that fails the strict parse is a step 1 failure with AUTH_MISSING_FIELD.

Affected: none.

## G-13 What an enforcement boundary is, in a verifier that has no gateway

Section: verification-v1.md section 5 steps 15 and 16, sections 4.2 and 4.3.

What is unclear: step 16 says that "at an enforcement boundary" the auth_id is consumed atomically. A library that only verifies has no gateway.

Chosen reading: a caller that passes a Boundary (an action and optionally a state) is the enforcement boundary. It gets step 15 and an atomic consume at step 16, only after every other step passed. A caller without a Boundary gets a read-only replay check and nothing is ever written. The replay store is an input set (memory only, no persistence), as the issue's scope says.

Affected: no vector is decided at step 16. p-010 and p-015 carry consumed identifiers, but earlier steps decide them (step 10 and step 14). AUTH_REPLAY and the consume semantics are covered by unit tests only.

## G-14 Wire-encoding corpus note against section 9.1

Section: authorization-wire-encoding-v1.json header note; authorization-v1.md section 14; verification-v1.md section 9.1 and section 10.

What is unclear: the corpus note says expected.codes is "the EXACT set of distinct normative AUTH_* violation codes". Section 14 and section 9.1 say conformance compares the determining code only, which is expected.codes[0]. They give the same answer today because every case has one code. They would differ for a case with two codes.

Chosen reading: compare the verdict and codes[0], as section 14 says.

Affected: none today.

## G-15 Stale cross reference in the delegation section

Section: verification-v1.md section 6 step 8 ("same contract as step 6 of section 5").

What is unclear: step 6 of section 5 is the expected issuer check. The issued_at plausibility check is step 12. Delegation is out of scope here, so this is only noted.

Affected: none.

## G-16 No locked vector covers the flat signature shape of the expiry rules

Sections: authorization-v1.md section 5 ("Expiry field resolution" rules 3 and 5, as worded at 65719d4); the four locked corpora.

What is unclear: nothing in the text. This is a coverage observation. Rule 3 says a flat signature signs `expiry` and not `expires_at`, so an artifact with only `expires_at` must be rejected with AUTH_MISSING_FIELD, and an `expires_at` beside `expiry` is accepted only if it is equal. Rule 5 now says that differing fields are rejected with AUTH_SIGNATURE_INVALID "in either signature shape (flat or nested)". Across the four locked corpora exactly one vector has both fields: auth-expiry-wins-over-expires-at in authorization-v1.json, which has a nested signature. No vector has a flat artifact with `expires_at`. A verifier that applies rule 5 to the nested shape only, or that skips rule 3, still gets every locked case right.

Evidence: with the check at step 5 restricted to nested signatures, `go run ./cmd/verify-vectors` still gives 48 of 48 and only the unit test case "flat differing alias" of TestStep5Expiry in internal/verify fails. With the check removed altogether, the locked corpora fail. The unit test cases "flat only expires_at" and "flat equal alias accepted" cover rule 3 and the equal alias; no locked vector does.

Chosen reading: rules 3 and 5 as written, for both shapes (AUTH_MISSING_FIELD for a flat artifact without `expiry`, AUTH_SIGNATURE_INVALID at step 5 for differing fields in either shape, equal fields accepted).

Affected: none today. A vector per case (flat differing, flat only `expires_at`, flat equal alias) would let a second implementation be held to the wording.

package verify

import (
	"github.com/holistis/oxdeai-go-verifier/internal/canon"
)

// artifact holds the fields read from a parsed AuthorizationV1.
type artifact struct {
	authID, issuer, audience, decision string
	intentHash, stateHash, policyID    string
	issuedAt                           int64

	// Signature shape. For a nested signature alg, kid and sig come from the
	// signature object. For a flat one alg and kid are the top-level fields.
	nested        bool
	alg, kid, sig string

	// expiry is the effective expiry resolved at step 5.
	expiry int64
	// hasExpiry and hasExpiresAt record which expiry fields were present.
	hasExpiry, hasExpiresAt bool
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// checkFields is step 2: closed field set, required fields and their types.
// The expiry fields are resolved at step 5. The sub-order inside this step
// (closed set, required fields, legacy fields) is a spec gap, see SPEC-GAPS.
func checkFields(root canon.Value) (artifact, Result, bool) {
	var a artifact
	missing := func() (artifact, Result, bool) { return a, deny(2, CodeMissingField), true }
	badSig := func() (artifact, Result, bool) { return a, deny(2, CodeSignatureInvalid), true }

	for _, m := range root.Members {
		if !topLevelFields[m.Key] {
			return badSig()
		}
	}
	sigv, hasSig := root.Get("signature")
	if hasSig && sigv.Kind == canon.Object {
		for _, m := range sigv.Members {
			if m.Key != "alg" && m.Key != "kid" && m.Key != "sig" {
				return badSig()
			}
		}
	}

	str := func(name string, dst *string) bool {
		v, ok := root.Get(name)
		if !ok || v.Kind != canon.String {
			return false
		}
		*dst = v.Str
		return true
	}
	for _, f := range []struct {
		name string
		dst  *string
	}{
		{"auth_id", &a.authID}, {"issuer", &a.issuer}, {"audience", &a.audience},
		{"decision", &a.decision}, {"intent_hash", &a.intentHash},
		{"state_hash", &a.stateHash}, {"policy_id", &a.policyID},
	} {
		if !str(f.name, f.dst) {
			return missing()
		}
	}
	if !isLowerHex64(a.intentHash) || !isLowerHex64(a.stateHash) {
		return missing()
	}
	iv, ok := root.Get("issued_at")
	if !ok {
		return missing()
	}
	n, isInt := iv.SafeInt()
	if !isInt {
		return missing()
	}
	a.issuedAt = n

	if !hasSig {
		return missing()
	}
	switch sigv.Kind {
	case canon.String:
		a.sig = sigv.Str
		if !str("alg", &a.alg) || !str("kid", &a.kid) {
			return missing()
		}
	case canon.Object:
		a.nested = true
		get := func(name string, dst *string) bool {
			v, ok := sigv.Get(name)
			if !ok || v.Kind != canon.String {
				return false
			}
			*dst = v.Str
			return true
		}
		if !get("alg", &a.alg) || !get("kid", &a.kid) || !get("sig", &a.sig) {
			return missing()
		}
	default:
		return missing()
	}

	// Legacy PolicyEngine fields: not signed, but constrained.
	if v, ok := root.Get("authorization_id"); ok {
		if v.Kind != canon.String || v.Str != a.authID {
			return badSig()
		}
	}
	for _, name := range []string{"policy_version", "state_snapshot_hash", "engine_signature"} {
		if v, ok := root.Get(name); ok && v.Kind != canon.String {
			return badSig()
		}
	}
	return a, Result{}, false
}

// resolveEncoding is step 5: identify the encoding from alg, apply the
// signature shape and ambiguity rules, and resolve the effective expiry
// (authorization-v1.md section 5, "Expiry field resolution").
func resolveEncoding(root canon.Value, a *artifact) (Result, bool) {
	if !a.nested {
		// Flat form: only Encoding A. A flat signature with "ed25519"
		// (Encoding B requires the nested object) is unsupported.
		if a.alg != "Ed25519" {
			return deny(5, CodeAlgUnsupported), true
		}
	} else {
		if a.alg != "Ed25519" && a.alg != "ed25519" {
			return deny(5, CodeAlgUnsupported), true
		}
		topAlg, hasAlg := root.Get("alg")
		topKid, hasKid := root.Get("kid")
		if hasAlg || hasKid {
			if !hasAlg || !hasKid ||
				topAlg.Kind != canon.String || topAlg.Str != a.alg ||
				topKid.Kind != canon.String || topKid.Str != a.kid {
				return deny(5, CodeAlgUnsupported), true
			}
		}
	}

	var e, x int64
	ev, hasE := root.Get("expiry")
	xv, hasX := root.Get("expires_at")
	if hasE {
		n, ok := ev.SafeInt()
		if !ok {
			return deny(5, CodeMissingField), true
		}
		e = n
	}
	if hasX {
		n, ok := xv.SafeInt()
		if !ok {
			return deny(5, CodeMissingField), true
		}
		x = n
	}
	if !hasE && !hasX {
		return deny(5, CodeMissingField), true
	}
	if !a.nested && !hasE {
		return deny(5, CodeMissingField), true
	}
	if hasE && hasX && e != x {
		return deny(5, CodeSignatureInvalid), true
	}
	a.hasExpiry, a.hasExpiresAt = hasE, hasX
	if hasE {
		a.expiry = e
	} else {
		a.expiry = x
	}
	return Result{}, false
}

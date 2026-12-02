// Package verify implements AuthorizationV1 verification as the single
// reference sequence of verification-v1.md section 5. It is written from the
// normative text only.
package verify

import (
	"github.com/holistis/oxdeai-go-verifier/internal/canon"
)

// Verifier codes registered in authorization-v1.md section 10.1.
const (
	CodeMissingField        = "AUTH_MISSING_FIELD"
	CodeSignatureInvalid    = "AUTH_SIGNATURE_INVALID"
	CodeIDNoncanonical      = "AUTH_ID_NONCANONICAL"
	CodeDecisionInvalid     = "AUTH_DECISION_INVALID"
	CodeAlgUnsupported      = "AUTH_ALG_UNSUPPORTED"
	CodeIssuerMismatch      = "AUTH_ISSUER_MISMATCH"
	CodeIssuerPolicyNotAuth = "AUTH_ISSUER_POLICY_NOT_AUTHORIZED"
	CodeKidUnknown          = "AUTH_KID_UNKNOWN"
	CodeKeyInactive         = "AUTH_KEY_INACTIVE"
	CodeExpired             = "AUTH_EXPIRED"
	CodeIssuedAtImplausible = "AUTH_ISSUED_AT_IMPLAUSIBLE"
	CodeAudienceMismatch    = "AUTH_AUDIENCE_MISMATCH"
	CodePolicyIDMismatch    = "AUTH_POLICY_ID_MISMATCH"
	CodeReplay              = "AUTH_REPLAY"
	CodeIntentHashMismatch  = "INTENT_HASH_MISMATCH"
	CodeStateHashMismatch   = "STATE_HASH_MISMATCH"
)

// Result is the outcome of one verification. For an invalid artifact Code is
// the determining code: the code of the first failing step (verification-v1
// section 9.1). A configuration error has no code and no step.
type Result struct {
	Valid       bool
	Code        string
	Step        int
	ConfigError string
}

// Verdict is the protocol decision: ALLOW or DENY.
func (r Result) Verdict() string {
	if r.Valid {
		return "ALLOW"
	}
	return "DENY"
}

func deny(step int, code string) Result { return Result{Step: step, Code: code} }

// topLevelFields is the closed field set of authorization-v1.md section 5.
var topLevelFields = map[string]bool{
	"auth_id": true, "issuer": true, "audience": true, "decision": true,
	"intent_hash": true, "state_hash": true, "policy_id": true, "issued_at": true,
	"expiry": true, "expires_at": true, "alg": true, "kid": true,
	"version": true, "nonce": true, "capability": true, "signature": true,
	"authorization_id": true, "policy_version": true,
	"state_snapshot_hash": true, "engine_signature": true,
}

// Verify runs the 16 steps of verification-v1.md section 5 in order and
// stops at the first failure. When b is not nil the caller is an
// enforcement boundary: step 15 binds the action (and state), and step 16
// consumes the auth_id atomically. When b is nil the replay check only reads
// the store.
func Verify(artifact []byte, cfg *Config, b *Boundary) Result {
	// Preconditions: configuration errors, no determining code.
	if cfg == nil || !cfg.HasNow {
		return Result{ConfigError: "a trusted now must be supplied"}
	}
	if !cfg.Strict {
		return Result{ConfigError: "only strict mode is defined"}
	}
	if !cfg.KeySetsSupplied {
		return Result{ConfigError: "trustedKeySets must be supplied in strict mode"}
	}

	// Step 1: the artifact is a JSON object.
	root, err := canon.Parse(artifact)
	if err != nil || root.Kind != canon.Object {
		return deny(1, CodeMissingField)
	}

	// Step 2: field integrity.
	sh, res, bad := checkFields(root)
	if bad {
		return res
	}
	art := sh

	// Step 3: auth_id is NFC.
	if !canon.IsNFC(art.authID) {
		return deny(3, CodeIDNoncanonical)
	}

	// Step 4: decision.
	if art.decision != "ALLOW" {
		return deny(4, CodeDecisionInvalid)
	}

	// Step 5: wire encoding, algorithm, effective expiry.
	if res, bad := resolveEncoding(root, &art); bad {
		return res
	}

	// Step 6: expected issuer.
	if cfg.ExpectedIssuer != nil && art.issuer != *cfg.ExpectedIssuer {
		return deny(6, CodeIssuerMismatch)
	}

	// Step 7: issuer authority pair.
	if cfg.AuthoritiesSupplied {
		ok := false
		for _, a := range cfg.Authorities {
			if a.Issuer == art.issuer && a.PolicyID == art.policyID {
				ok = true
				break
			}
		}
		if !ok {
			return deny(7, CodeIssuerPolicyNotAuth)
		}
	}

	// Step 8: key resolution within the key sets of the artifact's issuer.
	key, found := resolveKey(cfg, art.issuer, art.kid)
	if !found {
		return deny(8, CodeKidUnknown)
	}

	// Step 9: key validity at the verification time.
	if !keyActive(key, cfg.Now) {
		return deny(9, CodeKeyInactive)
	}

	// Step 10: signature over the preimage.
	if !signatureValid(root, &art, key) {
		return deny(10, CodeSignatureInvalid)
	}

	// Step 11: strict zero tolerance expiry.
	if !(cfg.Now < art.expiry) {
		return deny(11, CodeExpired)
	}

	// Step 12: issued_at future plausibility.
	if art.issuedAt > cfg.Now+cfg.skew() {
		return deny(12, CodeIssuedAtImplausible)
	}

	// Step 13: audience.
	if cfg.ExpectedAudience == nil || art.audience != *cfg.ExpectedAudience {
		return deny(13, CodeAudienceMismatch)
	}

	// Step 14: expected policy.
	if cfg.ExpectedPolicyID != nil && art.policyID != *cfg.ExpectedPolicyID {
		return deny(14, CodePolicyIDMismatch)
	}

	// Step 15: boundary binding.
	if b != nil {
		if res, bad := bindBoundary(&art, b); bad {
			return res
		}
	}

	// Step 16: replay, always last.
	if cfg.Replay != nil {
		if b != nil {
			if !cfg.Replay.Consume(art.authID) {
				return deny(16, CodeReplay)
			}
		} else if cfg.Replay.IsConsumed(art.authID) {
			return deny(16, CodeReplay)
		}
	}
	return Result{Valid: true}
}

func bindBoundary(art *artifact, b *Boundary) (Result, bool) {
	// A boundary that presents neither an action nor a state snapshot binds
	// nothing, and a missing input fails closed (verification-v1.md section
	// 9.3). One of the two is enough: the locked vectors sb-auth-allow-valid
	// and sb-auth-state-mismatch present only a snapshot. See SPEC-GAPS.md G-03.
	if b.Action == nil && b.State == nil {
		return deny(15, CodeIntentHashMismatch), true
	}
	if b.Action != nil {
		canonical, err := canon.CanonicalizeJSON(b.Action)
		if err != nil || canon.SHA256Hex(canonical) != art.intentHash {
			return deny(15, CodeIntentHashMismatch), true
		}
	}
	if b.State != nil {
		canonical, err := canon.CanonicalizeJSON(b.State)
		if err != nil || canon.SHA256Hex(canonical) != art.stateHash {
			return deny(15, CodeStateHashMismatch), true
		}
	}
	return Result{}, false
}

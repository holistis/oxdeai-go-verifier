package verify

import (
	"fmt"
	"sync"

	"github.com/holistis/oxdeai-go-verifier/internal/canon"
)

// DefaultMaxFutureIssuedAtSkewSeconds is the default plausibility window for
// issued_at (authorization-v1.md section 17.2).
const DefaultMaxFutureIssuedAtSkewSeconds = 300

// Key is one entry of a trusted KeySet (SPEC.md section 11). Fields that are
// present but have the wrong type are recorded in Malformed, never ignored.
type Key struct {
	Kid       string
	Alg       string
	PublicKey string

	HasStatus bool
	Status    string

	HasNotBefore bool
	NotBefore    int64
	HasNotAfter  bool
	NotAfter     int64

	// Malformed is set when any field of the entry has the wrong type or a
	// required field is missing.
	Malformed bool
}

// KeySet holds the verification keys of exactly one issuer.
type KeySet struct {
	Issuer string
	Keys   []Key
}

// Authority is a trusted (issuer, policy_id) pair.
type Authority struct {
	Issuer   string
	PolicyID string
}

// ReplayStore is the replay input of step 16. Consume must check and spend
// atomically and return false when the identifier was already consumed.
type ReplayStore interface {
	IsConsumed(id string) bool
	Consume(id string) bool
}

// MemoryReplay is an in-memory ReplayStore. It has no persistence.
type MemoryReplay struct {
	mu  sync.Mutex
	set map[string]bool
}

// NewMemoryReplay returns a store that already holds the given identifiers.
func NewMemoryReplay(ids ...string) *MemoryReplay {
	m := &MemoryReplay{set: map[string]bool{}}
	for _, id := range ids {
		m.set[id] = true
	}
	return m
}

// IsConsumed reports whether id was consumed.
func (m *MemoryReplay) IsConsumed(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.set[id]
}

// Consume spends id. It returns false when id was already spent.
func (m *MemoryReplay) Consume(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.set[id] {
		return false
	}
	m.set[id] = true
	return true
}

// Config holds the injected inputs of verification (verification-v1.md
// section 4). Nothing is read from the environment or the clock.
type Config struct {
	// Now is the trusted verification time in unix seconds. HasNow must be
	// true, otherwise verification fails closed with a configuration error.
	Now    int64
	HasNow bool

	// Strict mode requires KeySets to be supplied (KeySetsSupplied).
	Strict           bool
	KeySets          []KeySet
	KeySetsSupplied  bool
	ExpectedIssuer   *string
	ExpectedAudience *string
	ExpectedPolicyID *string

	// Authorities, when AuthoritiesSupplied, is the list of trusted
	// (issuer, policy_id) pairs for step 7.
	Authorities         []Authority
	AuthoritiesSupplied bool

	// MaxFutureIssuedAtSkewSeconds is used by step 12. Zero is a valid
	// value, so MaxFutureSkewSet says whether it was configured.
	MaxFutureIssuedAtSkewSeconds int64
	MaxFutureSkewSet             bool

	// Replay is the replay input of step 16. When nil, step 16 is skipped.
	Replay ReplayStore
}

func (c *Config) skew() int64 {
	if c.MaxFutureSkewSet {
		return c.MaxFutureIssuedAtSkewSeconds
	}
	return DefaultMaxFutureIssuedAtSkewSeconds
}

// Boundary carries what an enforcement boundary presents next to the
// artifact: the action and, when applicable, the state snapshot, both as
// raw JSON. A nil Boundary means artifact verification only.
type Boundary struct {
	Action []byte
	State  []byte
}

// NotSupportedError says a configuration cannot be evaluated by this
// verifier. The caller reports NOT_SUPPORTED and never a pass.
type NotSupportedError struct{ Reason string }

func (e *NotSupportedError) Error() string { return "not supported: " + e.Reason }

func notSupported(format string, args ...any) error {
	return &NotSupportedError{Reason: fmt.Sprintf(format, args...)}
}

var knownOptions = map[string]bool{
	"now": true, "mode": true, "requireSignatureVerification": true,
	"expectedIssuer": true, "expectedAudience": true, "expectedPolicyId": true,
	"trustedKeySets": true, "trustedAuthorizationAuthorities": true,
	"maxFutureIssuedAtSkewSeconds": true, "consumedAuthIds": true,
}

// ParseOptions builds a Config from a JSON object of verifier options. A
// null value counts as absent. Unknown options, non-strict mode and an
// option set that disables signature verification return a
// *NotSupportedError.
func ParseOptions(data []byte) (*Config, error) {
	v, err := canon.Parse(data)
	if err != nil {
		return nil, notSupported("options are not valid JSON (%v)", err)
	}
	if v.Kind != canon.Object {
		return nil, notSupported("options are not a JSON object")
	}
	cfg := &Config{Strict: true}
	for _, m := range v.Members {
		if !knownOptions[m.Key] {
			return nil, notSupported("unknown verifier option %q", m.Key)
		}
		if m.Val.Kind == canon.Null {
			continue
		}
		if err := applyOption(cfg, m.Key, m.Val); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

func applyOption(cfg *Config, name string, val canon.Value) error {
	str := func() (string, error) {
		if val.Kind != canon.String {
			return "", notSupported("option %q must be a string", name)
		}
		return val.Str, nil
	}
	switch name {
	case "now":
		n, ok := val.SafeInt()
		if !ok {
			return notSupported("option now must be a safe integer")
		}
		cfg.Now, cfg.HasNow = n, true
	case "mode":
		s, err := str()
		if err != nil {
			return err
		}
		if s != "strict" {
			return notSupported("mode %q: only strict mode is defined by the spec", s)
		}
	case "requireSignatureVerification":
		if val.Kind != canon.Bool {
			return notSupported("option requireSignatureVerification must be a boolean")
		}
		if !val.Bool {
			return notSupported("requireSignatureVerification=false: skipping signature verification is not a defined mode")
		}
	case "expectedIssuer", "expectedAudience", "expectedPolicyId":
		s, err := str()
		if err != nil {
			return err
		}
		switch name {
		case "expectedIssuer":
			cfg.ExpectedIssuer = &s
		case "expectedAudience":
			cfg.ExpectedAudience = &s
		default:
			cfg.ExpectedPolicyID = &s
		}
	case "maxFutureIssuedAtSkewSeconds":
		n, ok := val.SafeInt()
		if !ok || n < 0 {
			return notSupported("option maxFutureIssuedAtSkewSeconds must be a non-negative safe integer")
		}
		cfg.MaxFutureIssuedAtSkewSeconds, cfg.MaxFutureSkewSet = n, true
	case "trustedKeySets":
		sets, err := parseKeySets(val)
		if err != nil {
			return err
		}
		cfg.KeySets, cfg.KeySetsSupplied = sets, true
	case "trustedAuthorizationAuthorities":
		if val.Kind != canon.Array {
			return notSupported("option trustedAuthorizationAuthorities must be an array")
		}
		cfg.AuthoritiesSupplied = true
		for _, el := range val.Arr {
			iss, ok1 := el.Get("issuer")
			pol, ok2 := el.Get("policyId")
			if el.Kind != canon.Object || !ok1 || !ok2 || iss.Kind != canon.String || pol.Kind != canon.String {
				return notSupported("trustedAuthorizationAuthorities entries need string issuer and policyId")
			}
			cfg.Authorities = append(cfg.Authorities, Authority{Issuer: iss.Str, PolicyID: pol.Str})
		}
	case "consumedAuthIds":
		if val.Kind != canon.Array {
			return notSupported("option consumedAuthIds must be an array")
		}
		ids := make([]string, 0, len(val.Arr))
		for _, el := range val.Arr {
			if el.Kind != canon.String {
				return notSupported("consumedAuthIds entries must be strings")
			}
			ids = append(ids, el.Str)
		}
		cfg.Replay = NewMemoryReplay(ids...)
	}
	return nil
}

func parseKeySets(val canon.Value) ([]KeySet, error) {
	if val.Kind != canon.Array {
		return nil, notSupported("option trustedKeySets must be an array")
	}
	var out []KeySet
	for _, ks := range val.Arr {
		iss, ok := ks.Get("issuer")
		keys, ok2 := ks.Get("keys")
		if ks.Kind != canon.Object || !ok || iss.Kind != canon.String || !ok2 || keys.Kind != canon.Array {
			return nil, notSupported("a trusted key set needs a string issuer and a keys array")
		}
		set := KeySet{Issuer: iss.Str}
		for _, k := range keys.Arr {
			set.Keys = append(set.Keys, parseKey(k))
		}
		out = append(out, set)
	}
	return out, nil
}

func parseKey(k canon.Value) Key {
	var key Key
	if k.Kind != canon.Object {
		key.Malformed = true
		return key
	}
	getStr := func(name string, dst *string) {
		v, ok := k.Get(name)
		if !ok || v.Kind != canon.String {
			key.Malformed = true
			return
		}
		*dst = v.Str
	}
	getStr("kid", &key.Kid)
	getStr("alg", &key.Alg)
	getStr("public_key", &key.PublicKey)
	if v, ok := k.Get("status"); ok {
		key.HasStatus = true
		if v.Kind != canon.String {
			key.Malformed = true
		} else {
			key.Status = v.Str
		}
	}
	getTime := func(name string, has *bool, dst *int64) {
		v, ok := k.Get(name)
		if !ok {
			return
		}
		*has = true
		n, isInt := v.SafeInt()
		if !isInt {
			key.Malformed = true
			return
		}
		*dst = n
	}
	getTime("not_before", &key.HasNotBefore, &key.NotBefore)
	getTime("not_after", &key.HasNotAfter, &key.NotAfter)
	return key
}

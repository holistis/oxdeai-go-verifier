package vectors

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/holistis/oxdeai-go-verifier/internal/verify"
)

const corpusDir = "../../input/docs/spec/test-vectors"

func TestInputManifestMatches(t *testing.T) {
	m, err := CheckManifest("../../INPUT-MANIFEST.sha256", "../../input")
	if err != nil {
		t.Fatal(err)
	}
	if m.Total != 9 || m.OK != 9 || len(m.Failed) != 0 {
		t.Fatalf("manifest: %+v", m)
	}
}

func TestManifestDetectsChanges(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(file, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("one"))
	manifest := filepath.Join(dir, "m.sha256")
	line := hex.EncodeToString(sum[:]) + " *./a.txt\n" + hex.EncodeToString(sum[:]) + " *./missing.txt\n"
	if err := os.WriteFile(manifest, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := CheckManifest(manifest, dir)
	if err != nil || m.Total != 2 || m.OK != 1 || len(m.Failed) != 1 {
		t.Fatalf("got %+v err=%v", m, err)
	}
	if err := os.WriteFile(file, []byte("two"), 0o644); err != nil {
		t.Fatal(err)
	}
	m, _ = CheckManifest(manifest, dir)
	if m.OK != 0 || len(m.Failed) != 2 {
		t.Fatalf("a changed file must fail: %+v", m)
	}
}

// TestLockedCorpora ties the numbers in the README to a run. The expected
// counts are the ones the README reports.
func TestLockedCorpora(t *testing.T) {
	corpora, err := RunAll(corpusDir)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := LoadFindings("../../KNOWN-FINDINGS.json")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	totals, problems := Report(&out, corpora, findings)
	if len(problems) != 0 {
		t.Fatalf("problems: %v\n%s", problems, out.String())
	}
	want := map[string][3]int{ // cases, match, mismatch
		"authorization-precedence-v1.json":    {15, 15, 0},
		"authorization-wire-encoding-v1.json": {10, 10, 0},
		"authorization-v1.json":               {12, 12, 0},
		"canonicalization-v1.json":            {11, 11, 0},
	}
	for _, c := range corpora {
		w, ok := want[c.Name]
		if !ok {
			t.Fatalf("unexpected corpus %s", c.Name)
		}
		var match, mismatch int
		for _, r := range c.Rows {
			switch r.Result {
			case ResMatch:
				match++
			case ResMismatch:
				mismatch++
			default:
				t.Errorf("%s/%s: unexpected result %s", c.Name, r.ID, r.Result)
			}
		}
		if len(c.Rows) != w[0] || match != w[1] || mismatch != w[2] {
			t.Errorf("%s: cases=%d match=%d mismatch=%d, want %v", c.Name, len(c.Rows), match, mismatch, w)
		}
	}
	if totals.Cases != 48 || totals.Match != 48 || totals.Mismatch != 0 || totals.Classified != 0 || totals.Unclassified != 0 || totals.NotSupported != 0 || totals.StepDiffers != 0 {
		t.Errorf("totals: %+v", totals)
	}
}

func TestMergeOptionsNullRemoves(t *testing.T) {
	base := map[string]json.RawMessage{"a": json.RawMessage(`1`), "b": json.RawMessage(`"x"`)}
	over := map[string]json.RawMessage{"b": json.RawMessage(`null`), "c": json.RawMessage(`true`)}
	out, err := mergeOptions(base, over)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"a":1,"c":true}` {
		t.Fatalf("got %s", out)
	}
}

// Cases the verifier cannot judge are NOT_SUPPORTED, never a match.
func TestNotSupportedIsNeverAMatch(t *testing.T) {
	corpus := `{
	  "verifier_options": {"now": 1730000010, "mode": "strict", "trustedKeySets": []},
	  "vectors": [
	    {"id": "n-1", "artifact": {}, "options": {"mode": "lenient"}, "expected": {"status": "invalid", "determining_code": "AUTH_MISSING_FIELD"}},
	    {"id": "n-2", "artifact": {}, "options": {"requireSignatureVerification": false}, "expected": {"status": "ok"}},
	    {"id": "n-3", "artifact": {}, "options": {"legacyHmacSecret": "s"}, "expected": {"status": "invalid", "determining_code": "AUTH_MISSING_FIELD"}},
	    {"id": "n-4", "artifact": {}, "options": {"now": "yesterday"}, "expected": {"status": "invalid", "determining_code": "AUTH_MISSING_FIELD"}},
	    {"id": "n-5", "artifact": {}, "options": {}, "expected": {"status": "invalid", "determining_code": "AUTH_MISSING_FIELD"}}
	  ]
	}`
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, []byte(corpus), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := RunOptionCorpus(path, "c.json")
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range c.Rows {
		if i < 4 {
			if r.Result != ResNotSupported || r.Verdict != "NOT_SUPPORTED" || r.Reason == "" {
				t.Errorf("%s: want NOT_SUPPORTED with a reason, got %+v", r.ID, r)
			}
		} else if r.Result != ResMatch { // n-5 is a supported case
			t.Errorf("%s: want match, got %+v", r.ID, r)
		}
	}
	var out bytes.Buffer
	totals, problems := Report(&out, []Corpus{c}, nil)
	if totals.NotSupported != 4 || totals.Match != 1 || len(problems) != 0 {
		t.Errorf("totals %+v problems %v", totals, problems)
	}
	if !strings.Contains(out.String(), "NOT_SUPPORTED:") {
		t.Error("the table must say NOT_SUPPORTED")
	}
}

func TestReportFlagsUnclassifiedAndStale(t *testing.T) {
	c := Corpus{Name: "x.json", Rows: []Row{
		{ID: "a", Verdict: "DENY", Code: "C1", Expected: "DENY C2", Result: ResMismatch},
		{ID: "b", Verdict: "DENY", Code: "C1", Expected: "DENY C1", Result: ResMatch},
	}}
	var out bytes.Buffer
	first, problems := Report(&out, []Corpus{c}, nil)
	if len(problems) != 1 || !strings.Contains(problems[0], "unclassified") {
		t.Fatalf("want one unclassified problem, got %v", problems)
	}
	if first.Unclassified != 1 || first.Classified != 0 || first.Mismatch != 1 || first.Match != 1 {
		t.Fatalf("totals: %+v", first)
	}
	f := []Finding{{Corpus: "x.json", Case: "a", Class: ClassSpecGap, Gap: "SG-9"}, {Corpus: "x.json", Case: "b", Class: ClassSpecGap, Gap: "SG-9"}}
	out.Reset()
	totals, problems := Report(&out, []Corpus{c}, f)
	if len(problems) != 1 || !strings.Contains(problems[0], "stale") || totals.Classified != 1 {
		t.Fatalf("want one stale finding, got %v %+v", problems, totals)
	}
	if _, err := LoadFindings(filepath.Join(t.TempDir(), "none.json")); err != nil {
		t.Fatalf("a missing findings file means none: %v", err)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(bad, []byte(`[{"corpus":"c","case":"x","class":"whatever"}]`), 0o644)
	if _, err := LoadFindings(bad); err == nil {
		t.Fatal("an unknown class must be rejected")
	}
}

func TestStepDifferenceIsReported(t *testing.T) {
	row := Row{}
	fillRow(&row, resultAt(5, "AUTH_X"), expected{Status: "invalid", DeterminingCode: "AUTH_X", Step: 6})
	if row.Result != ResMatch || !row.StepDiffers {
		t.Fatalf("code equal, step different: %+v", row)
	}
	row = Row{}
	fillRow(&row, resultAt(5, "AUTH_X"), expected{Status: "invalid", DeterminingCode: "AUTH_Y", Step: 5})
	if row.Result != ResMismatch {
		t.Fatalf("different code must mismatch: %+v", row)
	}
	row = Row{}
	fillRow(&row, resultAt(0, ""), expected{Status: "invalid", DeterminingCode: "AUTH_Y"})
	if row.Result != ResMismatch {
		t.Fatalf("ALLOW against an expected DENY must mismatch: %+v", row)
	}
}

func resultAt(step int, code string) verify.Result {
	return verify.Result{Valid: code == "", Step: step, Code: code}
}

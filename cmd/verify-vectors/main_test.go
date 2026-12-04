package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func runCmd(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// alteredInput copies the pinned input to a temporary directory and puts the
// expectation of auth-expiry-wins-over-expires-at back to what it was at base
// e288167 (EXPIRED). It also writes a manifest that matches the altered copy.
// The locked corpora at 65719d4 have no mismatch any more, so this is the way
// to have a real, known mismatch for the tests of the classification and of
// the exit codes.
func alteredInput(t *testing.T) (inputDir, manifest string) {
	t.Helper()
	src := filepath.Join("..", "..", "input")
	dst := t.TempDir()
	var lines []string
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if filepath.ToSlash(rel) == "docs/spec/test-vectors/authorization-v1.json" {
			data = putOldExpectationBack(t, data)
		}
		out := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(out, data, 0o644); err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		lines = append(lines, hex.EncodeToString(sum[:])+" *./"+filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	return dst, writeTemp(t, "manifest.sha256", strings.Join(lines, "\n")+"\n")
}

func putOldExpectationBack(t *testing.T, data []byte) []byte {
	t.Helper()
	var corpus map[string]any
	if err := json.Unmarshal(data, &corpus); err != nil {
		t.Fatal(err)
	}
	changed := 0
	for _, v := range corpus["vectors"].([]any) {
		vec := v.(map[string]any)
		if vec["id"] == "auth-expiry-wins-over-expires-at" {
			exp := vec["expected"].(map[string]any)
			if exp["error"] != "INVALID_SIGNATURE" {
				t.Fatalf("test setup: the vector now expects %v, not INVALID_SIGNATURE", exp["error"])
			}
			exp["error"] = "EXPIRED"
			changed++
		}
	}
	if changed != 1 {
		t.Fatalf("test setup: found the vector %d times", changed)
	}
	out, err := json.Marshal(corpus)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestExitZeroOnTheLockedCorpora(t *testing.T) {
	code, out, _ := runCmd(t)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{
		"input manifest: 9 of 9",
		"== authorization-precedence-v1.json (15 cases) ==",
		"== authorization-wire-encoding-v1.json (10 cases) ==",
		"== authorization-v1.json (12 cases) ==",
		"== canonicalization-v1.json (11 cases) ==",
		"TOTAL: 48 cases, 48 match, 0 mismatch (0 classified, 0 unclassified), 0 NOT_SUPPORTED",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if strings.Contains(out, "classified as") {
		t.Errorf("no finding is expected any more:\n%s", out)
	}
}

func TestExitOneOnUnclassifiedMismatch(t *testing.T) {
	in, mf := alteredInput(t)
	empty := writeTemp(t, "f.json", `[]`)
	code, out, _ := runCmd(t, "-input", in, "-manifest", mf, "-findings", empty)
	if code != 1 || !strings.Contains(out, "PROBLEM: unclassified mismatch") ||
		!strings.Contains(out, "TOTAL: 48 cases, 47 match, 1 mismatch (0 classified, 1 unclassified), 0 NOT_SUPPORTED") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestClassifiedMismatchExitsZero(t *testing.T) {
	in, mf := alteredInput(t)
	known := writeTemp(t, "f.json", `[{"corpus":"authorization-v1.json","case":"auth-expiry-wins-over-expires-at","class":"spec-gap","gap":"G-01"}]`)
	code, out, _ := runCmd(t, "-input", in, "-manifest", mf, "-findings", known)
	if code != 0 || !strings.Contains(out, "TOTAL: 48 cases, 47 match, 1 mismatch (1 classified, 0 unclassified), 0 NOT_SUPPORTED") ||
		!strings.Contains(out, "classified as spec-gap: 1") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestExitOneOnStaleFinding(t *testing.T) {
	stale := writeTemp(t, "f.json", `[
	 {"corpus":"authorization-v1.json","case":"auth-expiry-wins-over-expires-at","class":"spec-gap","gap":"G-01"},
	 {"corpus":"authorization-v1.json","case":"auth-allow-valid","class":"spec-gap","gap":"G-99"}]`)
	code, out, _ := runCmd(t, "-findings", stale)
	if code != 1 ||
		!strings.Contains(out, "PROBLEM: stale finding authorization-v1.json/auth-allow-valid") ||
		!strings.Contains(out, "PROBLEM: stale finding authorization-v1.json/auth-expiry-wins-over-expires-at") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestExitOneWhenAnInputHashDiffers(t *testing.T) {
	// Copy the manifest and change one hash. The inputs stay as they are.
	data, err := os.ReadFile("../../INPUT-MANIFEST.sha256")
	if err != nil {
		t.Fatal(err)
	}
	line := strings.SplitN(string(data), "\n", 2)[0]
	if !strings.HasSuffix(line, "*./ISSUE-426.md") || len(line) < 64 {
		t.Fatalf("test setup: the first manifest line is not the issue text: %q", line)
	}
	altered := strings.Replace(string(data), line[:8], "00000000", 1)
	if altered == string(data) {
		t.Fatal("test setup: hash not found in the manifest")
	}
	m := writeTemp(t, "m.sha256", altered)
	code, out, _ := runCmd(t, "-manifest", m)
	if code != 1 || !strings.Contains(out, "input problem: ISSUE-426.md (hash differs)") ||
		!strings.Contains(out, "PROBLEM: input files differ from the pinned manifest") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestExitTwoWhenItCannotRun(t *testing.T) {
	if code, _, errOut := runCmd(t, "-input", filepath.Join(t.TempDir(), "missing")); code != 2 || errOut == "" {
		t.Fatalf("missing input: exit %d err %q", code, errOut)
	}
	if code, _, _ := runCmd(t, "-no-such-flag"); code != 2 {
		t.Fatalf("bad flag: exit %d", code)
	}
	bad := writeTemp(t, "f.json", `{not json`)
	if code, _, _ := runCmd(t, "-findings", bad); code != 2 {
		t.Fatalf("bad findings file: exit %d", code)
	}
}

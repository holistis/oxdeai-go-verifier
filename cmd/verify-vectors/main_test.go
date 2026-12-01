package main

import (
	"bytes"
	"os"
	"path/filepath"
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
		"TOTAL: 48 cases, 47 match, 1 mismatch (1 classified, 0 unclassified), 0 NOT_SUPPORTED",
		"classified as spec-gap: 1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
}

func TestExitOneOnUnclassifiedMismatch(t *testing.T) {
	empty := writeTemp(t, "f.json", `[]`)
	code, out, _ := runCmd(t, "-findings", empty)
	if code != 1 || !strings.Contains(out, "PROBLEM: unclassified mismatch") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestExitOneOnStaleFinding(t *testing.T) {
	stale := writeTemp(t, "f.json", `[
	 {"corpus":"authorization-v1.json","case":"auth-expiry-wins-over-expires-at","class":"spec-gap","gap":"G-01"},
	 {"corpus":"authorization-v1.json","case":"auth-allow-valid","class":"spec-gap","gap":"G-99"}]`)
	code, out, _ := runCmd(t, "-findings", stale)
	if code != 1 || !strings.Contains(out, "PROBLEM: stale finding authorization-v1.json/auth-allow-valid") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestExitOneWhenAnInputHashDiffers(t *testing.T) {
	// Copy the manifest and change one hash. The inputs stay as they are.
	data, err := os.ReadFile("../../INPUT-MANIFEST.sha256")
	if err != nil {
		t.Fatal(err)
	}
	altered := strings.Replace(string(data), "65b8a7eb", "00000000", 1)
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

// Package vectors runs the locked test vector corpora against the canon and
// verify packages and prints one table per corpus.
package vectors

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ManifestResult is the outcome of checking INPUT-MANIFEST.sha256.
type ManifestResult struct {
	Total  int
	OK     int
	Failed []string
}

// CheckManifest recomputes the SHA-256 of every file listed in the manifest.
// Paths in the manifest are relative to the input directory.
func CheckManifest(manifestPath, inputDir string) (ManifestResult, error) {
	f, err := os.Open(manifestPath)
	if err != nil {
		return ManifestResult{}, err
	}
	defer f.Close()
	var res ManifestResult
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		// Format: "<hex>" + " " + "*" or " " + "<path>".
		if len(line) < 66 {
			return res, fmt.Errorf("bad manifest line %q", line)
		}
		want := line[:64]
		name := strings.TrimLeft(line[64:], " *")
		name = strings.TrimPrefix(name, "./")
		res.Total++
		data, err := os.ReadFile(filepath.Join(inputDir, filepath.FromSlash(name)))
		if err != nil {
			res.Failed = append(res.Failed, name+" (unreadable)")
			continue
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != want {
			res.Failed = append(res.Failed, name+" (hash differs)")
			continue
		}
		res.OK++
	}
	return res, sc.Err()
}

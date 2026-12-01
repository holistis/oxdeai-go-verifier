package canon

import (
	"sort"
	"sync"
	"unicode/utf8"
)

// This file implements Unicode Normalization Form C (canonical decomposition,
// canonical ordering, canonical composition) using the generated tables in
// nfc_tables.go and the algorithmic Hangul rules.

type decompEntry struct {
	cp   rune
	full string
}

type cccRange struct {
	lo, hi rune
	class  uint8
}

type composeEntry struct {
	first, second, composite rune
}

const (
	hangulSBase  = 0xAC00
	hangulLBase  = 0x1100
	hangulVBase  = 0x1161
	hangulTBase  = 0x11A7
	hangulLCount = 19
	hangulVCount = 21
	hangulTCount = 28
	hangulNCount = hangulVCount * hangulTCount
	hangulSCount = hangulLCount * hangulNCount
)

var (
	tablesOnce sync.Once
	decompMap  map[rune][]rune
	composeMap map[[2]rune]rune
)

func loadTables() {
	tablesOnce.Do(func() {
		decompMap = make(map[rune][]rune, len(decompTable))
		for _, e := range decompTable {
			decompMap[e.cp] = []rune(e.full)
		}
		composeMap = make(map[[2]rune]rune, len(composeTable))
		for _, e := range composeTable {
			composeMap[[2]rune{e.first, e.second}] = e.composite
		}
	})
}

// combiningClass returns the canonical combining class of r.
func combiningClass(r rune) uint8 {
	if r < 0x300 {
		return 0
	}
	i := sort.Search(len(cccTable), func(i int) bool { return cccTable[i].hi >= r })
	if i < len(cccTable) && cccTable[i].lo <= r {
		return cccTable[i].class
	}
	return 0
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func appendDecomposed(dst []rune, r rune) []rune {
	if r >= hangulSBase && r < hangulSBase+hangulSCount {
		s := r - hangulSBase
		dst = append(dst, hangulLBase+s/hangulNCount, hangulVBase+(s%hangulNCount)/hangulTCount)
		if t := s % hangulTCount; t != 0 {
			dst = append(dst, hangulTBase+t)
		}
		return dst
	}
	if d, ok := decompMap[r]; ok {
		return append(dst, d...)
	}
	return append(dst, r)
}

// reorder applies the canonical ordering algorithm: within each run of code
// points with a non-zero combining class, sort stably by class.
func reorder(rs []rune) {
	for i := 0; i < len(rs); {
		if combiningClass(rs[i]) == 0 {
			i++
			continue
		}
		j := i
		for j < len(rs) && combiningClass(rs[j]) != 0 {
			j++
		}
		run := rs[i:j]
		sort.SliceStable(run, func(a, b int) bool {
			return combiningClass(run[a]) < combiningClass(run[b])
		})
		i = j
	}
}

func composePair(a, b rune) (rune, bool) {
	if a >= hangulLBase && a < hangulLBase+hangulLCount && b >= hangulVBase && b < hangulVBase+hangulVCount {
		return hangulSBase + ((a-hangulLBase)*hangulVCount+(b-hangulVBase))*hangulTCount, true
	}
	if a >= hangulSBase && a < hangulSBase+hangulSCount && (a-hangulSBase)%hangulTCount == 0 &&
		b > hangulTBase && b < hangulTBase+hangulTCount {
		return a + (b - hangulTBase), true
	}
	c, ok := composeMap[[2]rune{a, b}]
	return c, ok
}

// NFC returns s in Unicode Normalization Form C. The input must be valid
// UTF-8. Invalid bytes are not repaired: callers reject them before.
func NFC(s string) string {
	if isASCII(s) {
		return s
	}
	loadTables()
	dec := make([]rune, 0, len(s))
	for _, r := range s {
		dec = appendDecomposed(dec, r)
	}
	reorder(dec)

	out := make([]rune, 0, len(dec))
	starter := -1
	for _, c := range dec {
		cc := combiningClass(c)
		if starter >= 0 {
			last := len(out) - 1
			blocked := last != starter && combiningClass(out[last]) >= cc
			if !blocked {
				if comp, ok := composePair(out[starter], c); ok {
					out[starter] = comp
					continue
				}
			}
		}
		out = append(out, c)
		if cc == 0 {
			starter = len(out) - 1
		}
	}
	return string(out)
}

// IsNFC reports whether s is already in Unicode Normalization Form C.
func IsNFC(s string) bool {
	return NFC(s) == s
}

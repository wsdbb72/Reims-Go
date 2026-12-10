package reims

import "regexp"

// Precompiled patterns used inside ParseShow's per-line loop.
var (
	reShowCols   = regexp.MustCompile(`\s{2,}`)
	reShowSSHOn  = regexp.MustCompile(`ssh on [^:]+:(\d+)`)
	reShowDigits = regexp.MustCompile(`(\d+)`)
	reShowParen  = regexp.MustCompile(`\(([^)]+)\)`)
)

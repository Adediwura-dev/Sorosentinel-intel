package homedomain

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzParseTOML checks that the reader never panics or hangs on hostile
// input. Run with: go test -fuzz=FuzzParseTOML ./internal/detectors/homedomain
func FuzzParseTOML(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join(testdata, "*.toml"))
	for _, name := range files {
		if b, err := os.ReadFile(name); err == nil {
			f.Add(b)
		}
	}
	for _, seed := range hostileTOMLSeeds() {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxTOMLBytes {
			return
		}
		_, _ = parseCurrencies(b)
	})
}

// hostileTOMLSeeds are edge cases aimed at the limits in internal/tomldoc and
// tomldoc.Parse: recursion depth, control and bidi characters, huge strings and
// tokens, malformed tables and arrays, duplicate keys, hostile escapes and the
// entry caps. Every seed is at or under MaxTOMLBytes so the fuzz target parses
// it instead of skipping it.
func hostileTOMLSeeds() []string {
	return []string{
		// Arrays nested well past maxDepth (32).
		"x = " + strings.Repeat("[", 64) + strings.Repeat("]", 64),
		// Inline tables nested well past maxDepth.
		"x = " + strings.Repeat("{a = ", 64) + "1" + strings.Repeat("}", 64),
		// Unterminated deep array at the end of input.
		"ACCOUNTS = " + strings.Repeat("[", 200),
		// Huge string value just under MaxTOMLBytes.
		"NETWORK_PASSPHRASE = \"" + strings.Repeat("A", MaxTOMLBytes-64) + "\"",
		// Huge unterminated string running to EOF.
		"[[CURRENCIES]]\ncode = \"" + strings.Repeat("a", MaxTOMLBytes-64),
		// NUL byte inside a basic string.
		"[[CURRENCIES]]\ncode = \"US\x00DC\"\nissuer = \"G\"\n",
		// DEL, vertical tab, form feed and a bare carriage return.
		"a = \"\x7f\x0b\x0c\"\rb = 1\r",
		// Right-to-left override and zero-width space in a code.
		"[[CURRENCIES]]\ncode = \"US\u202eDC\u200b\"\n",
		// Malformed and unterminated table headers.
		"[[CURRENCIES]\ncode = \"USDC\"\n[[[CURRENCIES]]]\n[",
		// Root CURRENCIES array mixed with the [[CURRENCIES]] form.
		"[[CURRENCIES]]\ncode = \"USDC\"\nCURRENCIES = [{code = \"XLM\"}]\n",
		// Duplicate key inside one CURRENCIES entry.
		"[[CURRENCIES]]\ncode = \"USDC\"\ncode = \"EURC\"\n",
		// Valid entry followed by trailing garbage.
		"[[CURRENCIES]]\ncode = \"USDC\"\nissuer = \"G\"\n???\n",
		// Invalid UTF-8 bytes and lone surrogate / out-of-range escapes.
		"code = \"\xff\xfe\"\r\nx = \"\\uD800\\U00110000\"\n",
		// Unterminated multiline basic string with line-ending backslashes.
		"x = \"\"\"" + strings.Repeat("\\\n", 100) + "\\",
		// Overlong bare token and a very long dotted key path.
		"x = " + strings.Repeat("9", 4096) + "\n" + strings.Repeat("a.", 2000) + "b = 1\n",
		// More inline CURRENCIES entries than maxCurrencies.
		"CURRENCIES = [" + strings.Repeat("{},", 4100) + "{}]",
		// More [[CURRENCIES]] tables than maxCurrencies.
		strings.Repeat("[[CURRENCIES]]\n", 4100),
		// More ACCOUNTS entries than maxAccounts.
		"ACCOUNTS = [" + strings.Repeat("\"G\",", 1001) + "\"G\"]",
	}
}

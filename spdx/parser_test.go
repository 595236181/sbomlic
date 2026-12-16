package spdx

import (
	"errors"
	"testing"
)

func TestParseValid(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"single", "MIT", "MIT"},
		{"or", "MIT OR Apache-2.0", "MIT OR Apache-2.0"},
		{"and", "MIT AND Apache-2.0", "MIT AND Apache-2.0"},
		{"and binds tighter than or", "MIT AND Apache-2.0 OR GPL-2.0-only", "MIT AND Apache-2.0 OR GPL-2.0-only"},
		{"or right of and", "MIT OR Apache-2.0 AND GPL-2.0-only", "MIT OR Apache-2.0 AND GPL-2.0-only"},
		{"parens kept when needed", "(MIT OR Apache-2.0) AND GPL-2.0-only", "(MIT OR Apache-2.0) AND GPL-2.0-only"},
		{"redundant parens dropped", "MIT AND (Apache-2.0 AND GPL-2.0-only)", "MIT AND Apache-2.0 AND GPL-2.0-only"},
		{"redundant parens dropped 2", "(MIT OR Apache-2.0) OR GPL-2.0-only", "MIT OR Apache-2.0 OR GPL-2.0-only"},
		{"nested groups", "((MIT))", "MIT"},
		{"with", "Apache-2.0 WITH LLVM-exception", "Apache-2.0 WITH LLVM-exception"},
		{"with inside or", "MIT OR Apache-2.0 WITH LLVM-exception", "MIT OR Apache-2.0 WITH LLVM-exception"},
		{"with inside and", "Apache-2.0 WITH LLVM-exception AND MIT", "Apache-2.0 WITH LLVM-exception AND MIT"},
		{"plus", "GPL-2.0+", "GPL-2.0+"},
		{"plus with exception", "GPL-2.0+ WITH Classpath-exception-2.0", "GPL-2.0+ WITH Classpath-exception-2.0"},
		{"license ref", "LicenseRef-EULA", "LicenseRef-EULA"},
		{"document ref", "DocumentRef-sbom:LicenseRef-EULA", "DocumentRef-sbom:LicenseRef-EULA"},
		{"document ref inside and", "MIT AND DocumentRef-sbom:LicenseRef-EULA", "MIT AND DocumentRef-sbom:LicenseRef-EULA"},
		{"none", "NONE", "NONE"},
		{"noassertion", "NOASSERTION", "NOASSERTION"},
		{"dotted identifier", "BSD-3-Clause", "BSD-3-Clause"},
		{"whitespace collapsed", "   MIT\tOR\nApache-2.0  ", "MIT OR Apache-2.0"},
		{"three operands", "MIT OR Apache-2.0 OR BSD-3-Clause", "MIT OR Apache-2.0 OR BSD-3-Clause"},
		{"mixed groups", "(MIT AND BSD-3-Clause) OR (Apache-2.0 AND MPL-2.0)", "MIT AND BSD-3-Clause OR Apache-2.0 AND MPL-2.0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, err := Parse(tt.in)
			if err != nil {
				t.Fatalf("Parse(%q) failed: %v", tt.in, err)
			}
			if got := n.String(); got != tt.want {
				t.Errorf("Parse(%q).String() = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	tests := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"whitespace only", "   \t\n "},
		{"trailing operator", "MIT AND"},
		{"leading operator", "AND MIT"},
		{"double operator", "MIT OR OR Apache-2.0"},
		{"missing operator", "MIT Apache-2.0"},
		{"unclosed group", "(MIT"},
		{"unopened group", "MIT)"},
		{"empty group", "()"},
		{"with without exception", "MIT WITH"},
		{"with group", "MIT WITH (Apache-2.0)"},
		{"lowercase or", "MIT or Apache-2.0"},
		{"lowercase and", "MIT and Apache-2.0"},
		{"lowercase with", "MIT with LLVM-exception"},
		{"colon without document ref", "LicenseRef-a:LicenseRef-b"},
		{"colon target not a ref", "DocumentRef-a:MIT"},
		{"bare document ref", "DocumentRef-a"},
		{"plus on license ref", "LicenseRef-a+"},
		{"plus on document ref", "DocumentRef-a:LicenseRef-b+"},
		{"double plus", "MIT++"},
		{"unclosed inner group", "MIT AND (Apache-2.0 OR GPL-2.0"},
		{"stray colon", "MIT OR Apache-2.0:LicenseRef-a"},
		{"bad character", "MIT & Apache-2.0"},
		{"bad character 2", "MIT@2.0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, err := Parse(tt.in)
			if err == nil {
				t.Fatalf("Parse(%q) succeeded as %q, want an error", tt.in, n)
			}
			var pe *ParseError
			if !errors.As(err, &pe) {
				t.Fatalf("Parse(%q) error is %T, want *ParseError", tt.in, err)
			}
			if pe.Pos < 0 || pe.Pos > len(tt.in) {
				t.Errorf("Parse(%q) reports offset %d outside the input", tt.in, pe.Pos)
			}
		})
	}
}

// TestParseOffsets pins the offsets reported for a few representative failures,
// so that callers can underline the problem in the original string.
func TestParseOffsets(t *testing.T) {
	tests := []struct {
		in   string
		want int
	}{
		{"MIT AND", 7},
		{"MIT Apache-2.0", 4},
		{"MIT OR (Apache-2.0", 18},
		{"MIT & Apache-2.0", 4},
	}
	for _, tt := range tests {
		_, err := Parse(tt.in)
		var pe *ParseError
		if !errors.As(err, &pe) {
			t.Fatalf("Parse(%q): got %v, want *ParseError", tt.in, err)
		}
		if pe.Pos != tt.want {
			t.Errorf("Parse(%q) offset = %d, want %d (%v)", tt.in, pe.Pos, tt.want, err)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	for _, in := range []string{
		"MIT",
		"MIT OR Apache-2.0",
		"(MIT OR Apache-2.0) AND GPL-2.0-only",
		"Apache-2.0 WITH LLVM-exception",
		"GPL-2.0+ WITH Classpath-exception-2.0",
		"DocumentRef-sbom:LicenseRef-EULA OR MIT",
		"((MIT AND BSD-3-Clause) OR MPL-2.0) AND NOASSERTION",
		"MIT AND (BSD-3-Clause OR (Apache-2.0 AND MPL-2.0))",
	} {
		first, err := Parse(in)
		if err != nil {
			t.Fatalf("Parse(%q): %v", in, err)
		}
		rendered := first.String()
		second, err := Parse(rendered)
		if err != nil {
			t.Fatalf("re-parsing %q (from %q) failed: %v", rendered, in, err)
		}
		if second.String() != rendered {
			t.Errorf("rendering is not stable for %q: %q then %q", in, rendered, second.String())
		}
		if !Equal(first, second) {
			t.Errorf("Equal failed between %q and its re-parse", in)
		}
	}
}

func TestEqual(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"MIT", "MIT", true},
		{"MIT OR Apache-2.0", "Apache-2.0 OR MIT", true},
		{"MIT AND (BSD-3-Clause AND Apache-2.0)", "(MIT AND BSD-3-Clause) AND Apache-2.0", true},
		{"MIT OR MIT", "MIT", true},
		{"MIT OR Apache-2.0", "MIT AND Apache-2.0", false},
		{"MIT", "MIT+", false},
	}
	for _, tt := range tests {
		a, b := MustParse(tt.a), MustParse(tt.b)
		if got := Equal(a, b); got != tt.want {
			t.Errorf("Equal(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestMustParsePanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("MustParse did not panic on invalid input")
		}
	}()
	MustParse("MIT AND")
}

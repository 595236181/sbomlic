package spdx

import "testing"

func TestNormalize(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"leaf unchanged", "MIT", "MIT"},
		{"duplicate operands collapse", "MIT OR MIT", "MIT"},
		{"duplicate operands collapse under and", "MIT AND MIT AND MIT", "MIT"},
		{"operands sort", "MIT OR Apache-2.0", "Apache-2.0 OR MIT"},
		{"chain flattens", "MIT AND (BSD-3-Clause AND Apache-2.0)", "Apache-2.0 AND BSD-3-Clause AND MIT"},
		{"chain flattens across groups", "(MIT OR Apache-2.0) OR MPL-2.0", "Apache-2.0 OR MIT OR MPL-2.0"},
		{"different operator keeps group", "(MIT OR Apache-2.0) AND GPL-2.0", "(Apache-2.0 OR MIT) AND GPL-2.0"},
		{"with stays attached", "Apache-2.0 WITH LLVM-exception OR MIT", "Apache-2.0 WITH LLVM-exception OR MIT"},
		{"with sorts after plain id", "MIT OR Apache-2.0 WITH LLVM-exception", "Apache-2.0 WITH LLVM-exception OR MIT"},
		{"refs sort with ids", "LicenseRef-EULA OR MIT", "LicenseRef-EULA OR MIT"},
		{"special unchanged", "NONE", "NONE"},
		{"plus preserved", "GPL-2.0+ OR MIT", "GPL-2.0+ OR MIT"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Normalize(MustParse(tt.in)).String()
			if got != tt.want {
				t.Errorf("Normalize(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestNormalizeNil(t *testing.T) {
	if got := Normalize(nil); got != nil {
		t.Errorf("Normalize(nil) = %v, want nil", got)
	}
}

// TestNormalizeIsIdempotent guards the property that makes canonical forms
// usable as map keys and deduplication signals.
func TestNormalizeIsIdempotent(t *testing.T) {
	for _, in := range []string{
		"MIT AND (BSD-3-Clause AND Apache-2.0)",
		"(MIT OR Apache-2.0) AND GPL-2.0",
		"Apache-2.0 WITH LLVM-exception OR MIT",
		"DocumentRef-a:LicenseRef-b AND MIT",
		"GPL-2.0+ OR (MPL-2.0 AND MIT)",
	} {
		once := Normalize(MustParse(in)).String()
		twice := Normalize(MustParse(once)).String()
		if once != twice {
			t.Errorf("Normalize is not idempotent for %q: %q then %q", in, once, twice)
		}
	}
}

// TestNormalizePreservesMeaning checks that canonicalisation never changes which
// licences are permitted, by comparing a form against a hand-written equivalent.
func TestNormalizePreservesMeaning(t *testing.T) {
	tests := []struct {
		a, b string
	}{
		{"MIT AND (BSD-3-Clause AND Apache-2.0)", "Apache-2.0 AND BSD-3-Clause AND MIT"},
		{"(MIT OR Apache-2.0) AND GPL-2.0", "GPL-2.0 AND (Apache-2.0 OR MIT)"},
		{"MIT OR MIT", "MIT"},
	}
	for _, tt := range tests {
		if !Equal(MustParse(tt.a), MustParse(tt.b)) {
			t.Errorf("Equal(%q, %q) = false, want true", tt.a, tt.b)
		}
	}
}

func TestFlattenOp(t *testing.T) {
	n := MustParse("MIT AND (BSD-3-Clause AND (Apache-2.0 AND MPL-2.0))")
	got := flattenOp(n, And)
	if len(got) != 4 {
		t.Fatalf("flattenOp found %d operands, want 4: %v", len(got), got)
	}
}

func TestCollectors(t *testing.T) {
	n := MustParse("(MIT OR DocumentRef-a:LicenseRef-b) AND Apache-2.0 WITH LLVM-exception")

	if got := LicenseIDs(n); len(got) != 2 || got[0] != "MIT" || got[1] != "Apache-2.0" {
		t.Errorf("LicenseIDs = %v, want [MIT Apache-2.0]", got)
	}
	if got := RefIDs(n); len(got) != 1 || got[0] != "LicenseRef-b" {
		t.Errorf("RefIDs = %v, want [LicenseRef-b]", got)
	}
	if got := ExceptionIDs(n); len(got) != 1 || got[0] != "LLVM-exception" {
		t.Errorf("ExceptionIDs = %v, want [LLVM-exception]", got)
	}
}

func TestWalkNil(t *testing.T) {
	calls := 0
	Walk(nil, func(Node) { calls++ })
	if calls != 0 {
		t.Errorf("Walk(nil) called fn %d times, want 0", calls)
	}
}

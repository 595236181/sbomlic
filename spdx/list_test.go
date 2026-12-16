package spdx

import (
	"strings"
	"sync"
	"testing"
)

func TestEmbeddedList(t *testing.T) {
	r, err := Embedded()
	if err != nil {
		t.Fatalf("Embedded: %v", err)
	}

	licenses, exceptions, version := Stats(r)
	if licenses < 500 {
		t.Errorf("embedded list has %d licenses, expected the full SPDX set", licenses)
	}
	if exceptions < 50 {
		t.Errorf("embedded list has %d exceptions, expected the full SPDX set", exceptions)
	}
	if !strings.Contains(version, ".") {
		t.Errorf("embedded list version = %q, expected a dotted release", version)
	}
	if EmbeddedVersion() != version {
		t.Errorf("EmbeddedVersion() = %q, but Stats reported %q", EmbeddedVersion(), version)
	}
}

func TestEmbeddedLookups(t *testing.T) {
	r := MustEmbedded()

	for _, id := range []string{"MIT", "Apache-2.0", "BSD-3-Clause", "GPL-2.0-only", "MPL-2.0", "AGPL-3.0-only"} {
		if _, ok := r.License(id); !ok {
			t.Errorf("License(%q) reported unknown, but it is on the SPDX list", id)
		}
	}
	for _, id := range []string{"MITT", "Apache", "GPL-4.0", "mit"} {
		if _, ok := r.License(id); ok {
			t.Errorf("License(%q) reported known, but it is not a valid SPDX identifier", id)
		}
	}
	for _, id := range []string{"LLVM-exception", "Classpath-exception-2.0", "Bison-exception-2.2"} {
		if _, ok := r.Exception(id); !ok {
			t.Errorf("Exception(%q) reported unknown, but it is on the SPDX list", id)
		}
	}
	if _, ok := r.Exception("MIT"); ok {
		t.Error("Exception(MIT) reported known; licenses and exceptions must stay separate")
	}
}

func TestEmbeddedFlags(t *testing.T) {
	r := MustEmbedded()

	if info, _ := r.License("GPL-2.0"); !info.Deprecated {
		t.Error("GPL-2.0 should be flagged deprecated")
	}
	if info, _ := r.License("GPL-2.0-only"); info.Deprecated {
		t.Error("GPL-2.0-only should not be flagged deprecated")
	}
	if info, _ := r.License("MIT"); !info.OSIApproved {
		t.Error("MIT should be flagged OSI approved")
	}
	if info, _ := r.License("3D-Slicer-1.0"); info.OSIApproved {
		t.Error("3D-Slicer-1.0 is not OSI approved; the flag is not being carried through")
	}
	if info, _ := r.License("GPL-2.0"); info.ID != "GPL-2.0" {
		t.Errorf("Info.ID = %q, want the identifier that was looked up", info.ID)
	}
}

func TestNewResolverOverride(t *testing.T) {
	lic := []byte(`{"licenseListVersion":"9.9.9","licenses":[{"licenseId":"Foo-1.0","isOsiApproved":true}]}`)
	exc := []byte(`{"licenseListVersion":"9.9.9","exceptions":[{"licenseExceptionId":"Foo-exception"}]}`)

	r, err := NewResolver(lic, exc)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	if _, ok := r.License("Foo-1.0"); !ok {
		t.Error("the overridden list should know Foo-1.0")
	}
	if info, _ := r.License("Foo-1.0"); !info.OSIApproved {
		t.Error("the overridden list should carry the OSI flag")
	}
	if _, ok := r.License("MIT"); ok {
		t.Error("an overridden license list replaces the embedded one entirely; MIT should be unknown")
	}
	if _, ok := r.Exception("Foo-exception"); !ok {
		t.Error("the overridden exception list should be used")
	}
	if _, ok := r.Exception("LLVM-exception"); ok {
		t.Error("an overridden exception list replaces the embedded one; LLVM-exception should be unknown")
	}
	if _, _, version := Stats(r); version != "9.9.9" {
		t.Errorf("version = %q, want 9.9.9", version)
	}
}

func TestNewResolverPartialOverride(t *testing.T) {
	lic := []byte(`{"licenseListVersion":"9.9.9","licenses":[{"licenseId":"Foo-1.0"}]}`)

	// Only the license list is replaced; exceptions must still come from the
	// embedded data.
	r, err := NewResolver(lic, nil)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	if _, ok := r.License("MIT"); ok {
		t.Error("MIT should be unknown once the license list is overridden")
	}
	if _, ok := r.Exception("LLVM-exception"); !ok {
		t.Error("LLVM-exception should still resolve from the embedded exception list")
	}
}

func TestNewResolverErrors(t *testing.T) {
	tests := []struct {
		name  string
		lic   []byte
		exc   []byte
		wants string
	}{
		{"malformed licenses", []byte("{not json"), nil, "licenses.json"},
		{"empty licenses", []byte(`{"licenses":[]}`), nil, "no licenses"},
		{"malformed exceptions", nil, []byte("{not json"), "exceptions.json"},
		{"empty exceptions", nil, []byte(`{"exceptions":[]}`), "no exceptions"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewResolver(tt.lic, tt.exc)
			if err == nil {
				t.Fatalf("NewResolver accepted %v / %v", tt.lic, tt.exc)
			}
			if !strings.Contains(err.Error(), tt.wants) {
				t.Errorf("error %q does not mention %q", err, tt.wants)
			}
		})
	}
}

func TestStatsUnknownResolver(t *testing.T) {
	licenses, exceptions, version := Stats(AllowAll{})
	if licenses != 0 || exceptions != 0 || version != "" {
		t.Errorf("Stats(AllowAll) = %d, %d, %q, want zeros", licenses, exceptions, version)
	}
}

// TestConcurrentAccess exercises the lazy load of the embedded list. The race
// detector turns this into a real check of the sync.Once guard.
func TestConcurrentAccess(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := MustEmbedded()
			if _, ok := r.License("MIT"); !ok {
				t.Error("concurrent lookup lost MIT")
			}
		}()
	}
	wg.Wait()
}

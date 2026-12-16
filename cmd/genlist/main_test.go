package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompactLicenses(t *testing.T) {
	in := []upstreamLicense{
		{LicenseID: "MIT", IsOSIApproved: true},
		{LicenseID: ""}, // blank entries are skipped rather than emitted
		{LicenseID: "GPL-2.0", IsDeprecated: true},
		{LicenseID: "Apache-2.0"},
	}

	got := compactLicenses(in)
	want := []compactEntry{
		{ID: "Apache-2.0"},
		{ID: "GPL-2.0", Deprecated: true},
		{ID: "MIT", OSI: true},
	}
	if len(got) != len(want) {
		t.Fatalf("compactLicenses returned %d entries, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestCompactExceptions(t *testing.T) {
	in := []upstreamException{
		{LicenseExceptionID: "LLVM-exception"},
		{LicenseExceptionID: ""},
		{LicenseExceptionID: "Bison-exception-2.2", IsDeprecated: true},
	}

	got := compactExceptions(in)
	want := []compactEntry{
		{ID: "Bison-exception-2.2", Deprecated: true},
		{ID: "LLVM-exception"},
	}
	if len(got) != len(want) {
		t.Fatalf("compactExceptions returned %d entries, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestRunWritesCompactedList(t *testing.T) {
	dir := t.TempDir()
	lic := filepath.Join(dir, "licenses.json")
	exc := filepath.Join(dir, "exceptions.json")
	out := filepath.Join(dir, "nested", "list.json")

	write(t, lic, `{"licenseListVersion":"3.30.0","licenses":[
		{"licenseId":"MIT","isOsiApproved":true},
		{"licenseId":"GPL-2.0","isDeprecatedLicenseId":true}]}`)
	write(t, exc, `{"licenseListVersion":"3.30.0","exceptions":[
		{"licenseExceptionId":"LLVM-exception"}]}`)

	if err := run(lic, exc, out); err != nil {
		t.Fatalf("run: %v", err)
	}

	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("run did not create the output directory: %v", err)
	}
	var got compactList
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if got.Version != "3.30.0" {
		t.Errorf("version = %q, want 3.30.0", got.Version)
	}
	if len(got.Licenses) != 2 || len(got.Exceptions) != 1 {
		t.Errorf("counts = %d licenses, %d exceptions, want 2 and 1",
			len(got.Licenses), len(got.Exceptions))
	}
	// The generated file is committed, so it has to be byte-stable.
	if err := run(lic, exc, out); err != nil {
		t.Fatalf("second run: %v", err)
	}
	again, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(raw) != string(again) {
		t.Error("regenerating the same inputs produced different bytes")
	}
}

func TestRunVersionFallsBackToExceptions(t *testing.T) {
	dir := t.TempDir()
	lic := filepath.Join(dir, "licenses.json")
	exc := filepath.Join(dir, "exceptions.json")

	write(t, lic, `{"licenses":[{"licenseId":"MIT"}]}`)
	write(t, exc, `{"licenseListVersion":"3.31.0","exceptions":[{"licenseExceptionId":"X-exception"}]}`)

	if err := run(lic, exc, filepath.Join(dir, "list.json")); err != nil {
		t.Fatalf("run: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "list.json"))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var got compactList
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Version != "3.31.0" {
		t.Errorf("version = %q, want the exceptions file to supply it", got.Version)
	}
}

func TestRunErrors(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	write(t, good, `{"licenseListVersion":"1.0","licenses":[{"licenseId":"MIT"}],
		"exceptions":[{"licenseExceptionId":"X-exception"}]}`)
	emptyLic := filepath.Join(dir, "empty-lic.json")
	write(t, emptyLic, `{"licenseListVersion":"1.0","licenses":[]}`)
	emptyExc := filepath.Join(dir, "empty-exc.json")
	write(t, emptyExc, `{"licenseListVersion":"1.0","exceptions":[]}`)
	broken := filepath.Join(dir, "broken.json")
	write(t, broken, `{not json`)

	out := filepath.Join(dir, "out", "list.json")

	tests := []struct {
		name  string
		lic   string
		exc   string
		wants string
	}{
		{"missing licenses file", filepath.Join(dir, "absent.json"), good, "absent.json"},
		{"missing exceptions file", good, filepath.Join(dir, "absent.json"), "absent.json"},
		{"no licenses", emptyLic, good, "no entries"},
		{"no exceptions", good, emptyExc, "no entries"},
		{"malformed licenses", broken, good, "decode licenses"},
		{"malformed exceptions", good, broken, "decode exceptions"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := run(tt.lic, tt.exc, out)
			if err == nil {
				t.Fatalf("run accepted %s / %s", tt.lic, tt.exc)
			}
			if !strings.Contains(err.Error(), tt.wants) {
				t.Errorf("error %q does not mention %q", err, tt.wants)
			}
		})
	}
}

func TestReadLocalFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.json")
	write(t, path, `{"a":1}`)
	data, err := read(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(string(data), `"a":1`) {
		t.Errorf("read returned %q", data)
	}
	if _, err := read(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Error("read accepted a missing file")
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

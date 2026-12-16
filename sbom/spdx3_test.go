package sbom

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/595236181/sbomlic/spdx"
)

// decode parses a JSON object for tests that exercise an internal helper directly.
func decode(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("decode %q: %v", s, err)
	}
	return m
}

func TestScanSPDX3(t *testing.T) {
	rep, err := Scan(fixture(t, "spdx-3.0.1.jsonld"), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if rep.Format != FormatSPDX {
		t.Errorf("Format = %q, want spdx", rep.Format)
	}
	if rep.SpecVersion != "SPDX-3.0.1" {
		t.Errorf("SpecVersion = %q, want SPDX-3.0.1", rep.SpecVersion)
	}

	got := indexFindings(rep)
	tests := []struct {
		path  string
		value string
		kind  Kind
		want  spdx.Severity
	}{
		{"@graph[3].simplelicensing_licenseExpression", "Apache-2.0 AND LicenseRef-EULA", KindExpression, spdx.SeverityInfo},
		{"@graph[5].simplelicensing_licenseExpression", "MITT OR Apache-2.0", KindExpression, spdx.SeverityError},
		{"@graph[6].simplelicensing_licenseExpression", "LicenseRef-NeverDeclared AND MIT", KindExpression, spdx.SeverityError},
		{"@graph[7].simplelicensing_licenseExpression", "GPL-2.0+", KindExpression, spdx.SeverityWarning},
		{"@graph[8].expandedlicensing_member[0]", "BSD-3-Clause", KindID, spdx.SeverityInfo},
		{"@graph[8].expandedlicensing_member[1]", "MITT", KindID, spdx.SeverityError},
		{"@graph[9].expandedlicensing_member[0]", "MPL-2.0", KindID, spdx.SeverityInfo},
		{"@graph[10].expandedlicensing_subjectLicense", "GPL-2.0-only", KindID, spdx.SeverityInfo},
		{"@graph[12].expandedlicensing_subjectLicense", "GPL-2.0", KindID, spdx.SeverityWarning},
		{"@graph[13].expandedlicensing_member[0]", "Apache-2.0", KindID, spdx.SeverityInfo},
	}
	for _, tt := range tests {
		f, ok := got[tt.path]
		if !ok {
			t.Errorf("no finding at %s; have %v", tt.path, sortedKeys(got))
			continue
		}
		if f.Kind != tt.kind {
			t.Errorf("%s: Kind = %v, want %v", tt.path, f.Kind, tt.kind)
		}
		if f.Value != tt.value {
			t.Errorf("%s: Value = %q, want %q", tt.path, f.Value, tt.value)
		}
		if s := f.WorstSeverity(); s != tt.want {
			t.Errorf("%s: severity = %v, want %v (%v)", tt.path, s, tt.want, f.Issues)
		}
	}

	// A nested set must be reached through its parent's member list.
	if _, ok := got["@graph[9].expandedlicensing_member[0]"]; !ok {
		t.Error("the disjunctive set referenced from @graph[8] was not walked")
	}
	// A custom licence resolved through the graph must not be reported as unknown.
	for _, path := range []string{
		"@graph[10].expandedlicensing_subjectAddition",
		"@graph[9].expandedlicensing_member[1]",
	} {
		if f, ok := got[path]; ok {
			t.Errorf("%s should produce no finding, got %+v", path, f.Issues)
		}
	}

	c := rep.Counts()
	// 11 findings from the expression and expanded-set cases, plus 4 from the two
	// WithAdditionOperator elements that exercise the exception list.
	if c.Total() != 15 {
		t.Errorf("Counts total = %d, want 15: %+v", c.Total(), c)
	}
	if c.Error != 4 || c.Warning != 3 {
		t.Errorf("Counts = %+v, want 4 errors and 3 warnings", c)
	}
}

// TestScanSPDX3DanglingReference covers the expanded-form analogue of an
// undeclared LicenseRef: a member URI that matches nothing in the graph.
func TestScanSPDX3DanglingReference(t *testing.T) {
	rep, err := Scan(fixture(t, "spdx-3.0.1.jsonld"), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	f, ok := indexFindings(rep)["@graph[13].expandedlicensing_member[1]"]
	if !ok {
		t.Fatal("no finding for the dangling reference")
	}
	if f.WorstSeverity() != spdx.SeverityWarning {
		t.Errorf("severity = %v, want warning", f.WorstSeverity())
	}
	if !strings.Contains(f.Issues[0].Message, "does not resolve") {
		t.Errorf("message %q should say the reference does not resolve", f.Issues[0].Message)
	}
}

// TestScanSPDX3CustomIDIsDeclared checks that both declaration routes count: the
// customIdToUri dictionary and the CustomLicense element's own identifier.
func TestScanSPDX3CustomIDIsDeclared(t *testing.T) {
	rep, err := Scan(fixture(t, "spdx-3.0.1.jsonld"), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	f := indexFindings(rep)["@graph[3].simplelicensing_licenseExpression"]
	if len(f.Issues) != 0 {
		t.Errorf("LicenseRef-EULA should resolve via customIdToUri, got %v", f.Issues)
	}
}

func TestScanSPDX3CycleIsBounded(t *testing.T) {
	// Two sets that each list the other as a member.
	doc := `{
	  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
	  "@graph": [
	    {"type":"CreationInfo","@id":"_:ci","specVersion":"3.0.1"},
	    {"type":"expandedlicensing_ConjunctiveLicenseSet","spdxId":"https://e/a",
	      "expandedlicensing_member":["https://e/b"]},
	    {"type":"expandedlicensing_ConjunctiveLicenseSet","spdxId":"https://e/b",
	      "expandedlicensing_member":["https://e/a"]}
	  ]}`
	rep, err := Scan([]byte(doc), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	// The seen-set stops the recursion before the depth limit, so the report is
	// empty rather than stack-overflowing.
	if rep.Counts().Total() != 0 {
		t.Errorf("Findings = %+v, want none", rep.Findings)
	}
}

// TestScanSPDX3ValidatesAdditionsAgainstTheExceptionList is a regression test.
// SPDX 3 writes both licences and additions as spdx.org/licenses URIs, so treating
// subjectAddition as a licence produced "unknown SPDX license identifier
// Autoconf-exception-2.0" on the specification's own example document.
func TestScanSPDX3ValidatesAdditionsAgainstTheExceptionList(t *testing.T) {
	rep, err := Scan(fixture(t, "spdx-3.0.1.jsonld"), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	got := indexFindings(rep)

	// A real exception must resolve, and must be reported as an exception.
	f := got["@graph[14].expandedlicensing_subjectAddition"]
	if f.Kind != KindException {
		t.Errorf("subjectAddition kind = %v, want exception", f.Kind)
	}
	if f.Value != "Classpath-exception-2.0" {
		t.Errorf("subjectAddition value = %q", f.Value)
	}
	if len(f.Issues) != 0 {
		t.Errorf("a valid exception was rejected: %v", f.Issues)
	}

	// A licence used where an exception belongs must fail against the exception
	// list, not the licence list.
	bad := got["@graph[15].expandedlicensing_subjectAddition"]
	if bad.WorstSeverity() != spdx.SeverityError {
		t.Fatalf("a licence in the addition position should be an error, got %+v", bad.Issues)
	}
	if !strings.Contains(bad.Issues[0].Message, "exception identifier") {
		t.Errorf("message %q should name the exception list", bad.Issues[0].Message)
	}
}

// TestScanSPDX3DepthLimit drives the nesting guard with a chain longer than the
// limit. The cycle test above is stopped by the seen set before depth matters, so
// this is what proves the bound exists.
func TestScanSPDX3DepthLimit(t *testing.T) {
	const chain = maxExpandDepth + 5

	elems := make([]string, 0, chain+1)
	elems = append(elems, `{"type":"CreationInfo","@id":"_:ci","specVersion":"3.0.1"}`)
	for i := range chain {
		member := "http://spdx.org/licenses/MIT"
		if i+1 < chain {
			member = fmt.Sprintf("https://e/s%d", i+1)
		}
		elems = append(elems, fmt.Sprintf(
			`{"type":"expandedlicensing_ConjunctiveLicenseSet","spdxId":"https://e/s%d","expandedlicensing_member":[%q]}`,
			i, member))
	}
	doc := `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[` +
		strings.Join(elems, ",") + "]}"

	rep, err := Scan([]byte(doc), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	var found bool
	for _, f := range rep.Findings {
		if len(f.Issues) == 0 {
			continue
		}
		if strings.Contains(f.Issues[0].Message, "reference cycle") {
			found = true
			if f.WorstSeverity() != spdx.SeverityError {
				t.Errorf("depth exceeded should be an error, got %v", f.WorstSeverity())
			}
		}
	}
	if !found {
		t.Errorf("expected a depth-limit finding for a chain of %d sets, got %+v", chain, rep.Findings)
	}
}

func TestSPDX3Version(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"creationinfo specVersion", `{"@graph":[{"type":"CreationInfo","specVersion":"3.0.1"}]}`, "3.0.1"},
		{"context fallback", `{"@context":"https://spdx.org/rdf/3.0.0/spdx-context.jsonld","@graph":[{"type":"Person"}]}`, "3.0.0"},
		{"no graph", `{"spdxVersion":"SPDX-2.3"}`, ""},
		{"graph without version", `{"@graph":[{"type":"Person"}]}`, ""},
		{"2.x inside graph ignored", `{"@graph":[{"type":"CreationInfo","specVersion":"2.3"}]}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := decode(t, tt.in)
			if got := spdx3Version(root); got != tt.want {
				t.Errorf("spdx3Version = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestScanSPDX2IsNotRoutedToSPDX3 guards the detection order: a 2.3 JSON document
// must keep using the 2.x visitor.
func TestScanSPDX2IsNotRoutedToSPDX3(t *testing.T) {
	rep, err := Scan(fixture(t, "spdx-2.3.json"), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if rep.SpecVersion != "SPDX-2.3" {
		t.Errorf("SpecVersion = %q, want SPDX-2.3", rep.SpecVersion)
	}
	if _, ok := indexFindings(rep)["packages[0].licenseConcluded"]; !ok {
		t.Error("the 2.x visitor did not run")
	}
}

func TestScanSPDX3WithAllowAll(t *testing.T) {
	rep, err := Scan(fixture(t, "spdx-3.0.1.jsonld"), spdx.AllowAll{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	c := rep.Counts()
	if c.Total() != 15 {
		t.Errorf("Counts total = %d, want 15", c.Total())
	}
	// Only identifier lookups are suppressed. The undeclared reference stays an
	// error, and the two warnings are the dangling reference plus the deprecated
	// "+" syntax, which is a grammar rule rather than a list lookup.
	if c.Error != 1 {
		t.Errorf("Counts = %+v, want 1 error (the undeclared reference)", c)
	}
	if c.Warning != 2 {
		t.Errorf("Counts = %+v, want 2 warnings (dangling reference and \"+\" syntax)", c)
	}
}

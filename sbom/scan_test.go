package sbom

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/595236181/sbomlic/spdx"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	path := filepath.Join("..", "testdata", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	return data
}

func indexFindings(rep *Report) map[string]Finding {
	out := make(map[string]Finding, len(rep.Findings))
	for _, f := range rep.Findings {
		out[f.Path] = f
	}
	return out
}

func sortedKeys(m map[string]Finding) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestScanCycloneDX(t *testing.T) {
	rep, err := Scan(fixture(t, "cyclonedx-1.6.json"), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if rep.Format != FormatCycloneDX {
		t.Errorf("Format = %q, want %q", rep.Format, FormatCycloneDX)
	}
	if rep.SpecVersion != "1.6" {
		t.Errorf("SpecVersion = %q, want 1.6", rep.SpecVersion)
	}
	if !rep.HasErrors() {
		t.Error("HasErrors() = false, but the fixture contains invalid licence ids")
	}
	if rep.WorstSeverity() != spdx.SeverityError {
		t.Errorf("WorstSeverity = %v, want error", rep.WorstSeverity())
	}

	got := indexFindings(rep)
	tests := []struct {
		path  string
		kind  Kind
		value string
		want  spdx.Severity
	}{
		{"components[0].licenses[0].license.id", KindID, "MIT", spdx.SeverityInfo},
		{"components[1].licenses[0].license.id", KindID, "MITT", spdx.SeverityError},
		{"components[2].licenses[0].expression", KindExpression, "BSD-3-Clause OR GPL-2.0-only", spdx.SeverityInfo},
		{"components[3].licenses[0].license.id", KindID, "MIT OR Apache-2.0", spdx.SeverityError},
		{"components[4].licenses[0].license.id", KindID, "GPL-2.0", spdx.SeverityWarning},
		{"components[5].licenses[0].license.name", KindName, "Proprietary EULA v3", spdx.SeverityInfo},
		{"components[6].licenses[0].expression", KindExpression, "MIT AND", spdx.SeverityError},
		{"components[7].licenses[0].license.id", KindID, "OTHER", spdx.SeverityInfo},
		{"components[7].licenses[0].license.name", KindName, "Unclassified vendor licence", spdx.SeverityInfo},
		{"components[8].licenses[0].license.id", KindID, "MPL-2.0", spdx.SeverityInfo},
		{"components[8].components[0].licenses[0].license.id", KindID, "Not-A-License", spdx.SeverityError},
		{"metadata.component.licenses[0].license.id", KindID, "Apache-2.0", spdx.SeverityInfo},
		{"services[0].licenses[0].license.ref", KindRef, "#lic/search-eula", spdx.SeverityInfo},
	}

	for _, tt := range tests {
		f, ok := got[tt.path]
		if !ok {
			t.Errorf("no finding at %s; present: %v", tt.path, sortedKeys(got))
			continue
		}
		if f.Kind != tt.kind {
			t.Errorf("%s: Kind = %v, want %v", tt.path, f.Kind, tt.kind)
		}
		if f.Value != tt.value {
			t.Errorf("%s: Value = %q, want %q", tt.path, f.Value, tt.value)
		}
		if s := f.WorstSeverity(); s != tt.want {
			t.Errorf("%s: WorstSeverity = %v, want %v (%v)", tt.path, s, tt.want, f.Issues)
		}
	}

	c := rep.Counts()
	if c.Total() != len(rep.Findings) {
		t.Errorf("Counts total %d, but the report holds %d findings", c.Total(), len(rep.Findings))
	}
	if c.Error != 4 || c.Warning != 1 {
		t.Errorf("Counts = %+v, want 4 errors and 1 warning", c)
	}
}

func TestScanSPDX(t *testing.T) {
	rep, err := Scan(fixture(t, "spdx-2.3.json"), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if rep.Format != FormatSPDX {
		t.Errorf("Format = %q, want %q", rep.Format, FormatSPDX)
	}
	if rep.SpecVersion != "SPDX-2.3" {
		t.Errorf("SpecVersion = %q, want SPDX-2.3", rep.SpecVersion)
	}

	got := indexFindings(rep)
	tests := []struct {
		path  string
		value string
		want  spdx.Severity
	}{
		{"packages[0].licenseConcluded", "MIT", spdx.SeverityInfo},
		{"packages[0].licenseDeclared", "MIT", spdx.SeverityInfo},
		{"packages[0].licenseInfoFromFiles[0]", "MIT", spdx.SeverityInfo},
		{"packages[1].licenseConcluded", "LicenseRef-Proprietary", spdx.SeverityError},
		{"packages[1].licenseDeclared", "NOASSERTION", spdx.SeverityInfo},
		{"packages[2].licenseConcluded", "LicenseRef-EULA OR MIT", spdx.SeverityInfo},
		{"packages[2].licenseDeclared", "LicenseRef-EULA", spdx.SeverityInfo},
		{"packages[3].licenseConcluded", "GPL-2.0+", spdx.SeverityWarning},
		{"packages[3].licenseDeclared", "GPL-2.0", spdx.SeverityWarning},
		{"packages[4].licenseConcluded", "Apache-2.0 WITH LLVM-exception", spdx.SeverityInfo},
		{"packages[4].licenseDeclared", "GPL-2.0-only WITH Classpath-exception-2.0", spdx.SeverityInfo},
		{"files[0].licenseConcluded", "MPL-20", spdx.SeverityError},
		{"files[0].licenseInfoInFiles[0]", "MPL-20", spdx.SeverityError},
		{"files[1].licenseConcluded", "BSD-3-Clause", spdx.SeverityInfo},
	}

	for _, tt := range tests {
		f, ok := got[tt.path]
		if !ok {
			t.Errorf("no finding at %s; present: %v", tt.path, sortedKeys(got))
			continue
		}
		if f.Kind != KindExpression {
			t.Errorf("%s: Kind = %v, want expression", tt.path, f.Kind)
		}
		if f.Value != tt.value {
			t.Errorf("%s: Value = %q, want %q", tt.path, f.Value, tt.value)
		}
		if s := f.WorstSeverity(); s != tt.want {
			t.Errorf("%s: WorstSeverity = %v, want %v (%v)", tt.path, s, tt.want, f.Issues)
		}
	}

	// A reference the document declares must resolve, and one it does not must
	// be reported. Both cases sit in the fixture side by side.
	undeclared := got["packages[1].licenseConcluded"]
	if !strings.Contains(undeclared.Issues[0].Message, "hasExtractedLicensingInfos") {
		t.Errorf("undeclared reference reports %q, want guidance about hasExtractedLicensingInfos",
			undeclared.Issues[0].Message)
	}

	c := rep.Counts()
	if c.Error != 3 || c.Warning != 2 {
		t.Errorf("Counts = %+v, want 3 errors and 2 warnings", c)
	}
}

func TestScanRejectsUnrecognisedDocuments(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want string
	}{
		{"package.json", fixture(t, "not-an-sbom.json"), "unrecognised"},
		{"not json", []byte("<html>nope</html>"), "not JSON"},
		{"empty object", []byte("{}"), "unrecognised"},
		{"empty file", nil, "not JSON"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rep, err := Scan(tt.data, spdx.MustEmbedded())
			if err == nil {
				t.Fatalf("Scan accepted %s: %+v", tt.name, rep)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not mention %q", err, tt.want)
			}
			if rep != nil {
				t.Errorf("Scan returned a report alongside the error: %+v", rep)
			}
		})
	}
}

func TestScanSPDXDetectedBySPDXIDOnly(t *testing.T) {
	rep, err := Scan([]byte(`{"SPDXID":"SPDXRef-DOCUMENT","packages":[]}`), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if rep.Format != FormatSPDX {
		t.Errorf("Format = %q, want spdx", rep.Format)
	}
	if rep.SpecVersion != "" {
		t.Errorf("SpecVersion = %q, want empty when spdxVersion is absent", rep.SpecVersion)
	}
	if len(rep.Findings) != 0 {
		t.Errorf("Findings = %v, want none", rep.Findings)
	}
}

func TestScanCycloneDXCaseInsensitiveBomFormat(t *testing.T) {
	rep, err := Scan([]byte(`{"bomFormat":"cyclonedx","specVersion":"1.5","components":[
		{"licenses":[{"license":{"id":"MITT"}}]}]}`), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if rep.Format != FormatCycloneDX {
		t.Errorf("Format = %q, want cyclonedx", rep.Format)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].WorstSeverity() != spdx.SeverityError {
		t.Errorf("Findings = %+v, want one error", rep.Findings)
	}
}

// TestScanCycloneDXIgnoresLicenseRefs checks that CycloneDX is not held to the
// SPDX rule about declared references: the dialect has no place to declare them.
func TestScanCycloneDXIgnoresLicenseRefs(t *testing.T) {
	rep, err := Scan([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
		{"licenses":[{"expression":"LicenseRef-Anything OR MIT"}]}]}`), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if rep.HasErrors() {
		t.Errorf("unexpected errors: %+v", rep.Findings)
	}
}

func TestScanWithAllowAllSuppressesIdentifierChecks(t *testing.T) {
	rep, err := Scan(fixture(t, "cyclonedx-1.6.json"), spdx.AllowAll{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	c := rep.Counts()
	// Only the structural problems remain: an expression stored in license.id,
	// and an expression that does not parse.
	if c.Error != 2 {
		t.Errorf("Counts = %+v, want 2 structural errors", c)
	}
	if c.Warning != 0 {
		t.Errorf("Counts = %+v, want no deprecation warnings under AllowAll", c)
	}
}

func TestScanEmptyNameIsWarning(t *testing.T) {
	rep, err := Scan([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
		{"licenses":[{"license":{"name":"   "}}]}]}`), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("Findings = %+v, want one", rep.Findings)
	}
	if s := rep.Findings[0].WorstSeverity(); s != spdx.SeverityWarning {
		t.Errorf("WorstSeverity = %v, want warning", s)
	}
}

func TestFindingMarshalJSON(t *testing.T) {
	f := Finding{
		Path:   "components[0].licenses[0].license.id",
		Kind:   KindID,
		Value:  "MITT",
		Issues: []spdx.Issue{{Severity: spdx.SeverityError, Message: "unknown"}},
	}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got := string(raw)
	for _, want := range []string{`"kind":"id"`, `"severity":"error"`, `"path":"components[0]`} {
		if !strings.Contains(got, want) {
			t.Errorf("marshalled finding %s is missing %s", got, want)
		}
	}
	if strings.Contains(got, `"kind":0`) {
		t.Errorf("marshalled finding leaks the numeric kind: %s", got)
	}
}

// TestScanIsDeterministic guards the sorted traversal: two runs over the same
// document must produce findings in the same order, which is what makes CLI
// output diffable.
func TestScanIsDeterministic(t *testing.T) {
	data := fixture(t, "cyclonedx-1.6.json")
	first, err := Scan(data, spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	for i := 0; i < 20; i++ {
		again, err := Scan(data, spdx.MustEmbedded())
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}
		if len(again.Findings) != len(first.Findings) {
			t.Fatalf("run %d produced %d findings, want %d", i, len(again.Findings), len(first.Findings))
		}
		for j := range first.Findings {
			if first.Findings[j].Path != again.Findings[j].Path {
				t.Fatalf("run %d finding %d = %q, want %q",
					i, j, again.Findings[j].Path, first.Findings[j].Path)
			}
		}
	}
}

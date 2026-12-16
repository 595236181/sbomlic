package sbom

import (
	"strings"
	"testing"

	"github.com/595236181/sbomlic/spdx"
)

func TestTokenizeTagValue(t *testing.T) {
	tests := []struct {
		name  string
		in    string
		want  []TagValue
		wants string // substring the error must contain
	}{
		{
			name: "simple pair",
			in:   "SPDXVersion: SPDX-2.3\n",
			want: []TagValue{{Tag: "SPDXVersion", Value: "SPDX-2.3", Line: 1}},
		},
		{
			name: "only the first colon splits",
			in:   "Created: 2026-12-17T00:00:00Z",
			want: []TagValue{{Tag: "Created", Value: "2026-12-17T00:00:00Z", Line: 1}},
		},
		{
			name: "blank lines skipped",
			in:   "\n\n  \nPackageName: a\n",
			want: []TagValue{{Tag: "PackageName", Value: "a", Line: 4}},
		},
		{
			name: "comment lines skipped",
			in:   "# leading comment\n   # indented comment\nSPDXID: X\n",
			want: []TagValue{{Tag: "SPDXID", Value: "X", Line: 3}},
		},
		{
			name: "leading whitespace trimmed from tag",
			in:   "    PackageName:   spaced   \n",
			want: []TagValue{{Tag: "PackageName", Value: "spaced", Line: 1}},
		},
		{
			name: "crlf endings",
			in:   "A: 1\r\nB: 2\r\n",
			want: []TagValue{{Tag: "A", Value: "1", Line: 1}, {Tag: "B", Value: "2", Line: 2}},
		},
		{
			name: "lone carriage returns",
			in:   "A: 1\rB: 2\r",
			want: []TagValue{{Tag: "A", Value: "1", Line: 1}, {Tag: "B", Value: "2", Line: 2}},
		},
		{
			name: "single line text block",
			in:   "PackageSummary: <text>short summary</text>",
			want: []TagValue{{Tag: "PackageSummary", Value: "short summary", Line: 1}},
		},
		{
			name: "multi line text block",
			in:   "PackageCopyrightText: <text>line one\nline two\n</text>",
			want: []TagValue{{Tag: "PackageCopyrightText", Value: "line one\nline two\n", Line: 1}},
		},
		{
			name: "hash inside text is literal",
			in:   "ExtractedText: <text># not a comment\nstill text\n</text>",
			want: []TagValue{{Tag: "ExtractedText", Value: "# not a comment\nstill text\n", Line: 1}},
		},
		{
			name:  "line without a colon is an error",
			in:    "SPDXVersion: 2.3\nthis has no colon\n",
			wants: "no colon found",
		},
		{
			name:  "empty tag is an error",
			in:    ": orphan value\n",
			wants: "empty tag",
		},
		{
			name:  "unclosed text block is an error",
			in:    "PackageSummary: <text>never closed\n",
			wants: "never closed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := TokenizeTagValue([]byte(tt.in))
			if tt.wants != "" {
				if err == nil {
					t.Fatalf("TokenizeTagValue accepted %q, want an error", tt.in)
				}
				if !strings.Contains(err.Error(), tt.wants) {
					t.Errorf("error %q does not mention %q", err, tt.wants)
				}
				return
			}
			if err != nil {
				t.Fatalf("TokenizeTagValue: %v", err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %d pairs %+v, want %d", len(got), got, len(tt.want))
			}
			for i := range tt.want {
				if got[i] != tt.want[i] {
					t.Errorf("pair %d = %+v, want %+v", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestIsTagValue(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"SPDXVersion: SPDX-2.3\n", true},
		{"   SPDXVersion: SPDX-2.3\n", true},
		{"# comment\n\nSPDXVersion: SPDX-2.3\n", true},
		{`{"spdxVersion": "SPDX-2.3"}`, false},
		{"# SPDXVersion: inside a comment\n", false},
		{"", false},
		{"PackageName: a\n", false},
	}
	for _, tt := range tests {
		if got := isTagValue([]byte(tt.in)); got != tt.want {
			t.Errorf("isTagValue(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestScanTagValueSections(t *testing.T) {
	doc := `SPDXVersion: SPDX-2.3
PackageName: a
PackageLicenseConcluded: MIT
PackageLicenseDeclared: MITT
PackageLicenseInfoFromFiles: MIT
PackageLicenseInfoFromFiles: BSD-3-Clause
FileName: ./f.c
LicenseConcluded: Apache-2.0
LicenseInfoInFile: Nope
ExtractedText: <text>terms
</text>
LicenseID: LicenseRef-EULA
PackageName: b
PackageLicenseConcluded: LicenseRef-EULA
PackageLicenseDeclared: LicenseRef-Undeclared
`
	rep, err := Scan([]byte(doc), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if rep.Format != FormatSPDX {
		t.Errorf("Format = %q, want spdx", rep.Format)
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
		{"packages[0].PackageLicenseConcluded", "MIT", spdx.SeverityInfo},
		{"packages[0].PackageLicenseDeclared", "MITT", spdx.SeverityError},
		{"packages[0].PackageLicenseInfoFromFiles[0]", "MIT", spdx.SeverityInfo},
		{"packages[0].PackageLicenseInfoFromFiles[1]", "BSD-3-Clause", spdx.SeverityInfo},
		{"files[0].LicenseConcluded", "Apache-2.0", spdx.SeverityInfo},
		{"files[0].LicenseInfoInFile[0]", "Nope", spdx.SeverityError},
		{"packages[1].PackageLicenseConcluded", "LicenseRef-EULA", spdx.SeverityInfo},
		{"packages[1].PackageLicenseDeclared", "LicenseRef-Undeclared", spdx.SeverityError},
	}
	for _, tt := range tests {
		f, ok := got[tt.path]
		if !ok {
			t.Errorf("no finding at %s; have %v", tt.path, sortedKeys(got))
			continue
		}
		if f.Value != tt.value {
			t.Errorf("%s: Value = %q, want %q", tt.path, f.Value, tt.value)
		}
		if s := f.WorstSeverity(); s != tt.want {
			t.Errorf("%s: severity = %v, want %v (%v)", tt.path, s, tt.want, f.Issues)
		}
	}
}

// TestScanTagValueEmptyValue covers a document that declares a licence field but
// leaves it blank, which generators do more often than expected.
func TestScanTagValueEmptyValue(t *testing.T) {
	rep, err := Scan([]byte("SPDXVersion: SPDX-2.3\nPackageName: a\nPackageLicenseConcluded:\n"), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("Findings = %+v, want one", rep.Findings)
	}
	if rep.Findings[0].WorstSeverity() != spdx.SeverityError {
		t.Errorf("an empty licence value should be an error, got %+v", rep.Findings[0].Issues)
	}
}

func TestScanTagValueFixture(t *testing.T) {
	rep, err := Scan(fixture(t, "spdx-2.3.spdx"), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if rep.Format != FormatSPDX {
		t.Errorf("Format = %q, want spdx", rep.Format)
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
		{"packages[0].PackageLicenseConcluded", "MIT", spdx.SeverityInfo},
		{"packages[1].PackageLicenseConcluded", "BSD-3-Clause OR GPL-2.0-only", spdx.SeverityInfo},
		{"packages[1].PackageLicenseInfoFromFiles[2]", "Apache-2.0", spdx.SeverityInfo},
		{"packages[2].PackageLicenseConcluded", "MITT", spdx.SeverityError},
		{"packages[2].PackageLicenseDeclared", "GPL-2.0", spdx.SeverityWarning},
		{"packages[3].PackageLicenseConcluded", "LicenseRef-EULA OR MIT", spdx.SeverityInfo},
		{"packages[4].PackageLicenseConcluded", "LicenseRef-NeverDeclared", spdx.SeverityError},
		{"packages[4].PackageLicenseDeclared", "NOASSERTION", spdx.SeverityInfo},
		{"files[0].LicenseConcluded", "MPL-20", spdx.SeverityError},
		{"files[1].LicenseConcluded", "Apache-2.0 WITH LLVM-exception", spdx.SeverityInfo},
		{"files[1].LicenseInfoInFile[0]", "Apache-2.0", spdx.SeverityInfo},
	}
	for _, tt := range tests {
		f, ok := got[tt.path]
		if !ok {
			t.Errorf("no finding at %s; have %v", tt.path, sortedKeys(got))
			continue
		}
		if f.Value != tt.value {
			t.Errorf("%s: Value = %q, want %q", tt.path, f.Value, tt.value)
		}
		if s := f.WorstSeverity(); s != tt.want {
			t.Errorf("%s: severity = %v, want %v (%v)", tt.path, s, tt.want, f.Issues)
		}
	}

	c := rep.Counts()
	if c.Total() != 17 {
		t.Errorf("Counts total = %d, want 17: %+v", c.Total(), c)
	}
	if c.Error != 4 || c.Warning != 1 {
		t.Errorf("Counts = %+v, want 4 errors and 1 warning", c)
	}
}

// TestTagValueReferenceAdviceNamesTheRightSyntax checks that the fix suggestion
// speaks the dialect being read: hasExtractedLicensingInfos is a JSON field and
// means nothing in a .spdx file.
func TestTagValueReferenceAdviceNamesTheRightSyntax(t *testing.T) {
	rep, err := Scan([]byte("SPDXVersion: SPDX-2.3\nPackageName: a\nPackageLicenseConcluded: LicenseRef-X\n"), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(rep.Findings) != 1 || len(rep.Findings[0].Issues) != 1 {
		t.Fatalf("Findings = %+v, want one issue", rep.Findings)
	}
	msg := rep.Findings[0].Issues[0].Message
	if !strings.Contains(msg, "LicenseID") {
		t.Errorf("tag-value advice %q should name the LicenseID tag", msg)
	}
	if strings.Contains(msg, "hasExtractedLicensingInfos") {
		t.Errorf("tag-value advice %q uses JSON terminology", msg)
	}
}

// TestTagValueTextBlockDoesNotLeakIntoLicenceFields guards the section tracking:
// prose inside <text> must never be mistaken for a licence expression.
func TestTagValueTextBlockDoesNotLeakIntoLicenceFields(t *testing.T) {
	doc := "SPDXVersion: SPDX-2.3\n" +
		"PackageName: a\n" +
		"PackageCopyrightText: <text>Copyright block\n" +
		"MIT OR whatever\n" +
		"LicenseConcluded: NotALicence\n" +
		"</text>\n"
	rep, err := Scan([]byte(doc), spdx.MustEmbedded())
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(rep.Findings) != 0 {
		t.Errorf("text block content leaked into findings: %+v", rep.Findings)
	}
}

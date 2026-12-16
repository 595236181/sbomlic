package spdx

import (
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	res := MustEmbedded()

	tests := []struct {
		in   string
		want []Severity
	}{
		{"MIT", nil},
		{"MIT OR Apache-2.0", nil},
		{"Apache-2.0 WITH LLVM-exception", nil},
		{"GPL-2.0-only WITH Classpath-exception-2.0", nil},
		{"LicenseRef-EULA", nil},
		{"DocumentRef-a:LicenseRef-b", nil},
		{"NONE", nil},
		{"NOASSERTION", nil},
		{"MITT", []Severity{SeverityError}},
		{"MIT OR MITT", []Severity{SeverityError}},
		{"MIT AND MITT AND MPL-2.0", []Severity{SeverityError}},
		{"MIT WITH Nope-exception", []Severity{SeverityError}},
		{"MIT WITH NOASSERTION", []Severity{SeverityError}},
		{"GPL-2.0", []Severity{SeverityWarning}},
		{"GPL-2.0 OR GPL-2.0", []Severity{SeverityWarning, SeverityWarning}},
		{"GPL-2.0+", []Severity{SeverityWarning, SeverityWarning}},
		{"MIT OR NONE", []Severity{SeverityWarning}},
		{"NOASSERTION+", []Severity{SeverityError}},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			n, err := Parse(tt.in)
			if err != nil {
				t.Fatalf("Parse(%q): %v", tt.in, err)
			}
			issues := Validate(n, res)
			if len(issues) != len(tt.want) {
				t.Fatalf("Validate(%q) = %d issues %v, want %d", tt.in, len(issues), issues, len(tt.want))
			}
			for i, is := range issues {
				if is.Severity != tt.want[i] {
					t.Errorf("Validate(%q) issue %d severity = %v, want %v (%s)",
						tt.in, i, is.Severity, tt.want[i], is.Message)
				}
				if is.Message == "" {
					t.Errorf("Validate(%q) issue %d has an empty message", tt.in, i)
				}
			}
		})
	}
}

func TestValidateNilNode(t *testing.T) {
	issues := Validate(nil, MustEmbedded())
	if len(issues) != 1 || issues[0].Severity != SeverityError {
		t.Fatalf("Validate(nil) = %v, want a single error", issues)
	}
}

func TestValidateAgainstAllowAll(t *testing.T) {
	n := MustParse("Totally-Made-Up OR Nope-exception WITH Also-Made-Up")
	if issues := Validate(n, AllowAll{}); len(issues) != 0 {
		t.Errorf("AllowAll reported %v, want no issues", issues)
	}
}

func TestValidateMessageSuggestsReplacement(t *testing.T) {
	n := MustParse("GPL-2.0+")
	issues := Validate(n, MustEmbedded())

	var found bool
	for _, is := range issues {
		if strings.Contains(is.Message, "GPL-2.0-or-later") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a suggestion naming GPL-2.0-or-later, got %v", issues)
	}
}

func TestOrLaterAlternative(t *testing.T) {
	tests := []struct{ in, want string }{
		{"GPL-2.0-only", "GPL-2.0-or-later"},
		{"GPL-2.0", "GPL-2.0-or-later"},
		{"LGPL-2.1-only", "LGPL-2.1-or-later"},
		{"GPL-2.0-or-later", "GPL-2.0-or-later"},
	}
	for _, tt := range tests {
		if got := orLaterAlternative(tt.in); got != tt.want {
			t.Errorf("orLaterAlternative(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestValidateString(t *testing.T) {
	issues, err := ValidateString("MITT", MustEmbedded())
	if err != nil {
		t.Fatalf("ValidateString: %v", err)
	}
	if len(issues) != 1 || issues[0].Severity != SeverityError {
		t.Errorf("ValidateString(MITT) = %v, want one error", issues)
	}

	if _, err := ValidateString("MIT AND", MustEmbedded()); err == nil {
		t.Error("ValidateString accepted a malformed expression")
	}
}

func TestWorstSeverity(t *testing.T) {
	tests := []struct {
		name string
		in   []Issue
		want Severity
	}{
		{"empty", nil, SeverityInfo},
		{"info only", []Issue{{Severity: SeverityInfo}}, SeverityInfo},
		{"warning beats info", []Issue{{Severity: SeverityInfo}, {Severity: SeverityWarning}}, SeverityWarning},
		{"error beats warning", []Issue{{Severity: SeverityWarning}, {Severity: SeverityError}}, SeverityError},
		{"error first", []Issue{{Severity: SeverityError}, {Severity: SeverityWarning}}, SeverityError},
	}
	for _, tt := range tests {
		if got := WorstSeverity(tt.in); got != tt.want {
			t.Errorf("%s: WorstSeverity = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestSeverityString(t *testing.T) {
	if SeverityInfo.String() != "info" || SeverityWarning.String() != "warning" || SeverityError.String() != "error" {
		t.Error("Severity.String does not return the expected names")
	}
}

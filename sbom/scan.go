// Package sbom locates licence declarations inside SBOM documents and checks
// them against the SPDX license lists.
//
// Three dialects are understood: CycloneDX JSON (bomFormat "CycloneDX"), SPDX
// JSON (a spdxVersion field) and SPDX tag-value (an SPDXVersion line). SPDX 3.0's
// JSON-LD shape is read through its licensing elements.
//
// The traversal is deliberately key-driven rather than schema-driven. Both
// dialects nest licence information under components, services, metadata and
// packages, and the field names that carry it are stable across spec versions,
// so matching on those names keeps working for documents this package has never
// seen. The cost is that sbomlic does not validate the rest of the schema; use a
// dedicated validator for that.
package sbom

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/595236181/sbomlic/spdx"
)

// Format identifies the SBOM dialect of a document.
type Format string

// Supported dialects.
const (
	FormatCycloneDX Format = "cyclonedx"
	FormatSPDX      Format = "spdx"
	FormatUnknown   Format = "unknown"
)

// Kind describes how a document declares a licence, which determines how the
// value is checked.
type Kind int

// Declaration kinds.
const (
	// KindExpression is a complete SPDX license expression such as
	// "MIT OR Apache-2.0". The whole expression is parsed and validated.
	KindExpression Kind = iota
	// KindID is a single identifier, as CycloneDX stores in license.id. A
	// compound expression in this field is an error.
	KindID
	// KindName is free text, as CycloneDX stores in license.name for licences
	// that have no SPDX identifier. An unrecognised name is not an error, so
	// sbomlic only records the value.
	KindName
	// KindRef is a CycloneDX external reference (license.ref). Resolving one
	// means fetching another document, which sbomlic does not attempt.
	KindRef
	// KindException is an SPDX exception or licence addition identifier, which
	// lives on its own list. SPDX 3.0 stores these as URIs under
	// expandedlicensing_subjectAddition, where the same URL scheme as licences
	// makes them easy to mistake for one.
	KindException
)

// String returns the short name used in machine-readable output.
func (k Kind) String() string {
	switch k {
	case KindExpression:
		return "expression"
	case KindID:
		return "id"
	case KindName:
		return "name"
	case KindException:
		return "exception"
	default:
		return "ref"
	}
}

// Finding is one licence declaration discovered in a document.
type Finding struct {
	// Path locates the declaration in a dotted, index-annotated form such as
	// "components[3].licenses[0].license.id".
	Path string
	// Kind says how the declaration was made, which determines what was checked.
	Kind Kind
	// Value is the declared text, or the reference target for KindRef.
	Value string
	// Issues holds the checks that failed. It is empty for a valid
	// declaration.
	Issues []spdx.Issue
}

// MarshalJSON renders kind and severity as names, so that JSON output can be
// consumed without knowing the integer values.
func (f Finding) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Path   string       `json:"path"`
		Kind   string       `json:"kind"`
		Value  string       `json:"value"`
		Issues []spdx.Issue `json:"issues,omitempty"`
	}{f.Path, f.Kind.String(), f.Value, f.Issues})
}

// WorstSeverity reports the most severe issue attached to the declaration.
func (f Finding) WorstSeverity() spdx.Severity {
	return spdx.WorstSeverity(f.Issues)
}

// Report is the result of scanning one document.
type Report struct {
	Format Format `json:"format"`
	// SpecVersion is the dialect version the document declares, such as "1.6"
	// for CycloneDX or "SPDX-2.3" for SPDX. Empty when absent.
	SpecVersion string    `json:"specVersion,omitempty"`
	Findings    []Finding `json:"findings"`
}

// WorstSeverity reports the most severe finding across the document.
func (r *Report) WorstSeverity() spdx.Severity {
	worst := spdx.SeverityInfo
	for _, f := range r.Findings {
		if s := f.WorstSeverity(); s > worst {
			worst = s
		}
	}
	return worst
}

// HasErrors reports whether any declaration failed a check.
func (r *Report) HasErrors() bool { return r.WorstSeverity() == spdx.SeverityError }

// Counts summarises a report by the highest severity attached to each
// declaration.
type Counts struct {
	// Clean counts declarations that passed every check.
	Clean int
	// Info counts declarations whose only findings are informational.
	Info int
	// Warning counts declarations with at least one deprecation warning.
	Warning int
	// Error counts declarations that failed a check.
	Error int
}

// Total returns the number of declarations the report covers.
func (c Counts) Total() int { return c.Clean + c.Info + c.Warning + c.Error }

// Counts tallies the findings by severity.
func (r *Report) Counts() Counts {
	var c Counts
	for _, f := range r.Findings {
		switch {
		case len(f.Issues) == 0:
			c.Clean++
		default:
			switch f.WorstSeverity() {
			case spdx.SeverityError:
				c.Error++
			case spdx.SeverityWarning:
				c.Warning++
			default:
				c.Info++
			}
		}
	}
	return c
}

// scanner accumulates findings while traversing a document.
type scanner struct {
	findings []Finding
	// refs holds the LicenseRef identifiers a document declares for itself.
	// refsKnown distinguishes "no references declared" from "the dialect has
	// no way to declare them", which changes whether an unlisted reference is
	// an error.
	refs      map[string]bool
	refsKnown bool
	// refDeclLabel names the place references are declared in the dialect being
	// scanned, so the advice matches the format the reader is looking at.
	refDeclLabel string
}

func (s *scanner) add(path string, kind Kind, value string) {
	s.findings = append(s.findings, Finding{
		Path:  path,
		Kind:  kind,
		Value: value,
	})
}

// addIssue records a declaration that already carries its findings, which is how
// structural problems in a document are reported when there is no expression to
// hand to the validator.
func (s *scanner) addIssue(path string, kind Kind, value string, issues ...spdx.Issue) {
	s.findings = append(s.findings, Finding{
		Path:   path,
		Kind:   kind,
		Value:  value,
		Issues: issues,
	})
}

// Scan checks every licence declaration in an SBOM document.
//
// The returned error reports that the document could not be read as a supported
// dialect; problems inside the document arrive as findings. A resolver that
// knows no identifiers will therefore flag every licence, which is a visible
// failure rather than a silent pass.
func Scan(data []byte, r spdx.Resolver) (*Report, error) {
	if isTagValue(data) {
		return scanTagValueDocument(data, r)
	}

	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("sbom: document is not JSON: %w", err)
	}

	s := &scanner{refs: make(map[string]bool)}
	rep := &Report{Format: FormatUnknown}
	res := r

	switch {
	case isCycloneDX(root):
		rep.Format = FormatCycloneDX
		rep.SpecVersion = stringAt(root, "specVersion")
		walkJSON(root, "", func(obj map[string]any, path string) {
			visitCycloneDX(s, obj, path)
		})
	case isSPDX(root):
		rep.Format = FormatSPDX
		rep.SpecVersion = stringAt(root, "spdxVersion")
		s.refsKnown = true
		s.refDeclLabel = "hasExtractedLicensingInfos"
		walkJSON(root, "", func(obj map[string]any, path string) {
			visitSPDX(s, obj, path)
		})
	case spdx3Version(root) != "":
		rep.Format = FormatSPDX
		rep.SpecVersion = "SPDX-" + spdx3Version(root)
		s = scanSPDX3(root)
		// 3.0 documents may define their own licences and additions, so the
		// declared identifiers extend the resolver before anything is checked.
		res = customResolver{base: r, refs: s.refs}
	default:
		return nil, fmt.Errorf("sbom: unrecognised document: no CycloneDX bomFormat, no SPDX spdxVersion field and no SPDX 3 @graph")
	}

	check(s, res)
	rep.Findings = s.findings
	return rep, nil
}

// ScanFile reads path and passes it to Scan.
func ScanFile(path string, r spdx.Resolver) (*Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("sbom: read %s: %w", path, err)
	}
	return Scan(data, r)
}

func isCycloneDX(root map[string]any) bool {
	v, ok := root["bomFormat"].(string)
	return ok && strings.EqualFold(v, "CycloneDX")
}

func isSPDX(root map[string]any) bool {
	if _, ok := root["spdxVersion"]; ok {
		return true
	}
	_, ok := root["SPDXID"]
	return ok
}

// check runs the parse and identifier validation for every collected
// declaration.
func check(s *scanner, r spdx.Resolver) {
	for i := range s.findings {
		f := &s.findings[i]
		switch f.Kind {
		case KindExpression:
			checkExpression(f, s, r)
		case KindID:
			checkID(f, r)
		case KindException:
			checkException(f, r)
		case KindName:
			if strings.TrimSpace(f.Value) == "" {
				f.Issues = append(f.Issues, spdx.Issue{
					Severity: spdx.SeverityWarning,
					Message:  "licence name is empty",
				})
			}
		case KindRef:
			f.Issues = append(f.Issues, spdx.Issue{
				Severity: spdx.SeverityInfo,
				Message:  "external licence reference; sbomlic does not fetch it",
			})
		}
	}
}

func checkExpression(f *Finding, s *scanner, r spdx.Resolver) {
	n, err := spdx.Parse(f.Value)
	if err != nil {
		f.Issues = append(f.Issues, spdx.Issue{Severity: spdx.SeverityError, Message: err.Error()})
		return
	}
	f.Issues = append(f.Issues, spdx.Validate(n, r)...)

	if !s.refsKnown {
		return
	}
	for _, ref := range spdx.RefIDs(n) {
		if !s.refs[ref] {
			label := s.refDeclLabel
			if label == "" {
				label = "the document"
			}
			f.Issues = append(f.Issues, spdx.Issue{
				Severity: spdx.SeverityError,
				Message: fmt.Sprintf(
					"%s is used in the expression but not declared in %s", ref, label),
			})
		}
	}
}

func checkID(f *Finding, r spdx.Resolver) {
	v := strings.TrimSpace(f.Value)
	switch {
	case v == "":
		f.Issues = append(f.Issues, spdx.Issue{Severity: spdx.SeverityError, Message: "licence id is empty"})
		return
	case v == "OTHER":
		// CycloneDX reserves OTHER for licences described by a sibling name.
		f.Issues = append(f.Issues, spdx.Issue{
			Severity: spdx.SeverityInfo,
			Message:  `"OTHER" needs a companion license.name to be meaningful`,
		})
		return
	case strings.HasPrefix(v, "LicenseRef-"):
		return
	}

	n, err := spdx.Parse(v)
	if err != nil {
		f.Issues = append(f.Issues, spdx.Issue{
			Severity: spdx.SeverityError,
			Message:  fmt.Sprintf("licence id must be a single SPDX identifier: %v", err),
		})
		return
	}
	if _, ok := n.(*spdx.License); !ok {
		f.Issues = append(f.Issues, spdx.Issue{
			Severity: spdx.SeverityError,
			Message: fmt.Sprintf(
				"licence id must be a single SPDX identifier, but %q is a compound expression; "+
					"use licenses[].expression instead", v),
		})
		return
	}
	f.Issues = append(f.Issues, spdx.Validate(n, r)...)
}

// checkException validates a licence addition against the SPDX Exceptions List
// rather than the licence list.
func checkException(f *Finding, r spdx.Resolver) {
	v := strings.TrimSpace(f.Value)
	if v == "" {
		f.Issues = append(f.Issues, spdx.Issue{Severity: spdx.SeverityError, Message: "licence addition is empty"})
		return
	}
	if _, ok := r.Exception(v); ok {
		return
	}
	// A document may define its own addition, which SPDX 3.0 permits.
	if strings.HasPrefix(v, "LicenseRef-") {
		if _, ok := r.License(v); ok {
			return
		}
	}
	f.Issues = append(f.Issues, spdx.Issue{
		Severity: spdx.SeverityError,
		Message:  fmt.Sprintf("unknown SPDX exception identifier %q", v),
	})
}

// walkJSON visits every object in a decoded document. Object keys are sorted so
// that findings appear in a stable order regardless of Go's map iteration.
func walkJSON(v any, path string, visit func(obj map[string]any, path string)) {
	switch t := v.(type) {
	case map[string]any:
		visit(t, path)
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			walkJSON(t[k], join(path, k), visit)
		}
	case []any:
		for i, child := range t {
			walkJSON(child, index(path, i), visit)
		}
	}
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func index(path string, i int) string {
	return fmt.Sprintf("%s[%d]", path, i)
}

func stringAt(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

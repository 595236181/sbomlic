package spdx

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Severity ranks a validation finding. Higher values are worse, so the most
// severe issue in a set is the one with the greatest Severity.
type Severity int

const (
	// SeverityInfo notes something worth reviewing that is nonetheless valid.
	SeverityInfo Severity = iota
	// SeverityWarning marks syntax or identifiers that SPDX has deprecated.
	// Such expressions still parse and are accepted by most consumers.
	SeverityWarning
	// SeverityError marks a violation a strict SPDX consumer must reject.
	SeverityError
)

// String returns the lower-case name of the severity.
func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "info"
	case SeverityWarning:
		return "warning"
	default:
		return "error"
	}
}

// Issue is one validation finding.
type Issue struct {
	Severity Severity
	// Message is a self-contained description, suitable for direct display.
	Message string
}

// MarshalJSON renders the severity as its name rather than its integer value.
func (i Issue) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Severity string `json:"severity"`
		Message  string `json:"message"`
	}{i.Severity.String(), i.Message})
}

// The two SPDX identifiers that assert the absence of a licence rather than
// naming one.
const (
	// NoAssertion means the licence has not been determined.
	NoAssertion = "NOASSERTION"
	// None means the material carries no licence at all.
	None = "NONE"
)

func isSpecialID(id string) bool { return id == NoAssertion || id == None }

// Validate checks a parsed expression against r.
//
// It reports SeverityError for identifiers missing from the SPDX lists, and
// SeverityWarning for syntax SPDX has deprecated. An empty result means the
// expression is valid against the current lists.
//
// Validate never re-parses, so it cannot be handed a malformed tree. A nil node
// yields a single error.
func Validate(n Node, r Resolver) []Issue {
	if n == nil {
		return []Issue{{Severity: SeverityError, Message: "no expression to validate"}}
	}
	var issues []Issue

	Walk(n, func(node Node) {
		switch v := node.(type) {
		case *License:
			issues = append(issues, validateLicense(v, node == n, r)...)
		case *With:
			issues = append(issues, validateException(v, r)...)
		}
	})
	return issues
}

func validateLicense(l *License, root bool, r Resolver) []Issue {
	var issues []Issue

	if isSpecialID(l.ID) {
		if !root {
			issues = append(issues, Issue{
				Severity: SeverityWarning,
				Message: fmt.Sprintf(
					"%s is only meaningful as a whole expression; combining it with "+
						"other licenses leaves consumers guessing what it means", l.ID),
			})
		}
		if l.Plus {
			issues = append(issues, Issue{
				Severity: SeverityError,
				Message:  fmt.Sprintf(`the "+" operator cannot be applied to %s`, l.ID),
			})
		}
		return issues
	}

	info, known := r.License(l.ID)
	if !known {
		issues = append(issues, Issue{
			Severity: SeverityError,
			Message:  fmt.Sprintf("unknown SPDX license identifier %q", l.ID),
		})
		// Deprecated and OSI status are unknowable for an id that is not on
		// the list, so stop here rather than reporting noise.
		return issues
	}
	if info.Deprecated {
		issues = append(issues, Issue{
			Severity: SeverityWarning,
			Message:  fmt.Sprintf("license identifier %q is deprecated on the SPDX License List", l.ID),
		})
	}
	if l.Plus {
		issues = append(issues, Issue{
			Severity: SeverityWarning,
			Message: fmt.Sprintf(
				`trailing "+" on %q is deprecated since SPDX 2.1; prefer %q`,
				l.ID, orLaterAlternative(l.ID)),
		})
	}
	return issues
}

func validateException(w *With, r Resolver) []Issue {
	if isSpecialID(w.Exception) {
		return []Issue{{
			Severity: SeverityError,
			Message:  fmt.Sprintf("%q cannot be used as a WITH exception", w.Exception),
		}}
	}
	info, known := r.Exception(w.Exception)
	if !known {
		return []Issue{{
			Severity: SeverityError,
			Message:  fmt.Sprintf("unknown SPDX exception identifier %q", w.Exception),
		}}
	}
	if info.Deprecated {
		return []Issue{{
			Severity: SeverityWarning,
			Message:  fmt.Sprintf("exception identifier %q is deprecated on the SPDX License List", w.Exception),
		}}
	}
	return nil
}

// orLaterAlternative maps a licence id to the "-or-later" spelling that replaces
// the deprecated "+" operator. Identifiers that already carry a "-only" or
// "-or-later" suffix are rewritten; anything else gains the suffix.
func orLaterAlternative(id string) string {
	if rest, ok := strings.CutSuffix(id, "-only"); ok {
		return rest + "-or-later"
	}
	if strings.HasSuffix(id, "-or-later") {
		return id
	}
	return id + "-or-later"
}

// ValidateString parses expr and validates it in one step. It returns the parse
// error unchanged when expr is not syntactically valid SPDX.
func ValidateString(expr string, r Resolver) ([]Issue, error) {
	n, err := Parse(expr)
	if err != nil {
		return nil, err
	}
	return Validate(n, r), nil
}

// WorstSeverity returns the highest severity in a set of issues, or
// SeverityInfo when the set is empty.
func WorstSeverity(issues []Issue) Severity {
	worst := SeverityInfo
	for _, i := range issues {
		if i.Severity > worst {
			worst = i.Severity
		}
	}
	return worst
}

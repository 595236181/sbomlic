package sbom

import (
	"fmt"
	"strings"

	"github.com/595236181/sbomlic/spdx"
)

// SPDX 3.0 replaced the 2.x licence fields with a JSON-LD graph in which licence
// information is modelled two ways:
//
//   - simplelicensing_LicenseExpression carries a real expression string, exactly
//     the thing sbomlic parses elsewhere;
//   - expandedlicensing_* models the same logic structurally, as sets and
//     operators whose members are URIs.
//
// The expanded form has no expression to parse, so sbomlic validates the
// identifiers inside it instead of reconstructing a string. Rebuilding one would
// invent syntax the document never contained and could only produce findings the
// author cannot map back to their file.
const (
	typeLicenseExpression = "simplelicensing_LicenseExpression"
	spdxLicenseURLPrefix  = "http://spdx.org/licenses/"

	// maxExpandDepth bounds the walk over expanded licence sets. References are
	// document-defined, so a cycle is possible in a hand-edited file; without a
	// limit it would recurse until the stack gives out.
	maxExpandDepth = 32
)

// customResolver extends a base resolver with the custom identifiers a document
// declares.
//
// SPDX 2.x requires the operand of WITH to come from the SPDX Exceptions List, so
// sbomlic reports an unknown name there. SPDX 3.0 instead lets a document define
// its own licence additions, and its own examples write
// "… WITH LicenseRef-simpleaddition". Accepting a declared custom identifier in
// either position keeps 3.0 documents from failing a rule they do not follow.
type customResolver struct {
	base spdx.Resolver
	refs map[string]bool
}

func (c customResolver) License(id string) (spdx.Info, bool) {
	if c.refs[id] {
		return spdx.Info{ID: id}, true
	}
	return c.base.License(id)
}

func (c customResolver) Exception(id string) (spdx.Info, bool) {
	if c.refs[id] {
		return spdx.Info{ID: id}, true
	}
	return c.base.Exception(id)
}

// spdx3Version returns the 3.x spec version a JSON-LD document declares, or the
// empty string when the document is not SPDX 3.
//
// The version lives on the CreationInfo elements rather than at the top level, so
// the graph has to be scanned. The @context URL is accepted as a fallback because
// some generators set only that.
func spdx3Version(root map[string]any) string {
	graph, ok := root["@graph"].([]any)
	if !ok {
		return ""
	}
	for _, raw := range graph {
		el, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if v, ok := el["specVersion"].(string); ok && strings.HasPrefix(v, "3.") {
			return v
		}
	}
	if ctx, ok := root["@context"].(string); ok {
		if i := strings.Index(ctx, "/3."); i >= 0 {
			rest := ctx[i+1:]
			if j := strings.Index(rest, "/"); j >= 0 {
				rest = rest[:j]
			}
			return rest
		}
	}
	return ""
}

// spdx3Index maps element identifiers to their objects. SPDX 3 uses spdxId, but
// JSON-LD's @id appears in some generators' output, so both are honoured.
func spdx3Index(graph []any) map[string]int {
	idx := make(map[string]int, len(graph))
	for i, raw := range graph {
		el, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		for _, key := range []string{"spdxId", "@id"} {
			if id, ok := el[key].(string); ok && id != "" {
				if _, seen := idx[id]; !seen {
					idx[id] = i
				}
			}
		}
	}
	return idx
}

// scanSPDX3 collects licence declarations from an SPDX 3 JSON-LD graph.
func scanSPDX3(root map[string]any) *scanner {
	graph, _ := root["@graph"].([]any)
	s := &scanner{refs: make(map[string]bool)}
	s.refsKnown = true
	s.refDeclLabel = "a simplelicensing_customIdToUri entry or an expandedlicensing_CustomLicense element"

	idx := spdx3Index(graph)

	// Custom references must be collected before expressions are checked,
	// because a document may declare them after the element that uses them.
	for _, raw := range graph {
		el, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		for _, id := range declaredCustomIDs(el) {
			s.refs[id] = true
		}
	}

	// One walker for the whole document: a set referenced as another set's
	// member is reached through that member, so sharing the seen set keeps every
	// element emitting findings exactly once.
	w := &expandWalker{s: s, idx: idx, graph: graph, seen: map[int]bool{}}

	for i, raw := range graph {
		el, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		typ, _ := el["type"].(string)

		if typ == typeLicenseExpression {
			if expr, ok := el["simplelicensing_licenseExpression"].(string); ok {
				s.add(fmt.Sprintf("@graph[%d].simplelicensing_licenseExpression", i), KindExpression, expr)
			}
			continue
		}
		if strings.HasPrefix(typ, "expandedlicensing_") {
			w.visit(i, fmt.Sprintf("@graph[%d]", i), 0)
		}
	}
	return s
}

// declaredCustomIDs returns the custom licence identifiers an element declares.
//
// A simplelicensing_LicenseExpression declares them through its
// customIdToUri dictionary. An expandedlicensing_CustomLicense or
// CustomLicenseAddition declares itself, and its identifier is the fragment of
// its own spdxId, which is how the specification's examples spell it.
func declaredCustomIDs(el map[string]any) []string {
	var out []string

	if entries, ok := el["simplelicensing_customIdToUri"].([]any); ok {
		for _, raw := range entries {
			entry, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if key, ok := entry["key"].(string); ok && strings.HasPrefix(key, "LicenseRef-") {
				out = append(out, key)
			}
		}
	}

	typ, _ := el["type"].(string)
	if typ == "expandedlicensing_CustomLicense" || typ == "expandedlicensing_CustomLicenseAddition" {
		for _, key := range []string{"spdxId", "@id"} {
			if id, ok := el[key].(string); ok {
				if frag := id[strings.LastIndex(id, "#")+1:]; strings.HasPrefix(frag, "LicenseRef-") {
					out = append(out, frag)
				}
				break
			}
		}
	}
	return out
}

// expandWalker resolves the expanded licence model into the identifiers it
// denotes.
type expandWalker struct {
	s     *scanner
	idx   map[string]int
	graph []any
	seen  map[int]bool
}

func (w *expandWalker) visit(i int, path string, depth int) {
	if depth > maxExpandDepth {
		w.s.addIssue(path, KindExpression, "", spdx.Issue{
			Severity: spdx.SeverityError,
			Message: fmt.Sprintf(
				"expanded licence nesting exceeds %d levels; the document likely contains a reference cycle",
				maxExpandDepth),
		})
		return
	}
	if w.seen[i] {
		return
	}
	w.seen[i] = true

	el, ok := w.graph[i].(map[string]any)
	if !ok {
		return
	}

	// Members of a conjunctive or disjunctive set.
	if members, ok := el["expandedlicensing_member"].([]any); ok {
		for m, raw := range members {
			ref, ok := raw.(string)
			if !ok {
				continue
			}
			w.resolve(ref, fmt.Sprintf("%s.expandedlicensing_member[%d]", path, m), depth, false)
		}
	}

	// Operators bind a subject licence, and WithAddition adds a second operand.
	// The addition is an exception identifier, not a licence, even though both
	// are written as spdx.org/licenses URIs.
	for key, isAddition := range map[string]bool{
		"expandedlicensing_subjectLicense":         false,
		"expandedlicensing_subjectExtendedLicense": false,
		"expandedlicensing_subjectAddition":        true,
	} {
		if ref, ok := el[key].(string); ok {
			w.resolve(ref, path+"."+key, depth, isAddition)
		}
	}
}

// resolve records a single licence reference, following it into the graph when it
// points at another licensing element.
func (w *expandWalker) resolve(ref, path string, depth int, isAddition bool) {
	kind := KindID
	if isAddition {
		kind = KindException
	}
	if id := strings.TrimPrefix(ref, spdxLicenseURLPrefix); id != ref && id != "" {
		// A canonical link to the SPDX License List.
		w.s.add(path, kind, id)
		return
	}
	if i, ok := w.idx[ref]; ok {
		el, ok := w.graph[i].(map[string]any)
		if !ok {
			return
		}
		typ, _ := el["type"].(string)
		switch {
		case strings.HasPrefix(typ, "expandedlicensing_"):
			w.visit(i, fmt.Sprintf("@graph[%d]", i), depth+1)
		case typ == "expandedlicensing_CustomLicense", typ == "expandedlicensing_CustomLicenseAddition":
			// Declared elsewhere; nothing to validate beyond its presence.
		default:
			w.s.add(path, KindName, ref)
		}
		return
	}
	// An unresolvable reference is worth reporting: it is the expanded-form
	// equivalent of an undeclared LicenseRef.
	w.s.addIssue(path, KindName, ref, spdx.Issue{
		Severity: spdx.SeverityWarning,
		Message:  fmt.Sprintf("licence reference %q does not resolve to any element in @graph", ref),
	})
}

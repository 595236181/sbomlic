package sbom

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/595236181/sbomlic/spdx"
)

// TagValue is one tag/value pair from an SPDX tag-value (.spdx) document.
type TagValue struct {
	Tag   string
	Value string
	// Line is the 1-based line on which the tag appeared. Tag-value has no JSON
	// path, so the line number is what makes a finding actionable.
	Line int
}

// lineSplit matches CRLF, LF and a lone CR, so classic Mac line endings read
// like any other.
var lineSplit = regexp.MustCompile("\r\n|\r|\n")

// TokenizeTagValue splits an SPDX tag-value document into tag/value pairs.
//
// The rules mirror the SPDX reference reader in spdx/tools-golang:
//
//   - leading whitespace is trimmed before anything else is decided;
//   - blank lines are skipped;
//   - a line whose first non-space character is "#" is a comment, except inside
//     a <text> block where "#" is literal licence text;
//   - the first ":" separates the tag from the value, and a line with no colon
//     is an error;
//   - a value containing "<text>" with no matching "</text>" continues onto the
//     following lines, and reaching end of input while still inside such a block
//     is an error.
//
// Single-line values are trimmed. Text captured between <text> and </text> is
// not, because that region holds copyright and licence prose whose spacing is
// part of the data.
func TokenizeTagValue(data []byte) ([]TagValue, error) {
	lines := lineSplit.Split(string(data), -1)
	var (
		out     []TagValue
		midtext bool
		curTag  string
		curVal  string
		curLine int
	)

	for i, raw := range lines {
		lineNo := i + 1

		if midtext {
			// Anything after the closing delimiter is dropped, as the reference
			// reader does: a tag may not share a line with </text>.
			before, _, found := strings.Cut(raw, "</text>")
			if !found {
				curVal += raw + "\n"
				continue
			}
			curVal += before
			out = append(out, TagValue{Tag: curTag, Value: curVal, Line: curLine})
			midtext, curTag, curVal, curLine = false, "", "", 0
			continue
		}

		line := strings.TrimLeft(raw, " \t\v\f\r\n")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}

		tagPart, valuePart, found := strings.Cut(line, ":")
		if !found {
			return nil, fmt.Errorf("sbom: line %d: no colon found in %q", lineNo, line)
		}
		tag := strings.TrimSpace(tagPart)
		if tag == "" {
			return nil, fmt.Errorf("sbom: line %d: empty tag", lineNo)
		}

		_, textBody, hasOpen := strings.Cut(valuePart, "<text>")
		if !hasOpen {
			out = append(out, TagValue{
				Tag:   tag,
				Value: strings.TrimSpace(valuePart),
				Line:  lineNo,
			})
			continue
		}

		if text, _, hasClose := strings.Cut(textBody, "</text>"); hasClose {
			out = append(out, TagValue{Tag: tag, Value: text, Line: lineNo})
			continue
		}

		midtext = true
		curTag, curVal, curLine = tag, textBody+"\n", lineNo
	}

	if midtext {
		return nil, fmt.Errorf("sbom: line %d: %s opens a <text> block that is never closed", curLine, curTag)
	}
	return out, nil
}

// tagValueLicenceTags are the fields whose value is a complete SPDX expression.
var tagValueLicenceTags = map[string]bool{
	"PackageLicenseConcluded":     true,
	"PackageLicenseDeclared":      true,
	"PackageLicenseInfoFromFiles": true,
	"LicenseConcluded":            true,
	"LicenseInfoInFile":           true,
}

// scanTagValue turns a tokenised tag-value document into findings.
//
// Tag-value has no nesting, so context is positional: a PackageName, FileName or
// ExtractedText tag opens a section and the licence tags that follow belong to
// it. That matches how the format is written and how the specification orders
// each section.
func scanTagValue(pairs []TagValue) *scanner {
	s := &scanner{refs: make(map[string]bool)}
	s.refsKnown = true
	s.refDeclLabel = "a LicenseID tag in an ExtractedText section"

	var (
		kind   string // "", "package", "file" or "extracted"
		pkg    = -1
		file   = -1
		repeat map[string]int
	)

	for _, p := range pairs {
		switch p.Tag {
		case "PackageName":
			kind, pkg, repeat = "package", pkg+1, map[string]int{}
			continue
		case "FileName":
			kind, file, repeat = "file", file+1, map[string]int{}
			continue
		case "ExtractedText":
			kind, repeat = "extracted", map[string]int{}
			continue
		case "LicenseID":
			// LicenseID only declares a reference inside an extracted-licensing
			// section; anywhere else it is not a declaration.
			if kind == "extracted" {
				s.refs[p.Value] = true
			}
			continue
		}

		if !tagValueLicenceTags[p.Tag] {
			continue
		}
		s.add(tagValuePath(kind, pkg, file, p.Tag, repeat), KindExpression, p.Value)
		repeat[p.Tag]++
	}
	return s
}

// tagValueRepeatable are the licence tags that legitimately occur more than once
// within a section. These always carry an index, so a reader never sees [1]
// without a [0].
var tagValueRepeatable = map[string]bool{
	"PackageLicenseInfoFromFiles": true,
	"LicenseInfoInFile":           true,
}

// tagValuePath builds a reportable location. A repeatable tag always gains an
// index; anything else is named by its section and tag, which keeps the common
// single-valued fields terse.
func tagValuePath(kind string, pkg, file int, tag string, repeat map[string]int) string {
	var base string
	switch kind {
	case "package":
		base = fmt.Sprintf("packages[%d]", pkg)
	case "file":
		base = fmt.Sprintf("files[%d]", file)
	case "extracted":
		base = "extractedText"
	default:
		base = "document"
	}
	if tagValueRepeatable[tag] {
		return fmt.Sprintf("%s.%s[%d]", base, tag, repeat[tag])
	}
	return base + "." + tag
}

// isTagValue reports whether data looks like an SPDX tag-value document.
//
// The version tag must be the first content line, so scanning past comments and
// blanks avoids mistaking a "# SPDXVersion:" comment inside a text block, or a
// JSON field, for a document header.
func isTagValue(data []byte) bool {
	for _, line := range lineSplit.Split(string(data), 128) {
		t := strings.TrimLeft(line, " \t\v\f\r")
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		return strings.HasPrefix(t, "SPDXVersion:")
	}
	return false
}

// scanTagValueDocument tokenises and checks a tag-value document.
func scanTagValueDocument(data []byte, r spdx.Resolver) (*Report, error) {
	pairs, err := TokenizeTagValue(data)
	if err != nil {
		return nil, err
	}
	s := scanTagValue(pairs)
	check(s, r)

	rep := &Report{Format: FormatSPDX, Findings: s.findings}
	for _, p := range pairs {
		if p.Tag == "SPDXVersion" {
			rep.SpecVersion = p.Value
			break
		}
	}
	return rep, nil
}

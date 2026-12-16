package sbom

// SPDX JSON stores licence expressions as plain strings on packages and files,
// and declares document-local references in hasExtractedLicensingInfos.

// spdxExpressionKeys are the fields whose value is a complete SPDX license
// expression.
var spdxExpressionKeys = []string{"licenseConcluded", "licenseDeclared"}

// spdxExpressionArrayKeys are the fields whose value is an array of expressions.
var spdxExpressionArrayKeys = []string{"licenseInfoFromFiles", "licenseInfoInFiles"}

// visitSPDX collects the licence declarations held directly by one object.
func visitSPDX(s *scanner, obj map[string]any, path string) {
	for _, key := range spdxExpressionKeys {
		if v, ok := obj[key].(string); ok {
			s.add(join(path, key), KindExpression, v)
		}
	}
	for _, key := range spdxExpressionArrayKeys {
		arr, ok := obj[key].([]any)
		if !ok {
			continue
		}
		base := join(path, key)
		for i, raw := range arr {
			if v, ok := raw.(string); ok {
				s.add(index(base, i), KindExpression, v)
			}
		}
	}

	// Record the references the document defines so that expressions using
	// them are not reported as unknown identifiers.
	extracted, ok := obj["hasExtractedLicensingInfos"].([]any)
	if !ok {
		return
	}
	for _, raw := range extracted {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if id, ok := entry["licenseId"].(string); ok && id != "" {
			s.refs[id] = true
		}
	}
}

package sbom

// CycloneDX stores licence information in a `licenses` array on components,
// services and (from 1.6) the BOM metadata. Each element holds either an
// `expression` string or a `license` object; the object form is what carries
// SPDX identifiers.

// visitCycloneDX collects the licence declarations held directly by one object.
func visitCycloneDX(s *scanner, obj map[string]any, path string) {
	arr, ok := obj["licenses"].([]any)
	if !ok {
		return
	}
	base := join(path, "licenses")
	for i, raw := range arr {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		ep := index(base, i)

		if expr, ok := entry["expression"].(string); ok {
			s.add(join(ep, "expression"), KindExpression, expr)
			// An element carrying both forms is malformed, but the expression
			// is the stronger claim, so stop here rather than double-report.
			continue
		}

		lic, ok := entry["license"].(map[string]any)
		if !ok {
			continue
		}
		if id, ok := lic["id"].(string); ok {
			s.add(join(ep, "license.id"), KindID, id)
		}
		if name, ok := lic["name"].(string); ok {
			s.add(join(ep, "license.name"), KindName, name)
		}
		if ref, ok := lic["ref"].(string); ok {
			s.add(join(ep, "license.ref"), KindRef, ref)
		}
		if !hasAny(lic, "id", "name", "ref") {
			s.add(join(ep, "license"), KindName, "")
		}
	}
}

// hasAny reports whether obj defines at least one of the given keys.
func hasAny(obj map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := obj[k]; ok {
			return true
		}
	}
	return false
}

package spdx

// Walk calls fn for n and then for every descendant, in left-to-right order.
// A nil node is ignored.
func Walk(n Node, fn func(Node)) {
	if n == nil {
		return
	}
	fn(n)
	for _, c := range n.Children() {
		Walk(c, fn)
	}
}

// LicenseIDs returns the SPDX license identifiers used by the expression, in
// source order and without duplicates removed. Licence references and exception
// names are not included.
func LicenseIDs(n Node) []string {
	var out []string
	Walk(n, func(node Node) {
		if l, ok := node.(*License); ok {
			out = append(out, l.ID)
		}
	})
	return out
}

// RefIDs returns the "LicenseRef-..." identifiers the expression refers to, in
// source order. Duplicates are preserved.
func RefIDs(n Node) []string {
	var out []string
	Walk(n, func(node Node) {
		if r, ok := node.(*Ref); ok {
			out = append(out, r.RefID)
		}
	})
	return out
}

// ExceptionIDs returns the exception names attached with WITH, in source order.
func ExceptionIDs(n Node) []string {
	var out []string
	Walk(n, func(node Node) {
		if w, ok := node.(*With); ok {
			out = append(out, w.Exception)
		}
	})
	return out
}

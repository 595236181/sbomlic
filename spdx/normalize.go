package spdx

import "sort"

// Normalize returns an equivalent expression in canonical form:
//
//   - chains of the same operator are flattened, so "a AND (b AND c)" becomes
//     "a AND b AND c";
//   - identical operands are collapsed, so "MIT OR MIT" becomes "MIT";
//   - operands are sorted by their rendered form, so "MIT OR Apache-2.0"
//     becomes "Apache-2.0 OR MIT".
//
// SPDX's AND and OR are associative and commutative over license expressions,
// so the result permits exactly the same licensing choices as the input.
// Parentheses that the input needed to override precedence are preserved,
// because flattening stops at an operator change.
//
// Normalize returns nil for a nil input. It does not validate identifiers.
func Normalize(n Node) Node {
	switch v := n.(type) {
	case nil:
		return nil
	case *Op:
		operands := flattenOp(v, v.Op)
		uniq := make([]Node, 0, len(operands))
		seen := make(map[string]bool, len(operands))
		for _, o := range operands {
			normalized := Normalize(o)
			key := normalized.String()
			if seen[key] {
				continue
			}
			seen[key] = true
			uniq = append(uniq, normalized)
		}
		sort.SliceStable(uniq, func(i, j int) bool {
			return uniq[i].String() < uniq[j].String()
		})
		var acc Node = uniq[0]
		for _, o := range uniq[1:] {
			acc = &Op{Op: v.Op, Left: acc, Right: o}
		}
		return acc
	case *With:
		return &With{License: Normalize(v.License), Exception: v.Exception}
	default:
		// *License and *Ref are leaves and already canonical.
		return n
	}
}

// flattenOp collects the operands of a chain joined by op. Recursion stops at
// any node that is not an Op using the same operator, which keeps differently
// bound sub-expressions intact.
func flattenOp(n Node, op Operator) []Node {
	o, ok := n.(*Op)
	if !ok || o.Op != op {
		return []Node{n}
	}
	return append(flattenOp(o.Left, op), flattenOp(o.Right, op)...)
}

// Equal reports whether two expressions describe the same licensing choices.
// The comparison is made on canonical forms, so it ignores grouping, operand
// order and repeated operands.
func Equal(a, b Node) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return Normalize(a).String() == Normalize(b).String()
}

// Package spdx parses and validates SPDX license expressions.
//
// An SPDX license expression describes the licensing of a file or package as a
// small boolean-like formula, for example:
//
//	MIT OR Apache-2.0 WITH LLVM-exception
//	(BSD-3-Clause AND GPL-2.0-only) OR MIT
//
// This package implements the grammar defined by the SPDX specification
// (https://spdx.github.io/spdx-spec/v2.3/SPDX-license-expressions/):
//
//	expr        = orExpr
//	orExpr      = andExpr { "OR" andExpr }
//	andExpr     = withExpr { "AND" withExpr }
//	withExpr    = atom [ "WITH" exceptionId ]
//	atom        = "(" expr ")" | docRef ":" refId | refId | licenseId [ "+" ]
//
// Operator precedence, tightest first, is WITH, then AND, then OR. The three
// keywords are case-sensitive and must be upper case, as the specification
// requires.
//
// Parse only checks syntax. Use Validate together with a Resolver to check
// that the identifiers actually appear on the SPDX lists.
package spdx

// Node is a node in the parse tree of a license expression.
//
// The set of implementations is closed: *License, *Ref, *With and *Op. Callers
// should use a type switch over those four rather than implementing Node
// themselves; the package guarantees no other types are produced.
type Node interface {
	// String renders the node back into SPDX syntax, adding parentheses only
	// where operator precedence requires them. The result always re-parses to
	// an equivalent tree.
	String() string

	// Children returns the node's direct sub-expressions in source order, or
	// nil for a leaf.
	Children() []Node
}

// Operator is an AND or OR connective between two sub-expressions.
type Operator int

const (
	// And is the SPDX "AND" operator: both sides must be satisfied.
	And Operator = iota
	// Or is the SPDX "OR" operator: either side may be satisfied.
	Or
)

// String returns the upper-case keyword for the operator.
func (o Operator) String() string {
	if o == And {
		return "AND"
	}
	return "OR"
}

// precedence ranks the binary operators so that String can decide where
// parentheses are needed. OR binds loosest, so an OR nested inside an AND must
// be parenthesised.
func (o Operator) precedence() int {
	if o == And {
		return 2
	}
	return 1
}

// The precedence of a WITH node, higher than any binary operator.
const withPrecedence = 3

// nodePrecedence reports how tightly n binds. Leaves bind most tightly of all.
func nodePrecedence(n Node) int {
	switch v := n.(type) {
	case *Op:
		return v.Op.precedence()
	case *With:
		return withPrecedence
	default:
		return withPrecedence + 1
	}
}

// License is a bare identifier from the SPDX License List, such as "MIT" or
// "Apache-2.0".
type License struct {
	// ID is the identifier exactly as it appeared in the input. SPDX treats
	// identifiers case-sensitively, so Parse does not normalise case.
	ID string

	// Plus records the trailing "+" form, as in "GPL-2.0+". SPDX 2.1 removed
	// the operator from the grammar in favour of "-or-later" identifiers, so
	// Validate reports it as a warning rather than an error.
	Plus bool
}

// String implements Node.
func (l *License) String() string {
	if l.Plus {
		return l.ID + "+"
	}
	return l.ID
}

// Children implements Node; a license is a leaf.
func (l *License) Children() []Node { return nil }

// Ref is a reference to licence text declared inside the document rather than
// on the SPDX lists: either the local form "LicenseRef-<id>", or the
// cross-document form "DocumentRef-<doc>:LicenseRef-<id>".
type Ref struct {
	// DocRef is the "DocumentRef-<id>" part, or empty when the reference is
	// local to the current document.
	DocRef string

	// RefID is the "LicenseRef-<id>" part. It always carries the prefix.
	RefID string
}

// String implements Node.
func (r *Ref) String() string {
	if r.DocRef == "" {
		return r.RefID
	}
	return r.DocRef + ":" + r.RefID
}

// Children implements Node; a reference is a leaf.
func (r *Ref) Children() []Node { return nil }

// With pairs a licence with a naming exception from the SPDX Exceptions List,
// as in "Apache-2.0 WITH LLVM-exception".
type With struct {
	// License is the licensed side. The grammar restricts it to *License and
	// *Ref, and Parse never produces anything else here.
	License Node

	// Exception is the exception identifier.
	Exception string
}

// String implements Node.
func (w *With) String() string { return w.License.String() + " WITH " + w.Exception }

// Children implements Node, returning the licensed side.
func (w *With) Children() []Node { return []Node{w.License} }

// Op combines two sub-expressions with AND or OR.
//
// Parse builds left-associative chains, so "a OR b OR c" becomes
// ((a OR b) OR c). Normalize flattens such chains.
type Op struct {
	Op    Operator
	Left  Node
	Right Node
}

// String implements Node.
func (o *Op) String() string {
	self := o.Op.precedence()
	left, right := o.Left.String(), o.Right.String()
	if nodePrecedence(o.Left) < self {
		left = "(" + left + ")"
	}
	if nodePrecedence(o.Right) < self {
		right = "(" + right + ")"
	}
	return left + " " + o.Op.String() + " " + right
}

// Children implements Node, returning the operands in source order.
func (o *Op) Children() []Node { return []Node{o.Left, o.Right} }

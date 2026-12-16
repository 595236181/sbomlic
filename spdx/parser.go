package spdx

import (
	"fmt"
	"strings"
)

// Prefixes the SPDX grammar reserves for document-internal licence references.
const (
	licenseRefPrefix  = "LicenseRef-"
	documentRefPrefix = "DocumentRef-"
)

// ParseError reports that an expression is not valid SPDX syntax, together with
// the byte offset at which the problem was detected.
type ParseError struct {
	// Expr is the expression that failed to parse.
	Expr string
	// Pos is the byte offset in Expr where the offending token starts.
	Pos int
	// Msg describes the problem without the "spdx:" prefix.
	Msg string
}

// Error implements error.
func (e *ParseError) Error() string {
	return fmt.Sprintf("spdx: %s at offset %d in %q", e.Msg, e.Pos, e.Expr)
}

// Parse compiles an SPDX license expression into a parse tree.
//
// Only syntax is checked: an expression may parse successfully while naming
// identifiers that do not exist on the SPDX lists. Pass the result to Validate
// for that.
//
// A nil Node and a non-nil error are returned for malformed input. The error is
// always of type *ParseError, which carries the offset at which the problem was
// detected.
func Parse(expr string) (Node, error) {
	if strings.TrimSpace(expr) == "" {
		return nil, &ParseError{Expr: expr, Pos: 0, Msg: "empty expression"}
	}
	toks, err := lex(expr)
	if err != nil {
		return nil, err
	}
	p := &parser{expr: expr, toks: toks}
	node, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	if t := p.cur(); t.kind != tokEOF {
		return nil, p.errorf(t, "unexpected %s after the end of the expression", t)
	}
	return node, nil
}

// MustParse is Parse for expressions known to be valid, such as package-level
// test fixtures. It panics if expr does not parse.
func MustParse(expr string) Node {
	n, err := Parse(expr)
	if err != nil {
		panic(err)
	}
	return n
}

// parser is a recursive-descent parser over a complete token slice.
type parser struct {
	expr string
	toks []token
	i    int
}

// cur returns the token the parser is looking at without consuming it. The
// token slice always ends in tokEOF, so cur never runs off the end.
func (p *parser) cur() token { return p.toks[p.i] }

// advance consumes the current token and returns it. tokEOF is never consumed,
// which keeps cur in range for expressions with trailing garbage.
func (p *parser) advance() token {
	t := p.toks[p.i]
	if t.kind != tokEOF {
		p.i++
	}
	return t
}

func (p *parser) errorf(t token, format string, args ...any) error {
	return &ParseError{Expr: p.expr, Pos: t.pos, Msg: fmt.Sprintf(format, args...)}
}

func (p *parser) parseExpr() (Node, error) { return p.parseOr() }

func (p *parser) parseOr() (Node, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == tokOr {
		p.advance()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &Op{Op: Or, Left: left, Right: right}
	}
	return left, nil
}

func (p *parser) parseAnd() (Node, error) {
	left, err := p.parseWith()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == tokAnd {
		p.advance()
		right, err := p.parseWith()
		if err != nil {
			return nil, err
		}
		left = &Op{Op: And, Left: left, Right: right}
	}
	return left, nil
}

func (p *parser) parseWith() (Node, error) {
	atom, err := p.parseAtom()
	if err != nil {
		return nil, err
	}
	if p.cur().kind != tokWith {
		return atom, nil
	}
	p.advance()
	t := p.cur()
	if t.kind != tokIdent {
		return nil, p.errorf(t, `expected an exception identifier after "WITH", found %s`, t)
	}
	p.advance()
	return &With{License: atom, Exception: t.text}, nil
}

func (p *parser) parseAtom() (Node, error) {
	t := p.cur()
	switch t.kind {
	case tokLParen:
		p.advance()
		inner, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if p.cur().kind != tokRParen {
			return nil, p.errorf(p.cur(), `expected ")" to close the group, found %s`, p.cur())
		}
		p.advance()
		return inner, nil

	case tokIdent:
		p.advance()
		if p.cur().kind == tokColon {
			return p.parseDocumentRef(t)
		}
		plus := false
		if p.cur().kind == tokPlus {
			p.advance()
			plus = true
		}
		switch {
		case strings.HasPrefix(t.text, licenseRefPrefix):
			if plus {
				return nil, p.errorf(t, `the "+" operator cannot be applied to the licence reference %q`, t.text)
			}
			return &Ref{RefID: t.text}, nil
		case strings.HasPrefix(t.text, documentRefPrefix):
			return nil, p.errorf(t, `%q must be followed by ":" and a %s identifier`, t.text, licenseRefPrefix)
		}
		return &License{ID: t.text, Plus: plus}, nil
	}
	return nil, p.errorf(t, "expected a license identifier, found %s", t)
}

// parseDocumentRef handles the "DocumentRef-<doc>:LicenseRef-<id>" form. The
// identifier token on the left has already been consumed.
func (p *parser) parseDocumentRef(left token) (Node, error) {
	if !strings.HasPrefix(left.text, documentRefPrefix) {
		return nil, p.errorf(left, `%q is not a document reference; only "%s..." may precede ":"`, left.text, documentRefPrefix)
	}
	p.advance() // consume ":"
	t := p.cur()
	if t.kind != tokIdent {
		return nil, p.errorf(t, `expected a %s identifier after %q, found %s`, licenseRefPrefix, left.text, t)
	}
	if !strings.HasPrefix(t.text, licenseRefPrefix) {
		return nil, p.errorf(t, `%q must start with %q when it follows a document reference`, t.text, licenseRefPrefix)
	}
	p.advance()
	if p.cur().kind == tokPlus {
		return nil, p.errorf(p.cur(), `the "+" operator cannot be applied to the licence reference %q`, t.text)
	}
	return &Ref{DocRef: left.text, RefID: t.text}, nil
}

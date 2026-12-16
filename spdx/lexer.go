package spdx

import (
	"fmt"
	"unicode/utf8"
)

// tokKind identifies a lexical token.
type tokKind int

const (
	tokEOF tokKind = iota
	tokIdent
	tokAnd
	tokOr
	tokWith
	tokPlus
	tokLParen
	tokRParen
	tokColon
)

// token is one lexical unit of an expression, with the byte offset at which it
// started so that errors can point into the original string.
type token struct {
	kind tokKind
	text string
	pos  int
}

// String renders the token for use in error messages.
func (t token) String() string {
	switch t.kind {
	case tokEOF:
		return "end of expression"
	case tokAnd:
		return `"AND"`
	case tokOr:
		return `"OR"`
	case tokWith:
		return `"WITH"`
	default:
		return fmt.Sprintf("%q", t.text)
	}
}

// isIDByte reports whether b may appear inside a license identifier. The SPDX
// grammar allows ASCII letters, digits, "." and "-".
func isIDByte(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		return true
	case b == '.', b == '-':
		return true
	}
	return false
}

// isSpaceByte reports whether b is whitespace the grammar allows between tokens.
func isSpaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f'
}

// keyword maps the three operator words to their token kinds. SPDX defines them
// as upper case only, so "and" lexes as an identifier and is later reported as
// an unknown license.
func keyword(text string) (tokKind, bool) {
	switch text {
	case "AND":
		return tokAnd, true
	case "OR":
		return tokOr, true
	case "WITH":
		return tokWith, true
	}
	return tokIdent, false
}

// lexer splits an expression into tokens.
type lexer struct {
	src string
	pos int
}

// next returns the token starting at the current position and advances past it.
func (lx *lexer) next() (token, error) {
	for lx.pos < len(lx.src) && isSpaceByte(lx.src[lx.pos]) {
		lx.pos++
	}
	start := lx.pos
	if start >= len(lx.src) {
		return token{kind: tokEOF, pos: start}, nil
	}

	b := lx.src[start]
	single := func(kind tokKind) (token, error) {
		lx.pos = start + 1
		return token{kind: kind, text: string(b), pos: start}, nil
	}
	switch b {
	case '(':
		return single(tokLParen)
	case ')':
		return single(tokRParen)
	case '+':
		return single(tokPlus)
	case ':':
		return single(tokColon)
	}

	if !isIDByte(b) {
		r, _ := utf8.DecodeRuneInString(lx.src[start:])
		return token{}, &ParseError{
			Expr: lx.src,
			Pos:  start,
			Msg:  fmt.Sprintf("unexpected character %q", r),
		}
	}

	for lx.pos < len(lx.src) && isIDByte(lx.src[lx.pos]) {
		lx.pos++
	}
	text := lx.src[start:lx.pos]
	kind, _ := keyword(text)
	return token{kind: kind, text: text, pos: start}, nil
}

// lex tokenises src, always ending with a tokEOF token.
func lex(src string) ([]token, error) {
	lx := &lexer{src: src}
	var out []token
	for {
		t, err := lx.next()
		if err != nil {
			return nil, err
		}
		out = append(out, t)
		if t.kind == tokEOF {
			return out, nil
		}
	}
}

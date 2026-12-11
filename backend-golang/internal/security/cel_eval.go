package security

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

type celTokenKind int

const (
	tokEOF celTokenKind = iota
	tokIdent
	tokString
	tokInt
	tokBool
	tokOp
	tokLParen
	tokRParen
	tokLBracket
	tokRBracket
	tokComma
)

type celToken struct {
	kind celTokenKind
	val  string
}

func tokenizeCEL(expr string) ([]celToken, error) {
	var tokens []celToken
	i := 0
	for i < len(expr) {
		ch := expr[i]
		if unicode.IsSpace(rune(ch)) {
			i++
			continue
		}
		if ch == '(' {
			tokens = append(tokens, celToken{tokLParen, "("})
			i++
			continue
		}
		if ch == ')' {
			tokens = append(tokens, celToken{tokRParen, ")"})
			i++
			continue
		}
		if ch == '[' {
			tokens = append(tokens, celToken{tokLBracket, "["})
			i++
			continue
		}
		if ch == ']' {
			tokens = append(tokens, celToken{tokRBracket, "]"})
			i++
			continue
		}
		if ch == ',' {
			tokens = append(tokens, celToken{tokComma, ","})
			i++
			continue
		}
		if i+1 < len(expr) {
			two := expr[i : i+2]
			if two == "&&" || two == "||" || two == "==" || two == "!=" || two == "<=" || two == ">=" {
				tokens = append(tokens, celToken{tokOp, two})
				i += 2
				continue
			}
		}
		if ch == '!' || ch == '<' || ch == '>' {
			tokens = append(tokens, celToken{tokOp, string(ch)})
			i++
			continue
		}
		if ch == '"' || ch == '\'' {
			quote := ch
			i++
			start := i
			for i < len(expr) && expr[i] != quote {
				if expr[i] == '\\' && i+1 < len(expr) {
					i += 2
					continue
				}
				i++
			}
			if i >= len(expr) {
				return nil, fmt.Errorf("unterminated string literal")
			}
			tokens = append(tokens, celToken{tokString, expr[start:i]})
			i++
			continue
		}
		if unicode.IsDigit(rune(ch)) || (ch == '-' && i+1 < len(expr) && unicode.IsDigit(rune(expr[i+1]))) {
			start := i
			i++
			for i < len(expr) && unicode.IsDigit(rune(expr[i])) {
				i++
			}
			tokens = append(tokens, celToken{tokInt, expr[start:i]})
			continue
		}
		if unicode.IsLetter(rune(ch)) || ch == '_' {
			start := i
			i++
			for i < len(expr) && (unicode.IsLetter(rune(expr[i])) || unicode.IsDigit(rune(expr[i])) || expr[i] == '_' || expr[i] == '.') {
				i++
			}
			word := expr[start:i]
			switch word {
			case "true", "false":
				tokens = append(tokens, celToken{tokBool, word})
			case "in":
				tokens = append(tokens, celToken{tokOp, "in"})
			default:
				tokens = append(tokens, celToken{tokIdent, word})
			}
			continue
		}
		return nil, fmt.Errorf("unexpected character %q at offset %d", ch, i)
	}
	tokens = append(tokens, celToken{tokEOF, ""})
	return tokens, nil
}

type celNode interface {
	eval(env map[string]any) (any, error)
}

type celLiteral struct{ v any }

func (n celLiteral) eval(_ map[string]any) (any, error) { return n.v, nil }

type celIdent struct{ name string }

func (n celIdent) eval(env map[string]any) (any, error) {
	if v, ok := env[n.name]; ok {
		return v, nil
	}
	return nil, fmt.Errorf("unknown CEL attribute %q", n.name)
}

type celList struct{ items []celNode }

func (n celList) eval(env map[string]any) (any, error) {
	out := make([]any, 0, len(n.items))
	for _, it := range n.items {
		v, err := it.eval(env)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

type celUnaryNot struct{ child celNode }

func (n celUnaryNot) eval(env map[string]any) (any, error) {
	v, err := n.child.eval(env)
	if err != nil {
		return nil, err
	}
	b, ok := v.(bool)
	if !ok {
		return nil, fmt.Errorf("! requires boolean operand")
	}
	return !b, nil
}

type celBinary struct {
	op    string
	left  celNode
	right celNode
}

func (n celBinary) eval(env map[string]any) (any, error) {
	if n.op == "&&" {
		lv, err := n.left.eval(env)
		if err != nil {
			return nil, err
		}
		lb, ok := lv.(bool)
		if !ok {
			return nil, fmt.Errorf("&& requires boolean operands")
		}
		if !lb {
			return false, nil
		}
		rv, err := n.right.eval(env)
		if err != nil {
			return nil, err
		}
		rb, ok := rv.(bool)
		if !ok {
			return nil, fmt.Errorf("&& requires boolean operands")
		}
		return rb, nil
	}
	if n.op == "||" {
		lv, err := n.left.eval(env)
		if err != nil {
			return nil, err
		}
		lb, ok := lv.(bool)
		if !ok {
			return nil, fmt.Errorf("|| requires boolean operands")
		}
		if lb {
			return true, nil
		}
		rv, err := n.right.eval(env)
		if err != nil {
			return nil, err
		}
		rb, ok := rv.(bool)
		if !ok {
			return nil, fmt.Errorf("|| requires boolean operands")
		}
		return rb, nil
	}
	lv, err := n.left.eval(env)
	if err != nil {
		return nil, err
	}
	rv, err := n.right.eval(env)
	if err != nil {
		return nil, err
	}
	switch n.op {
	case "==":
		return fmt.Sprintf("%v", lv) == fmt.Sprintf("%v", rv), nil
	case "!=":
		return fmt.Sprintf("%v", lv) != fmt.Sprintf("%v", rv), nil
	case "<", "<=", ">", ">=":
		li, lok := toInt64(lv)
		ri, rok := toInt64(rv)
		if !lok || !rok {
			return nil, fmt.Errorf("numeric comparison %s requires integer operands", n.op)
		}
		switch n.op {
		case "<":
			return li < ri, nil
		case "<=":
			return li <= ri, nil
		case ">":
			return li > ri, nil
		case ">=":
			return li >= ri, nil
		}
	case "in":
		items, ok := rv.([]any)
		if !ok {
			return nil, fmt.Errorf("'in' requires a list on the right side")
		}
		ls := fmt.Sprintf("%v", lv)
		for _, item := range items {
			if fmt.Sprintf("%v", item) == ls {
				return true, nil
			}
		}
		return false, nil
	}
	return nil, fmt.Errorf("unsupported operator %s", n.op)
}

func toInt64(v any) (int64, bool) {
	switch t := v.(type) {
	case int:
		return int64(t), true
	case int64:
		return t, true
	case float64:
		return int64(t), true
	default:
		return 0, false
	}
}

type celParser struct {
	tokens []celToken
	pos    int
}

func (p *celParser) cur() celToken { return p.tokens[p.pos] }
func (p *celParser) next()         { p.pos++ }

func parseCEL(expr string) (celNode, error) {
	tokens, err := tokenizeCEL(strings.TrimSpace(expr))
	if err != nil {
		return nil, err
	}
	p := &celParser{tokens: tokens}
	node, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.cur().kind != tokEOF {
		return nil, fmt.Errorf("unexpected token %q", p.cur().val)
	}
	return node, nil
}

func (p *celParser) parseOr() (celNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == tokOp && p.cur().val == "||" {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = celBinary{op: "||", left: left, right: right}
	}
	return left, nil
}

func (p *celParser) parseAnd() (celNode, error) {
	left, err := p.parseComparison()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == tokOp && p.cur().val == "&&" {
		p.next()
		right, err := p.parseComparison()
		if err != nil {
			return nil, err
		}
		left = celBinary{op: "&&", left: left, right: right}
	}
	return left, nil
}

func (p *celParser) parseComparison() (celNode, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	if p.cur().kind == tokOp {
		switch p.cur().val {
		case "==", "!=", "<", "<=", ">", ">=", "in":
			op := p.cur().val
			p.next()
			right, err := p.parseUnary()
			if err != nil {
				return nil, err
			}
			return celBinary{op: op, left: left, right: right}, nil
		}
	}
	return left, nil
}

func (p *celParser) parseUnary() (celNode, error) {
	if p.cur().kind == tokOp && p.cur().val == "!" {
		p.next()
		child, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return celUnaryNot{child: child}, nil
	}
	return p.parsePrimary()
}

func (p *celParser) parsePrimary() (celNode, error) {
	tok := p.cur()
	switch tok.kind {
	case tokLParen:
		p.next()
		n, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.cur().kind != tokRParen {
			return nil, fmt.Errorf("expected closing ')'")
		}
		p.next()
		return n, nil
	case tokLBracket:
		p.next()
		var items []celNode
		for p.cur().kind != tokRBracket {
			if p.cur().kind == tokEOF {
				return nil, fmt.Errorf("unterminated list literal")
			}
			it, err := p.parseOr()
			if err != nil {
				return nil, err
			}
			items = append(items, it)
			if p.cur().kind == tokComma {
				p.next()
			} else if p.cur().kind != tokRBracket {
				return nil, fmt.Errorf("expected ',' or ']' in list")
			}
		}
		p.next()
		return celList{items: items}, nil
	case tokString:
		p.next()
		return celLiteral{tok.val}, nil
	case tokInt:
		p.next()
		v, err := strconv.ParseInt(tok.val, 10, 64)
		if err != nil {
			return nil, err
		}
		return celLiteral{v}, nil
	case tokBool:
		p.next()
		return celLiteral{tok.val == "true"}, nil
	case tokIdent:
		p.next()
		return celIdent{tok.val}, nil
	default:
		return nil, fmt.Errorf("unexpected token %q", tok.val)
	}
}

// ValidateCEL parses and validates syntax of a CEL expression (empty is allowed as unconditional).
func ValidateCEL(expr string) error {
	if strings.TrimSpace(expr) == "" {
		return nil
	}
	_, err := parseCEL(expr)
	return err
}

// EvalCEL evaluates a boolean CEL policy expression against an attribute map.
func EvalCEL(expr string, env map[string]any) (bool, error) {
	if strings.TrimSpace(expr) == "" {
		return true, nil
	}
	node, err := parseCEL(expr)
	if err != nil {
		return false, err
	}
	res, err := node.eval(env)
	if err != nil {
		return false, err
	}
	b, ok := res.(bool)
	if !ok {
		return false, fmt.Errorf("CEL expression must evaluate to boolean")
	}
	return b, nil
}

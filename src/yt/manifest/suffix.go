package manifest

import (
	"fmt"
	"regexp/syntax"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// RegexSuffix returns a safe routing domain and an optional administrator warning.
func RegexSuffix(expr string) (string, string) {
	re, err := syntax.Parse(strings.TrimPrefix(expr, "re:"), syntax.Perl)
	if err != nil {
		return "", err.Error()
	}
	re = re.Simplify()
	for re.Op == syntax.OpCapture {
		re = re.Sub[0]
	}
	terms := []*syntax.Regexp{re}
	if re.Op == syntax.OpConcat {
		terms = re.Sub
	}
	var suffix string
	whole := true
	for i := len(terms) - 1; i >= 0; i-- {
		t := terms[i]
		for t.Op == syntax.OpCapture {
			t = t.Sub[0]
		}
		switch t.Op {
		case syntax.OpLiteral:
			suffix = strings.ToLower(string(t.Rune)) + suffix
		case syntax.OpEndText, syntax.OpBeginText, syntax.OpBeginLine, syntax.OpEndLine:
		default:
			whole = false
		}
		if !whole {
			break
		}
	}
	if !whole {
		_, suffix, _ = strings.Cut(suffix, ".")
	}
	if !validDNS(suffix) {
		return "", fmt.Sprintf("%s has no fixed routing domain and works only in all mode", expr)
	}
	tld := suffix[strings.LastIndex(suffix, ".")+1:]
	if _, known := publicsuffix.PublicSuffix(tld); known {
		if suffix == tld {
			return "", fmt.Sprintf("%s ends in public TLD %s and works only in all mode", expr, tld)
		}
		return suffix, fmt.Sprintf("%s routes queries for the public domain %s through the node", expr, suffix)
	}
	return suffix, ""
}

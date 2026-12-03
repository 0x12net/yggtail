package manifest

import "testing"

func TestRegexSuffix(t *testing.T) {
	tests := []struct {
		expr, suffix string
		warn         bool
	}{
		{`re:^(wiki|docs)\.corp\.local$`, "corp.local", false}, {`^[a-z]+\.lab$`, "lab", false}, {`^foo\..*$`, "", true}, {`^wiki\.lab$`, "wiki.lab", false}, {`[0-9]+foo\.bar$`, "", true}, {`(wiki|docs)\.example\.com$`, "example.com", true}, {`[a-z]+\.com$`, "", true}, {`^(.+)\.home\.lan\z`, "home.lan", false}, {`x|foo\.bar`, "", true},
	}
	for _, tc := range tests {
		s, w := RegexSuffix(tc.expr)
		if s != tc.suffix || (w != "") != tc.warn {
			t.Errorf("%s: suffix=%q warning=%q", tc.expr, s, w)
		}
	}
}

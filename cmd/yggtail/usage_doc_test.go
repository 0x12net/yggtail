package main

import (
	"flag"
	"os"
	"regexp"
	"strings"
	"testing"
)

// usageSections splits docs/usage.md into the text under each "### "
// heading, keyed by the heading, and the text of every "## " section before
// its first "### " heading (the options shared by a group of commands).
func usageSections(t *testing.T) (sections map[string]string, intros string) {
	t.Helper()
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatal(err)
	}
	sections = map[string]string{}
	var heading string
	var body, intro strings.Builder
	inIntro := false
	flush := func() {
		if heading != "" {
			sections[heading] = body.String()
		}
		body.Reset()
	}
	for _, line := range strings.Split(string(raw), "\n") {
		switch {
		case strings.HasPrefix(line, "### "):
			flush()
			heading, inIntro = line, false
		case strings.HasPrefix(line, "## "):
			flush()
			heading, inIntro = "", true
		case inIntro:
			intro.WriteString(line + "\n")
		default:
			body.WriteString(line + "\n")
		}
	}
	flush()
	return sections, intro.String()
}

// Every command of the help has a section in docs/usage.md whose heading
// names it, and every option of the command is described there or among the
// options shared by its group, so the user docs cannot lose a command or a
// flag the parser accepts.
func TestUsageDocumentsEveryCommand(t *testing.T) {
	sections, intros := usageSections(t)
	for _, c := range commands {
		if c.name == "help" { // described with --help in the section 4 intro
			continue
		}
		var text string
		found := false
		for heading, body := range sections {
			if strings.Contains(heading, "`"+c.name+"`") {
				text, found = body, true
				break
			}
		}
		if !found {
			t.Errorf("docs/usage.md has no section for %q", c.name)
			continue
		}
		commandFlags(c.name, &options{}).VisitAll(func(f *flag.Flag) {
			opt := regexp.MustCompile(`--` + regexp.QuoteMeta(f.Name) + `\b[^-]`)
			if !opt.MatchString(text) && !opt.MatchString(intros) {
				t.Errorf("docs/usage.md does not describe --%s of %q", f.Name, c.name)
			}
		})
	}
}

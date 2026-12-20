package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// golden compares got with testdata/help/<name>.txt; UPDATE_GOLDEN=1
// rewrites the file.
func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "help", name+".txt")
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("%s differs from %s (UPDATE_GOLDEN=1 rewrites it):\n%s", name, path, got)
	}
}

func run(args ...string) (int, string, string) {
	var out, errout bytes.Buffer
	code := execute(args, &out, &errout)
	return code, out.String(), errout.String()
}

func TestHelpGolden(t *testing.T) {
	for _, args := range [][]string{{"-h"}, {"--help"}, {"help"}} {
		code, out, errout := run(args...)
		if code != 0 || errout != "" {
			t.Fatalf("%v = %d, %q", args, code, errout)
		}
		golden(t, "yggtail", out)
	}
	// Without a command the help is a usage error.
	if code, out, errout := run(); code != 2 || out != "" || !strings.HasPrefix(errout, "Usage: yggtail <command>") {
		t.Fatalf("no arguments = %d, %q, %q", code, out, errout)
	}
	for _, group := range []string{"net", "net root", "trust", "config", "acl", "dns"} {
		words := strings.Fields(group)
		name := "group-" + strings.ReplaceAll(group, " ", "-")
		for _, args := range [][]string{append(words, "--help"), append(words, "-h"), append([]string{"help"}, words...)} {
			code, out, errout := run(args...)
			if code != 0 || errout != "" {
				t.Fatalf("%v = %d, %q", args, code, errout)
			}
			golden(t, name, out)
		}
		// A group alone shows its commands as a usage error.
		code, out, errout := run(words...)
		if code != 2 || out != "" {
			t.Fatalf("%v = %d, %q", words, code, out)
		}
		golden(t, name, errout)
	}
	// The help of every command, from the same flag definitions as the parser.
	var all strings.Builder
	for _, c := range commands {
		if c.name == "help" {
			continue
		}
		args := append(strings.Fields(c.name), "--help")
		code, out, errout := run(args...)
		if code != 0 || errout != "" {
			t.Fatalf("%v = %d, %q", args, code, errout)
		}
		if code, again, _ := run("help", c.name); code != 0 || again != out {
			t.Errorf("help %s differs from %s --help", c.name, c.name)
		}
		fmt.Fprintf(&all, "$ yggtail %s --help\n%s\n", c.name, out)
		if !strings.Contains(out, "Usage: yggtail "+c.name) || strings.Contains(out, "\n  -"+"-"+"-") {
			t.Errorf("%s help:\n%s", c.name, out)
		}
	}
	golden(t, "commands", all.String())
}

func TestUnknownCommand(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"stauts"}, `Unknown command "stauts". Did you mean yggtail status? Run yggtail --help for the commands.` + "\n"},
		{[]string{"invite", "--name", "x"}, `Unknown command "invite". Did you mean yggtail net invite? Run yggtail --help for the commands.` + "\n"},
		{[]string{"net", "pubish"}, `Unknown command "net pubish". Did you mean yggtail net publish? Run yggtail net --help for the commands.` + "\n"},
		{[]string{"net", "root", "ad", "x"}, `Unknown command "net root ad x". Did you mean yggtail net root add? Run yggtail net root --help for the commands.` + "\n"},
		{[]string{"frobnicate"}, `Unknown command "frobnicate". Run yggtail --help for the commands.` + "\n"},
		{[]string{"--frobnicate"}, `Unknown command "--frobnicate". Run yggtail --help for the commands.` + "\n"},
		{[]string{"help", "stauts"}, `Unknown command "stauts". Did you mean yggtail status? Run yggtail --help for the commands.` + "\n"},
	} {
		code, out, errout := run(c.args...)
		if code != 2 || out != "" || errout != c.want {
			t.Errorf("%v = %d, %q, %q", c.args, code, out, errout)
		}
	}
	// An unknown option names the command's help.
	code, _, errout := run("status", "--bogus")
	if code != 2 || !strings.Contains(errout, "run yggtail status --help") {
		t.Errorf("unknown option = %d, %q", code, errout)
	}
}

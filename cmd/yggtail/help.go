package main

import (
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
)

// command is one entry of the command table: the words that name it, its
// positional arguments and a one-line summary for the help text.
type command struct {
	name, args, summary string
}

// commands lists every command in the order of the help text. The options
// of each come from commandFlags, so the help cannot drift from the parser.
var commands = []command{
	{"join", "<invite | ->", "Join a network with an invite file, or one read from stdin"},
	{"status", "", "Show the state of the running node"},
	{"peers", "", "List the links of the running node"},
	{"nodes", "", "List the members of the network and whether they are online"},
	{"connect", "<uri>", "Add or remove a bootstrap hint on the running node"},
	{"acl show", "", "Print the nftables table the node generated from the manifest"},
	{"acl check", "<from> <to> <port>", "Check whether the ACL allows a connection"},
	{"config default", "", "Print the commented config template"},
	{"config check", "", "Validate a config file and print the effective values"},
	{"dns restore", "", "Put back /etc/resolv.conf after the node stopped"},
	{"trust reset", "", "Replace the trusted root keys of a stopped node"},
	{"keygen", "", "Generate a node key or a root key"},
	{"run", "", "Run the node daemon (the init system starts it)"},
	{"net init", "", "Create a network and its root key in the admin directory"},
	{"net add-node", "", "Add a node to network.hjson and sign"},
	{"net remove-node", "", "Remove a node from network.hjson and sign"},
	{"net invite", "", "Write an invite file for a node"},
	{"net sign", "", "Sign network.hjson into network.signed"},
	{"net verify", "[file]", "Verify a signed manifest against its own root keys"},
	{"net publish", "[file]", "Push the signed manifest to the members"},
	{"net root add", "<root ID>", "Add a root key to network.hjson (not signed)"},
	{"net root remove", "<root ID | fingerprint>", "Remove a root key from network.hjson (not signed)"},
	{"version", "", "Print the version of this binary"},
	{"help", "[command]", "Show the commands, or the help of one command or group"},
}

// groups describes the first words shared by several commands.
var groups = map[string]string{
	"acl":      "The ACL of the running node.",
	"config":   "The node configuration, /etc/yggtail/<id>/config.hjson.",
	"dns":      "DNS settings of the machine.",
	"trust":    "The trusted root keys of a node.",
	"net":      "Network administration on the admin machine, in the admin working directory (--dir).",
	"net root": "The root keys in network.hjson. Neither command signs: sign with the key you choose (root rotation).",
}

func findCommand(name string) (command, bool) {
	for _, c := range commands {
		if c.name == name {
			return c, true
		}
	}
	return command{}, false
}

func isHelp(a string) bool { return a == "-h" || a == "--help" || a == "-help" || a == "help" }

// printCommands writes the table of commands under prefix ("" for all).
func printCommands(w io.Writer, prefix string) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, c := range commands {
		if prefix == "" || strings.HasPrefix(c.name, prefix+" ") {
			usage := c.name
			if c.args != "" {
				usage += " " + c.args
			}
			fmt.Fprintf(tw, "  %s\t%s\n", usage, c.summary)
		}
	}
	tw.Flush()
}

func printHelp(w io.Writer) {
	fmt.Fprintln(w, "Usage: yggtail <command> [options]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	printCommands(w, "")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Run yggtail <command> --help for the options of a command. The guide is docs/usage.md.")
}

func printGroupHelp(w io.Writer, group string) {
	fmt.Fprintf(w, "Usage: yggtail %s <command> [options]\n\n%s\n\nCommands:\n", group, groups[group])
	printCommands(w, group)
	fmt.Fprintf(w, "\nRun yggtail %s <command> --help for the options of a command.\n", group)
}

// printCommandHelp shows the usage line, the summary and the options of one
// command, with options spelled --flag as in the guide.
func printCommandHelp(w io.Writer, c command) {
	usage := "yggtail " + c.name
	if c.args != "" {
		usage += " " + c.args
	}
	var o options
	f := commandFlags(c.name, &o)
	n := 0
	f.VisitAll(func(*flag.Flag) { n++ })
	if n > 0 {
		usage += " [options]"
	}
	fmt.Fprintf(w, "Usage: %s\n\n%s.\n", usage, c.summary)
	if n == 0 {
		return
	}
	fmt.Fprintln(w, "\nOptions:")
	f.VisitAll(func(fl *flag.Flag) {
		kind, text := flag.UnquoteUsage(fl)
		line := "  --" + fl.Name
		if kind != "" {
			line += " " + kind
		}
		if _, isBool := fl.Value.(interface{ IsBoolFlag() bool }); !isBool && fl.DefValue != "" && fl.DefValue != "0" && fl.DefValue != "[]" {
			text += fmt.Sprintf(" (default %q)", fl.DefValue)
		}
		fmt.Fprintf(w, "%s\n      %s\n", line, text)
	})
}

// helpFor answers "help <words>" and "<group> --help": the help of a command
// or of a group, or false.
func helpFor(w io.Writer, words []string) bool {
	name := strings.Join(words, " ")
	if c, ok := findCommand(name); ok {
		printCommandHelp(w, c)
		return true
	}
	if _, ok := groups[name]; ok {
		printGroupHelp(w, name)
		return true
	}
	return false
}

// unknownCommand reports words that name no command, with the nearest
// command when one is close.
func unknownCommand(w io.Writer, words []string) {
	name := strings.Join(words, " ")
	fmt.Fprintf(w, "Unknown command %q.", name)
	if s := suggest(words); s != "" {
		fmt.Fprintf(w, " Did you mean yggtail %s?", s)
	}
	help := "yggtail --help"
	for i := len(words) - 1; i > 0; i-- {
		if _, ok := groups[strings.Join(words[:i], " ")]; ok {
			help = "yggtail " + strings.Join(words[:i], " ") + " --help"
			break
		}
	}
	fmt.Fprintf(w, " Run %s for the commands.\n", help)
}

// suggest returns the command nearest to words by edit distance, comparing
// the whole name and, for a single word, the last word of a command
// ("invite" finds "net invite"), or "".
func suggest(words []string) string {
	best, bestD := "", 3
	for _, c := range commands {
		parts := strings.Fields(c.name)
		d := bestD
		if len(words) >= len(parts) {
			d = min(d, distance(strings.Join(words[:len(parts)], " "), c.name))
		}
		if len(words) == 1 && len(parts) > 1 {
			d = min(d, distance(words[0], parts[len(parts)-1]))
		}
		if d < bestD {
			best, bestD = c.name, d
		}
	}
	return best
}

// distance is the Levenshtein distance of two short strings.
func distance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

// leadingWords returns the arguments before the first option.
func leadingWords(args []string) []string {
	i := slices.IndexFunc(args, func(a string) bool { return strings.HasPrefix(a, "-") })
	if i < 0 {
		return args
	}
	return args[:i]
}

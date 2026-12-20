package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/dns"
)

type cli struct {
	stdin                            io.Reader
	stdout, stderr                   io.Writer
	state, config, run, init, resolv string
	prompt                           func(label string) ([]byte, error) // reads a passphrase from the terminal
}

func systemCLI(out, errout io.Writer) cli {
	return cli{os.Stdin, out, errout, "/var/lib/yggtail", "/etc/yggtail", "/run", "/etc/init.d", dns.ResolvConf, promptPassphrase}
}

type cliError struct {
	code int
	err  error
	// shown marks an error the command already reported in its output
	// (net publish --json puts it into the summary object).
	shown bool
}

func (e cliError) Unwrap() error { return e.err }
func (e cliError) Error() string { return e.err.Error() }
func usage(s string) error       { return cliError{code: 2, err: errors.New(s)} }
func negative(err error) error   { return cliError{code: 1, err: err} }

type options struct {
	dir, id, domain, out, key, name, tags, file, passFile string
	roots, hints, addresses, to                           []string
	json, wait, forget, generate, force, local, root      bool
	args                                                  []string
	require                                               int
}

// commandFlags defines the options of a command on o; the parser and the
// help text both use it.
func commandFlags(command string, o *options) *flag.FlagSet {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.Usage = func() {}
	if command == "help" {
		return f
	}
	if strings.HasPrefix(command, "net ") {
		f.StringVar(&o.dir, "dir", ".", "admin working `directory`")
	}
	// The daemon logs as text; --json there would be accepted and ignored.
	if command != "run" {
		f.BoolVar(&o.json, "json", false, "print JSON, errors included")
	}
	switch command {
	case "run", "status", "peers", "nodes", "connect", "acl show", "acl check", "dns restore", "trust reset", "net init", "net publish", "config check":
		f.StringVar(&o.id, "id", "", "network ID")
	}
	if command == "join" || command == "net invite" {
		f.StringVar(&o.passFile, "passphrase-file", "", "invite passphrase `file`")
	}
	if command == "net add-node" {
		f.BoolVar(&o.generate, "generate-key", false, "generate the node key into keys/<name>.key")
	}
	if command == "net invite" || command == "net publish" {
		f.BoolVar(&o.force, "force", false, "use network.signed although network.hjson has unsigned edits")
	}
	if command == "run" || command == "net invite" {
		f.Func("bootstrap", "bootstrap `URI`, repeatable", func(s string) error { o.hints = append(o.hints, s); return nil })
	}
	switch command {
	case "net init":
		f.StringVar(&o.domain, "base-domain", "", "network DNS domain")
	case "keygen":
		f.StringVar(&o.out, "out", "node.key", "private key `file` (default root.key with --for-root)")
		f.BoolVar(&o.root, "for-root", false, "generate an ML-DSA-65 root key instead of a node key")
	case "net invite":
		f.StringVar(&o.out, "out", "", "invite `file` (default <name>.invite in --dir)")
	case "net sign", "net add-node", "net remove-node":
		f.Func("root-key-file", "root key `file` to sign with, repeatable (default root.key)", func(s string) error { o.roots = append(o.roots, s); return nil })
	}
	switch command {
	case "net add-node", "net remove-node", "net invite":
		f.StringVar(&o.name, "name", "", "node name")
		if command == "net add-node" {
			f.Func("address", "where the node can be dialed: `host`, host:port or a quic:// or tls:// URI, repeatable", func(s string) error { o.addresses = append(o.addresses, s); return nil })
			f.StringVar(&o.key, "key", "", "node ID")
			f.StringVar(&o.tags, "tags", "", "comma-separated tags")
		}
	case "join":
		f.StringVar(&o.key, "key-file", "", "node key `file`, when the invite carries no key")
	case "trust reset":
		f.StringVar(&o.file, "manifest-file", "", "signed manifest `file` to take the roots, manifest and floor from")
		f.Func("root", "full trusted root `ID`, repeatable", func(s string) error { o.roots = append(o.roots, s); return nil })
	case "net publish":
		f.BoolVar(&o.local, "local", false, "publish through the node running on this machine")
		f.BoolVar(&o.wait, "wait", false, "with --local, wait for propagation")
		f.Func("to", "member `URI` with ?key= to push to instead of admin.hjson, repeatable", func(s string) error { o.to = append(o.to, s); return nil })
		f.IntVar(&o.require, "require", 0, "succeed when this many destinations accepted (default: all)")
	case "connect":
		f.BoolVar(&o.forget, "forget", false, "remove the bootstrap hint")
	case "config check":
		f.StringVar(&o.file, "file", "", "config `file`")
	}
	return f
}

func parseOptions(command string, args []string) (options, error) {
	var o options
	f := commandFlags(command, &o)
	// Allow options on either side of a positional argument.
	var flags []string
	for len(args) > 0 {
		a := args[0]
		args = args[1:]
		if a == "--" {
			o.args = append(o.args, args...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			o.args = append(o.args, a)
			continue
		}
		flags = append(flags, a)
		name, _, explicit := strings.Cut(strings.TrimLeft(a, "-"), "=")
		item := f.Lookup(name)
		if item != nil && !explicit {
			if b, ok := item.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
				continue
			}
			if len(args) > 0 {
				flags = append(flags, args[0])
				args = args[1:]
			}
		}
	}
	if err := f.Parse(flags); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return o, err
		}
		return o, cliError{code: 2, err: fmt.Errorf("%w; run yggtail %s --help for the options", err, command)}
	}
	if command == "keygen" && o.root {
		outSpecified := false
		f.Visit(func(flag *flag.Flag) {
			if flag.Name == "out" {
				outSpecified = true
			}
		})
		if !outSpecified {
			o.out = "root.key"
		}
	}
	if o.id != "" && !validID(o.id) {
		return o, usage("invalid network ID")
	}
	if command == "net publish" && o.local && len(o.to) > 0 {
		return o, usage("--to pushes from this machine and cannot be combined with --local")
	}
	if command == "net publish" && o.local && o.require != 0 {
		return o, usage("--require counts pushes from this machine and cannot be combined with --local")
	}
	if command == "net publish" && o.require < 0 {
		return o, usage("--require must be positive")
	}
	if command == "net publish" && !o.local && (o.wait || o.id != "") {
		return o, usage("--wait and --id need --local")
	}
	min, max := 0, 0
	switch command {
	case "net publish", "net verify":
		max = 1
	case "join":
		min, max = 1, 1
	case "acl check":
		min, max = 3, 3
	case "net root add", "net root remove", "connect":
		min, max = 1, 1
	}
	if len(o.args) < min || len(o.args) > max {
		return o, usage("unexpected number of positional arguments")
	}
	return o, nil
}

func (c cli) command(cmd string, args []string) int {
	o, err := parseOptions(cmd, args)
	if err == nil {
		switch cmd {
		case "keygen":
			err = c.keygen(o)
		case "join":
			err = c.join(o)
		case "trust reset":
			err = c.reset(o)
		case "dns restore":
			err = c.restoreDNS(o)
		case "run":
			err = c.runNode(o)
		case "net publish":
			if o.local {
				err = c.online(cmd, o)
			} else {
				err = c.publish(o)
			}
		case "status", "peers", "nodes", "connect", "acl show", "acl check":
			err = c.online(cmd, o)
		case "config default", "config check":
			err = c.configCommand(cmd, o)
		default:
			err = c.offline(cmd, o)
		}
	}
	if err == nil {
		return 0
	}
	if errors.Is(err, flag.ErrHelp) {
		help, _ := findCommand(cmd)
		printCommandHelp(c.stdout, help)
		return 0
	}
	if errors.Is(err, errDenied) {
		return 1
	}
	code := 3
	var ce cliError
	if errors.As(err, &ce) {
		code = ce.code
	}
	switch {
	case ce.shown:
	case o.json || (cmd != "run" && wantsJSON(args)):
		// Scripts read one JSON value from stdout, also on failure.
		_ = json.NewEncoder(c.stdout).Encode(map[string]any{"error": err.Error(), "code": code})
	default:
		fmt.Fprintln(c.stderr, err)
	}
	return code
}

// wantsJSON finds --json in arguments that did not parse.
func wantsJSON(args []string) bool {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--json" || a == "-json" || a == "--json=true" || a == "-json=true" {
			return true
		}
	}
	return false
}

func (c cli) print(o options, text string, data any) error {
	if o.json {
		return json.NewEncoder(c.stdout).Encode(data)
	}
	_, err := fmt.Fprintln(c.stdout, text)
	return err
}

func (c cli) instance(o options) (string, error) {
	if o.id != "" {
		return o.id, nil
	}
	return instanceID(c.state, filepath.Join(c.run, "yggtail"))
}

func readOptional(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

func (c cli) configFile(id string) string { return filepath.Join(c.config, id, "config.hjson") }

// restoreDNS puts back /etc/resolv.conf after the node stopped, also after
// a crash; init scripts call it after every stop.
func (c cli) restoreDNS(o options) error {
	id, err := c.instance(o)
	if err != nil {
		return err
	}
	err = dns.Restore(c.resolv, dns.OriginalPath(filepath.Join(c.state, id)), id)
	if errors.Is(err, dns.ErrNotOwned) {
		return c.print(o, c.resolv+" does not carry the marker of network "+id+"; nothing to restore", map[string]any{"id": id, "restored": false})
	}
	if err != nil {
		return err
	}
	return c.print(o, "Restored "+c.resolv, map[string]any{"id": id, "restored": true})
}

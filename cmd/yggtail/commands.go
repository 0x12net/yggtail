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
}

func (e cliError) Unwrap() error { return e.err }
func (e cliError) Error() string { return e.err.Error() }
func usage(s string) error       { return cliError{2, errors.New(s)} }
func negative(err error) error   { return cliError{1, err} }

type options struct {
	dir, id, domain, out, key, name, tags, file, passFile string
	roots, hints, addresses, to                           []string
	json, wait, forget, generate, force, local, root      bool
	args                                                  []string
	require                                               int
}

func parseOptions(command string, args []string, w io.Writer) (options, error) {
	var o options
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(w)
	if strings.HasPrefix(command, "net ") {
		f.StringVar(&o.dir, "dir", ".", "admin working directory")
	}
	f.BoolVar(&o.json, "json", false, "print JSON")
	switch command {
	case "run", "status", "peers", "nodes", "connect", "acl show", "acl check", "dns restore", "trust reset", "net init", "net publish":
		f.StringVar(&o.id, "id", "", "network ID")
	}
	if command == "join" || command == "net invite" {
		f.StringVar(&o.passFile, "passphrase-file", "", "invite passphrase file")
	}
	if command == "net add-node" {
		f.BoolVar(&o.generate, "generate-key", false, "generate the node key into keys/<name>.key")
	}
	if command == "net invite" || command == "net publish" {
		f.BoolVar(&o.force, "force", false, "use network.signed although network.hjson has unsigned edits")
	}
	if command == "run" || command == "net invite" {
		f.Func("bootstrap", "bootstrap URI", func(s string) error { o.hints = append(o.hints, s); return nil })
	}
	switch command {
	case "net init":
		f.StringVar(&o.domain, "base-domain", "", "network DNS domain")
	case "keygen":
		f.StringVar(&o.out, "out", "node.key", "private key file (default root.key with --root)")
		f.BoolVar(&o.root, "root", false, "generate an ML-DSA-65 root identity (default root.key)")
	case "net invite":
		f.StringVar(&o.out, "out", "", "invite file (default <name>.invite)")
	case "net sign", "net add-node", "net remove-node":
		f.Func("root-key", "root key file", func(s string) error { o.roots = append(o.roots, s); return nil })
	}
	switch command {
	case "net add-node", "net remove-node", "net invite":
		f.StringVar(&o.name, "name", "", "node name")
		if command == "net add-node" {
			f.Func("address", "where the node can be dialed: host, host:port or a quic:// or tls:// URI", func(s string) error { o.addresses = append(o.addresses, s); return nil })
			f.StringVar(&o.key, "key", "", "node ID")
			f.StringVar(&o.tags, "tags", "", "comma-separated tags")
		}
	case "join":
		f.StringVar(&o.key, "key", "", "existing private key file")
	case "trust reset":
		f.StringVar(&o.file, "manifest", "", "local signed manifest")
		f.Func("root", "full trusted root ID", func(s string) error { o.roots = append(o.roots, s); return nil })
	case "net publish":
		f.BoolVar(&o.local, "local", false, "publish through the node running on this machine")
		f.BoolVar(&o.wait, "wait", false, "with --local, wait for propagation")
		f.Func("to", "member URI with ?key= to push to, instead of admin.hjson", func(s string) error { o.to = append(o.to, s); return nil })
		f.IntVar(&o.require, "require", 0, "succeed when this many destinations accepted (default: all)")
	case "connect":
		f.BoolVar(&o.forget, "forget", false, "remove the bootstrap hint")
	}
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
		return o, cliError{2, err}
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
	o, err := parseOptions(cmd, args, c.stderr)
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
		default:
			err = c.offline(cmd, o)
		}
	}
	if err == nil {
		return 0
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if errors.Is(err, errDenied) {
		return 1
	}
	fmt.Fprintln(c.stderr, err)
	var ce cliError
	if errors.As(err, &ce) {
		return ce.code
	}
	return 3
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
	return instanceID(c.state)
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

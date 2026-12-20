package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/hjson/hjson-go/v4"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

func main() { os.Exit(execute(os.Args[1:], os.Stdout, os.Stderr)) }

func execute(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printHelp(stderr)
		return 2
	}
	if isHelp(args[0]) {
		if len(args) == 1 {
			printHelp(stdout)
			return 0
		}
		if helpFor(stdout, args[1:]) {
			return 0
		}
		unknownCommand(stderr, args[1:])
		return 2
	}
	if args[0] == "version" || args[0] == "--version" {
		return printVersion(args[1:], stdout, stderr)
	}
	for _, c := range commands {
		words := strings.Fields(c.name)
		if c.name == "help" || c.name == "version" || len(args) < len(words) || !slices.Equal(args[:len(words)], words) {
			continue
		}
		return systemCLI(stdout, stderr).command(c.name, args[len(words):])
	}
	// A group alone prints its commands; with --help, as an answer.
	words := leadingWords(args)
	if _, ok := groups[strings.Join(words, " ")]; ok {
		rest := args[len(words):]
		switch {
		case len(rest) == 0:
			printGroupHelp(stderr, strings.Join(words, " "))
			return 2
		case len(rest) == 1 && isHelp(rest[0]):
			printGroupHelp(stdout, strings.Join(words, " "))
			return 0
		}
	}
	if len(words) == 0 {
		words = args[:1]
	}
	unknownCommand(stderr, words)
	return 2
}

func validID(id string) bool { return manifest.ValidID(id) }

// instanceID picks the only network joined on this machine: the only
// directory under state with a valid network ID. Members of the yggtail
// group cannot read state (0700, it holds the node keys) but can list
// sockets (/run/yggtail, 0750 root:yggtail), so on EACCES the running
// nodes stand in for the joined networks.
func instanceID(state, sockets string) (string, error) {
	entries, err := os.ReadDir(state)
	if errors.Is(err, fs.ErrPermission) {
		return socketInstance(state, sockets)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	var ids []string
	for _, e := range entries {
		if e.IsDir() && validID(e.Name()) {
			ids = append(ids, e.Name())
		}
	}
	switch len(ids) {
	case 0:
		return "", fmt.Errorf("no network is joined on this machine (nothing in %s): join one with yggtail join <invite>", state)
	case 1:
		return ids[0], nil
	}
	return "", fmt.Errorf("several networks are joined on this machine (%s): choose one with --id", strings.Join(ids, ", "))
}

func socketInstance(state, sockets string) (string, error) {
	entries, err := os.ReadDir(sockets)
	if errors.Is(err, fs.ErrPermission) {
		return "", fmt.Errorf("%s and %s are not readable: run as root, or as a member of the yggtail group", state, sockets)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	var ids []string
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".sock")
		if ok && e.Type()&fs.ModeSocket != 0 && validID(id) {
			ids = append(ids, id)
		}
	}
	switch len(ids) {
	case 0:
		return "", fmt.Errorf("no node is running (no admin socket in %s), and only root can read %s: start the node, or pass --id", sockets, state)
	case 1:
		return ids[0], nil
	}
	return "", fmt.Errorf("several nodes are running (%s): choose one with --id", strings.Join(ids, ", "))
}

// configCommand answers "config default" and "config check".
func (c cli) configCommand(command string, o options) error {
	if o.id != "" && o.file != "" {
		return usage("--id and --file cannot be combined")
	}
	cfg := config.Default()
	if command == "config check" {
		// An explicit --file must exist; the instance's own path may be
		// absent, and then the node runs on the defaults.
		file, found := o.file, true
		var err error
		if file == "" {
			var id string
			if id, err = c.instance(o); err != nil {
				return cliError{code: 2, err: err}
			}
			file = c.configFile(id)
			cfg, found, err = config.LoadOptional(file)
		} else {
			cfg, err = config.Load(file)
		}
		if err != nil {
			var pathErr *os.PathError
			if errors.As(err, &pathErr) {
				return err
			}
			return negative(err)
		}
		if !found {
			fmt.Fprintf(c.stderr, "No config file %s; the node runs on the defaults\n", file)
		}
		for _, w := range cfg.Warnings() {
			fmt.Fprintln(c.stderr, "Warning:", w)
		}
	}
	var err error
	switch {
	case o.json:
		enc := json.NewEncoder(c.stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(cfg)
	case command == "config default":
		_, err = io.WriteString(c.stdout, config.Template)
	default:
		var data []byte
		data, err = hjson.Marshal(cfg)
		if err == nil {
			_, err = fmt.Fprintln(c.stdout, string(data))
		}
	}
	return err
}

// Command yggtail manages a private mesh network.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hjson/hjson-go/v4"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
)

var commands = []string{
	"run", "join", "keygen", "config default", "config check", "status", "peers",
	"nodes", "connect", "acl show", "acl check", "trust reset", "net init",
	"net sign", "net verify", "net publish", "net add-node", "net remove-node",
	"net invite", "net root add", "net root remove",
}

func main() { os.Exit(execute(os.Args[1:], os.Stdout, os.Stderr)) }

func execute(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stdout, "Usage: yggtail <command> [options]\nCommands:\n  "+strings.Join(commands, "\n  "))
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	for _, command := range commands {
		words := strings.Fields(command)
		if len(args) < len(words) || !slices.Equal(args[:len(words)], words) {
			continue
		}
		if words[0] == "config" {
			return configCommand(words[1], args[len(words):], stdout, stderr)
		}
		fmt.Fprintf(stderr, "%s is not implemented yet\n", command)
		return 3
	}
	fmt.Fprintln(stderr, "Unknown command. Run yggtail --help for usage.")
	return 2
}

func validID(id string) bool {
	b, err := hex.DecodeString(id)
	return err == nil && len(b) == 1 && b[0]%2 == 0 && strings.ToLower(id) == id
}

func instanceID(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var ids []string
	for _, e := range entries {
		if e.IsDir() && validID(e.Name()) {
			ids = append(ids, e.Name())
		}
	}
	if len(ids) != 1 {
		return "", errors.New("specify --id when there is not exactly one instance")
	}
	return ids[0], nil
}

func configCommand(command string, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("config "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	asJSON := flags.Bool("json", false, "print JSON")
	var file, id string
	if command == "check" {
		flags.StringVar(&file, "file", "", "config file")
		flags.StringVar(&id, "id", "", "network ID")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || (id != "" && (file != "" || !validID(id))) {
		flags.Usage()
		return 2
	}
	cfg := config.Default()
	var err error
	if command == "check" {
		if file == "" {
			if id == "" {
				id, err = instanceID("/var/lib/yggtail")
				if err != nil {
					fmt.Fprintln(stderr, err)
					return 2
				}
			}
			file = filepath.Join("/etc/yggtail", id, "config.hjson")
		}
		cfg, err = config.Load(file)
		if err != nil {
			fmt.Fprintln(stderr, err)
			var pathErr *os.PathError
			if errors.As(err, &pathErr) {
				return 3
			}
			return 1
		}
	}
	switch {
	case *asJSON:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(cfg)
	case command == "default":
		_, err = io.WriteString(stdout, config.Template)
	default:
		var data []byte
		data, err = hjson.Marshal(cfg)
		if err == nil {
			_, err = fmt.Fprintln(stdout, string(data))
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 3
	}
	return 0
}

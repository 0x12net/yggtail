package main

import (
	"encoding/json"
	"fmt"
	"io"
	"runtime/debug"

	"github.com/yggdrasil-network/yggdrasil-go/src/version"
)

// buildVersion is the version stamped into the binary by -ldflags -X
// (contrib/semver/version.sh --bare through build, deb, apk and Docker). A
// plain go build has none and reports "unknown", with the commit when Go
// recorded it.
func buildVersion() string {
	v := version.BuildVersion()
	if v != "unknown" {
		return v
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				return v + " (commit " + s.Value[:12] + ")"
			}
		}
	}
	return v
}

// printVersion answers "yggtail version" and "yggtail --version".
func printVersion(args []string, stdout, stderr io.Writer) int {
	asJSON := false
	for _, a := range args {
		switch a {
		case "--json", "-json":
			asJSON = true
		case "-h", "--help", "-help":
			c, _ := findCommand("version")
			printCommandHelp(stdout, c)
			return 0
		default:
			fmt.Fprintf(stderr, "version: unexpected argument %q\n", a)
			return 2
		}
	}
	if asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]string{"version": buildVersion()})
		return 0
	}
	fmt.Fprintln(stdout, "yggtail "+buildVersion())
	return 0
}

// withVersion adds the running node's version, from the upstream getSelf
// request, to a getStatus answer; the CLI's own build may differ from it
// after an upgrade until the node restarts. A node that does not answer
// getSelf leaves the status as it is.
func withVersion(status json.RawMessage, sock string) json.RawMessage {
	self, err := adminCall(sock, "getSelf", map[string]any{})
	if err != nil {
		return status
	}
	var info struct {
		BuildVersion string `json:"build_version"`
	}
	if json.Unmarshal(self, &info) != nil || info.BuildVersion == "" {
		return status
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(status, &fields) != nil || fields == nil {
		return status
	}
	fields["version"], _ = json.Marshal(info.BuildVersion)
	out, err := json.Marshal(fields)
	if err != nil {
		return status
	}
	return out
}

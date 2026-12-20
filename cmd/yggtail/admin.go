package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/admin"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/acl"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/invite"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

func adminCall(path, method string, args any) (json.RawMessage, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, err
	}
	if err = json.NewEncoder(conn).Encode(admin.AdminSocketRequest{Name: method, Arguments: raw}); err != nil {
		return nil, err
	}
	var resp admin.AdminSocketResponse
	if err = json.NewDecoder(io.LimitReader(conn, 4<<20)).Decode(&resp); err != nil {
		return nil, err
	}
	if resp.Status != "success" {
		return nil, fmt.Errorf("%s: %s", method, resp.Error)
	}
	return resp.Response, nil
}

func (c cli) online(cmd string, o options) error {
	id, err := c.instance(o)
	if err != nil {
		return err
	}
	cfg, _, err := config.LoadOptional(c.configFile(id))
	if err != nil {
		return err
	}
	sock := filepath.Join(c.run, "yggtail", id+".sock")
	if cfg.Admin != "" {
		// Parse has validated it.
		sock, _ = config.AdminPath(cfg.Admin)
	}
	args := map[string]any{}
	method := map[string]string{"status": "getStatus", "peers": "getLinks", "nodes": "getNodes", "connect": "connect", "acl show": "aclShow", "acl check": "getManifest", "net publish": "publishManifest"}[cmd]
	var serial uint64
	switch cmd {
	case "connect":
		if err := invite.ValidateURI(o.args[0]); err != nil {
			return err
		}
		args["uri"], args["forget"] = o.args[0], o.forget
	case "net publish":
		// An explicit file other than ./network.signed is not tied to network.hjson.
		path := signedPath(o)
		own, _ := filepath.Abs(filepath.Join(o.dir, "network.signed"))
		given, _ := filepath.Abs(path)
		m, raw, err := checkSigned(o, path, own == given)
		if err != nil {
			return err
		}
		if m.Network.ID != id {
			return errors.New("manifest belongs to a different instance")
		}
		serial = m.Network.Serial
		args["envelope"] = json.RawMessage(raw)
	}
	raw, err := adminCall(sock, method, args)
	if err != nil {
		return c.adminError(id, sock, err)
	}
	switch cmd {
	case "status":
		raw = withVersion(raw, sock)
	case "acl check":
		return c.checkACL(o, raw)
	case "acl show":
		var script string
		if err := json.Unmarshal(raw, &script); err != nil {
			return err
		}
		return c.print(o, strings.TrimSuffix(script, "\n"), script)
	case "connect":
		var result struct {
			OK    bool
			Error string
		}
		if err = json.Unmarshal(raw, &result); err != nil {
			return err
		}
		if !result.OK {
			return errors.New("connect: " + result.Error)
		}
	case "net publish":
		var result struct {
			Accepted bool
			Reason   string
		}
		if err = json.Unmarshal(raw, &result); err != nil {
			return err
		}
		if !result.Accepted {
			return negative(errors.New("manifest rejected: " + result.Reason))
		}
		if o.wait {
			if err = c.waitForManifest(sock, serial); err != nil {
				return err
			}
		}
	}
	if o.json {
		_, err = fmt.Fprintln(c.stdout, string(raw))
		return err
	}
	var data any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err = dec.Decode(&data); err != nil {
		return err
	}
	if status, ok := data.(map[string]any); ok && cmd == "status" {
		if m, ok := status["missed_rotation"].(map[string]any); ok {
			fmt.Fprintf(c.stderr, "Warning: a newer manifest (serial %v) signed by an unknown key was seen from %v; if a root rotation happened, run yggtail trust reset\n", m["serial"], m["from"])
		}
	}
	v := views[cmd]
	if v.prepare != nil {
		v.prepare(data)
	}
	return display(c.stdout, data, v.shape)
}

// adminError names the next step when the admin socket cannot be reached.
func (c cli) adminError(id, sock string, err error) error {
	switch {
	case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("the node of network %s is not running (no admin socket at %s); start it with: %s", id, sock, strings.Join(c.startCommands(id), "; "))
	case errors.Is(err, syscall.EACCES):
		return fmt.Errorf("permission denied on %s: run as root, or as a member of the yggtail group", sock)
	}
	return err
}

// publishWait bounds "net publish --local --wait"; a variable for tests.
var publishWait = 60 * time.Second

func (c cli) waitForManifest(sock string, serial uint64) error {
	deadline := time.Now().Add(publishWait)
	for time.Now().Before(deadline) {
		raw, err := adminCall(sock, "getManifestPropagation", map[string]any{})
		if err != nil {
			return err
		}
		var peers []struct {
			Public bool
			Serial uint64
		}
		if err = json.Unmarshal(raw, &peers); err != nil {
			return err
		}
		for _, p := range peers {
			if p.Public && p.Serial >= serial {
				return nil
			}
		}
		time.Sleep(min(time.Until(deadline), 2*time.Second))
	}
	return cliError{code: exitWaitTimeout, err: fmt.Errorf("the node accepted the manifest, but no public neighbor confirmed it within %v", publishWait)}
}

var errDenied = errors.New("access denied")

func (c cli) checkACL(o options, raw json.RawMessage) error {
	// The admin socket encodes its answers indented; the envelope parser
	// takes only the signer's compact form (spec 5.2).
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return err
	}
	m, _, err := manifest.Decode(compact.Bytes())
	if err != nil {
		return err
	}
	policy, err := acl.Compile(m)
	if err != nil {
		return err
	}
	index, allow, err := policy.Check(o.args[0], o.args[1], o.args[2])
	if err != nil {
		return usage(err.Error())
	}
	text := "deny"
	result := map[string]any{"allow": allow}
	if allow {
		text = fmt.Sprintf("allow (acl[%d])", index)
		result["rule"] = index
	}
	if err := c.print(o, text, result); err != nil {
		return err
	}
	if !allow {
		return errDenied
	}
	return nil
}

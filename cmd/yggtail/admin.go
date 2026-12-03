package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/admin"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/invite"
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
	cfg, err := config.Load(c.configFile(id))
	if err != nil {
		return err
	}
	sock := filepath.Join(c.run, "yggtail", id+".sock")
	if cfg.Admin != "" {
		u, err := url.Parse(cfg.Admin)
		if err != nil {
			return err
		}
		sock = u.Path
	}
	args := map[string]any{}
	method := map[string]string{"status": "getStatus", "peers": "getLinks", "nodes": "getNodes", "connect": "connect", "net publish": "publishManifest"}[cmd]
	var serial uint64
	switch cmd {
	case "connect":
		if err := invite.ValidateURI(o.args[0]); err != nil {
			return err
		}
		args["uri"], args["forget"] = o.args[0], o.forget
	case "net publish":
		raw, err := os.ReadFile(signedPath(o))
		if err != nil {
			return err
		}
		m, _, err := manifest.Decode(raw)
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
		return err
	}
	switch cmd {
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
	return display(c.stdout, data, "")
}

func (c cli) waitForManifest(sock string, serial uint64) error {
	deadline := time.Now().Add(60 * time.Second)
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
	fmt.Fprintln(c.stderr, "Warning: propagation to a public neighbor has not been confirmed within 60 seconds")
	return nil
}

// display renders structured admin results without losing newly introduced fields.
func display(w io.Writer, v any, indent string) error {
	switch val := v.(type) {
	case map[string]any:
		var fields []string
		for k := range val {
			fields = append(fields, k)
		}
		sort.Strings(fields)
		for _, k := range fields {
			label := strings.ReplaceAll(k, "_", " ")
			if obj, ok := val[k].(map[string]any); ok {
				if _, err := fmt.Fprintln(w, indent+label); err != nil {
					return err
				}
				if err := display(w, obj, indent+"  "); err != nil {
					return err
				}
				continue
			}
			if _, err := fmt.Fprintf(w, "%s%s: %v\n", indent, label, val[k]); err != nil {
				return err
			}
		}
	case []any:
		if len(val) == 0 {
			_, err := fmt.Fprintln(w, "(none)")
			return err
		}
		for i, item := range val {
			if i > 0 {
				if _, err := fmt.Fprintln(w); err != nil {
					return err
				}
			}
			if err := display(w, item, indent); err != nil {
				return err
			}
		}
	default:
		_, err := fmt.Fprintln(w, v)
		return err
	}
	return nil
}

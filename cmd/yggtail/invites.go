package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/hjson/hjson-go/v4"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/endpoints"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/invite"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/statefile"
)

func nodeKeyPath(dir, name string) string { return filepath.Join(dir, "keys", name+".key") }

// generateNodeKey stores a new node key in keys/<name>.key without replacing
// an existing file and returns the path and node ID.
func generateNodeKey(dir, name string) (string, string, error) {
	if name == "" || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		return "", "", fmt.Errorf("invalid node name %q", name)
	}
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0700); err != nil {
		return "", "", err
	}
	priv, err := keys.GenerateMLDSA65()
	if err != nil {
		return "", "", err
	}
	pem, err := keys.MarshalMLDSA65(priv)
	if err != nil {
		return "", "", err
	}
	defer clear(pem)
	path := nodeKeyPath(dir, name)
	if err = createFile(path, pem, 0600); err != nil {
		return "", "", err
	}
	return path, priv.IDHex(), nil
}

type adminSettings struct {
	Bootstrap []string `json:"bootstrap"`
}

func parseAdmin(raw []byte) (adminSettings, error) {
	var a adminSettings
	opts := hjson.DefaultDecoderOptions()
	opts.DisallowUnknownFields = true
	opts.DisallowDuplicateKeys = true
	if err := hjson.UnmarshalWithOptions(raw, &a, opts); err != nil {
		return a, fmt.Errorf("admin.hjson: %w", err)
	}
	return a, nil
}

// readAdmin reads admin.hjson; a missing file is an empty list.
func readAdmin(dir string) (adminSettings, error) {
	raw, err := readOptional(filepath.Join(dir, "admin.hjson"))
	if err != nil || raw == nil {
		return adminSettings{}, err
	}
	return parseAdmin(raw)
}

// loadAdminDoc loads admin.hjson with its comments for editing, or the
// template if the file does not exist.
func loadAdminDoc(dir string) (*hjson.Node, error) {
	raw, err := readOptional(filepath.Join(dir, "admin.hjson"))
	if err != nil {
		return nil, err
	}
	if raw == nil {
		raw = []byte(config.AdminTemplate)
	}
	if _, err = parseAdmin(raw); err != nil {
		return nil, err
	}
	var doc hjson.Node
	if err = hjson.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc.NK("bootstrap") == nil {
		if _, _, err = doc.SetKey("bootstrap", []any{}); err != nil {
			return nil, err
		}
	}
	return &doc, nil
}

// editBootstrap drops the entries pinned to key drop and appends the missing
// URIs of add. It reports whether the list changed.
func editBootstrap(doc *hjson.Node, add []string, drop string) bool {
	list := doc.NK("bootstrap")
	changed := false
	var have []string
	for j := list.Len() - 1; j >= 0; j-- {
		s, _ := list.NI(j).Value.(string)
		if drop != "" && invite.PinnedKey(s) == drop {
			if _, _, err := list.DeleteIndex(j); err == nil {
				changed = true
			}
			continue
		}
		have = append(have, s)
	}
	for _, u := range add {
		if !slices.Contains(have, u) && list.Append(u) == nil {
			have = append(have, u)
			changed = true
		}
	}
	return changed
}

// expandAddress expands an --address value like advertise in the config:
// a host means quic and tls on the default port of network id, host:port
// quic and tls on that port, a quic:// or tls:// URI itself.
func expandAddress(a, id string) ([]string, error) {
	uris := []string{a}
	if !strings.Contains(a, "://") {
		host, port, err := net.SplitHostPort(a)
		if err != nil {
			host, port = strings.TrimSuffix(strings.TrimPrefix(a, "["), "]"), strconv.Itoa(manifest.DefaultPort(id))
		}
		hp := net.JoinHostPort(host, port)
		uris = []string{"quic://" + hp, "tls://" + hp}
	}
	mesh, _ := manifest.NetworkPrefix(id)
	for _, u := range uris {
		p, err := url.Parse(u)
		if err != nil || !endpoints.Valid(u) {
			return nil, fmt.Errorf("invalid --address %q: expected a dialable host (not loopback, link-local or mesh) and a quic or tls URI with a port", a)
		}
		if ip, err := netip.ParseAddr(p.Hostname()); err == nil && mesh.Contains(ip.Unmap()) {
			return nil, fmt.Errorf("invalid --address %q: inside the network prefix %s", a, mesh)
		}
	}
	return uris, nil
}

// newPassphrase reads the passphrase for a new invite from --passphrase-file
// or twice from the terminal.
func (c cli) newPassphrase(o options) ([]byte, error) {
	var pass []byte
	var err error
	if o.passFile != "" {
		pass, err = c.passphraseFile(o.passFile)
	} else {
		pass, err = c.prompt("Invite passphrase: ")
	}
	if err != nil {
		return nil, err
	}
	if utf8.RuneCount(pass) < invite.MinPassphrase {
		clear(pass)
		return nil, fmt.Errorf("the passphrase must be at least %d characters", invite.MinPassphrase)
	}
	if o.passFile == "" {
		again, err := c.prompt("Repeat the passphrase: ")
		same := bytes.Equal(pass, again)
		clear(again)
		if err != nil || !same {
			clear(pass)
			return nil, errors.Join(err, errors.New("the passphrases do not match"))
		}
	}
	return pass, nil
}

// checkSigned verifies a signed manifest before net invite or net publish:
// signed by its own root keys, valid, and of the network in network.hjson.
// With source set and without --force, network.hjson must also have no
// unsigned edits. Without network.hjson in the directory there is nothing
// to compare with.
func checkSigned(o options, path string, source bool) (*manifest.Manifest, []byte, error) {
	m, raw, err := localManifest(path)
	if err != nil {
		return nil, nil, negative(fmt.Errorf("%s: %w", path, err))
	}
	src, err := readOptional(filepath.Join(o.dir, "network.hjson"))
	if err != nil || src == nil {
		return m, raw, err
	}
	var head struct {
		V       int `json:"v"`
		Network struct {
			ID string `json:"id"`
		} `json:"network"`
	}
	if err = hjson.Unmarshal(src, &head); err != nil {
		return nil, nil, fmt.Errorf("network.hjson: %w", err)
	}
	if head.V != manifest.Version {
		return nil, nil, negative(errors.New("unsupported network.hjson version"))
	}
	if head.Network.ID != m.Network.ID {
		return nil, nil, negative(fmt.Errorf("%s belongs to network %s, network.hjson to %s", path, m.Network.ID, head.Network.ID))
	}
	if !source || o.force {
		return m, raw, nil
	}
	unsigned := errors.New("network.hjson has changes that are not signed; run `yggtail net sign` (or --force to use the last signed manifest)")
	edited, _, err := manifest.ParseSource(src)
	if err != nil {
		return nil, nil, negative(fmt.Errorf("%w: %v", unsigned, err))
	}
	a, err := json.Marshal(edited)
	if err != nil {
		return nil, nil, err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(a, b) {
		return nil, nil, negative(unsigned)
	}
	return m, raw, nil
}

func (c cli) netInvite(o options) error {
	if o.name == "" {
		return usage("--name is required")
	}
	m, raw, err := checkSigned(o, filepath.Join(o.dir, "network.signed"), true)
	if err != nil {
		return err
	}
	name := strings.ToLower(o.name)
	pub, ok := invite.NodeKey(m, name)
	if !ok {
		return fmt.Errorf("node %q is not in network.signed; add it with yggtail net add-node or run yggtail net sign", name)
	}
	i := invite.Invite{V: invite.Version, ID: m.Network.ID, Name: name, RootKeys: m.RootKeys, Manifest: raw}
	hints := o.hints
	if len(hints) == 0 {
		a, err := readAdmin(o.dir)
		if err != nil {
			return err
		}
		hints = a.Bootstrap
	}
	// A node's own addresses are useless to it.
	for _, u := range hints {
		if invite.PinnedKey(u) != pub && !slices.Contains(i.Bootstrap, u) {
			i.Bootstrap = append(i.Bootstrap, u)
		}
	}
	if len(i.Bootstrap) > 8 {
		fmt.Fprintf(c.stderr, "Warning: the invite takes only the first 8 of %d bootstrap addresses\n", len(i.Bootstrap))
		i.Bootstrap = i.Bootstrap[:8]
	}
	priv, err := c.loadKey(nodeKeyPath(o.dir, name))
	switch {
	case err == nil:
		same := priv.IDHex() == pub
		seed := priv.Seed()
		i.Key = hex.EncodeToString(seed)
		clear(seed)
		if !same {
			return fmt.Errorf("keys/%s.key differs from the key of %s in network.signed", name, name)
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	pass, err := c.newPassphrase(o)
	if err != nil {
		return err
	}
	data, err := i.Seal(pass)
	clear(pass)
	if err != nil {
		return err
	}
	out := o.out
	if out == "" {
		out = filepath.Join(o.dir, name+".invite")
	}
	if err = statefile.Write(out, data, 0600); err != nil {
		return err
	}
	if len(i.Bootstrap) == 0 {
		fmt.Fprintln(c.stderr, "Warning: the invite has no bootstrap addresses; the node will find other members only via multicast in the LAN")
	}
	// The first node has no member to learn its key from: nothing to publish.
	if len(m.Nodes) > 1 && !strings.Contains(strings.Join(i.Bootstrap, " "), "?key=") {
		fmt.Fprintln(c.stderr, "No bootstrap address pins a member key: after the node joins, run yggtail net publish --to <member URI with ?key=>, or yggtail net publish --local on a member, so the network learns its key")
	}
	fmt.Fprintln(c.stderr, "Send the passphrase over a different channel than the invite file.")
	if i.Key == "" {
		fmt.Fprintf(c.stderr, "The invite has no node key: the node joins with yggtail join %s --key-file <its node.key>\n", filepath.Base(out))
	}
	return c.print(o, "Wrote "+out, map[string]any{"file": out, "name": name, "key": i.Key != ""})
}

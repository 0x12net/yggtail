package main

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/hjson/hjson-go/v4"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/statefile"
	"golang.org/x/sys/unix"
)

func (c cli) checkKeyPermissions(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&^0600 != 0 {
		fmt.Fprintf(c.stderr, "Warning: private key %s has permissions wider than 0600\n", path)
	}
	return nil
}

func (c cli) loadKey(path string) (*keys.MLDSA65Identity, error) {
	if err := c.checkKeyPermissions(path); err != nil {
		return nil, err
	}
	return keys.LoadMLDSA65(path)
}

// createFile installs a complete file without replacing an existing path.
func createFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	stage, err := os.MkdirTemp(dir, ".create-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	tmp := filepath.Join(stage, "file")
	if err := statefile.Write(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Link(tmp, path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func (c cli) keygen(o options) error {
	key, err := keys.GenerateMLDSA65()
	if err != nil {
		return err
	}
	pem, err := keys.MarshalMLDSA65(key)
	if err != nil {
		return err
	}
	defer clear(pem)
	if err := createFile(o.out, pem, 0600); err != nil {
		return err
	}
	id, fp := key.IDHex(), keys.NodeFingerprint(key.ID())
	return c.print(o, id+" "+fp, map[string]string{"key": id, "fp": fp})
}

func (c cli) offline(cmd string, o options) error {
	if cmd == "net init" {
		if err := os.MkdirAll(o.dir, 0700); err != nil {
			return err
		}
	}
	// A directory lock also serializes init and the first signature.
	d, err := os.Open(o.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := unix.Flock(int(d.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	if cmd == "net init" {
		return c.initNet(o)
	}
	if cmd == "net verify" {
		m, raw, err := localManifest(signedPath(o))
		if err != nil {
			return negative(err)
		}
		return c.signSummary(o, m, raw, m.RootKeys, "", nil)
	}
	sourcePath := filepath.Join(o.dir, "network.hjson")
	src, err := os.ReadFile(sourcePath)
	if err != nil {
		return err
	}
	doc, err := manifest.SourceDocument(src)
	if err != nil {
		return err
	}
	var keyFile string
	var admin *hjson.Node
	var addresses []string
	switch cmd {
	case "net invite":
		return c.netInvite(o)
	case "net root add", "net root remove":
		if err = editRoots(cmd, doc.NK("root_keys"), o.args[0]); err != nil {
			return err
		}
		src, err := marshalNetworkSource(doc)
		if err != nil {
			return err
		}
		if err = statefile.Write(sourcePath, src, 0600); err != nil {
			return err
		}
		return c.printRoots(o, doc.NK("root_keys"))
	case "net add-node":
		if o.name == "" || (o.key == "") != o.generate {
			return usage("supply --name and exactly one of --key or --generate-key")
		}
		if err = checkNewNode(doc.NK("nodes"), strings.ToLower(o.name), o.key); err != nil {
			return err
		}
		if o.generate && exists(nodeKeyPath(o.dir, strings.ToLower(o.name))) {
			return fmt.Errorf("%s already exists, left from an earlier node %s: delete it, or add the node with --key", nodeKeyPath(o.dir, strings.ToLower(o.name)), strings.ToLower(o.name))
		}
		if len(o.addresses) > 0 {
			var head manifest.Manifest
			if err = hjson.Unmarshal(src, &head); err != nil {
				return err
			}
			for _, a := range o.addresses {
				uris, err := expandAddress(a, head.Network.ID)
				if err != nil {
					return usage(err.Error())
				}
				addresses = append(addresses, uris...)
			}
			if admin, err = loadAdminDoc(o.dir); err != nil {
				return err
			}
		}
		if o.generate {
			if keyFile, o.key, err = generateNodeKey(o.dir, strings.ToLower(o.name)); err != nil {
				return err
			}
		}
		for j := range addresses {
			addresses[j] += "?key=" + o.key
		}
		var tags []string
		if o.tags != "" {
			tags = strings.Split(strings.ToLower(o.tags), ",")
		}
		if err = doc.NK("nodes").Append(manifest.Node{Name: strings.ToLower(o.name), Key: o.key, Tags: tags}); err != nil {
			if keyFile != "" {
				os.Remove(keyFile)
			}
			return err
		}
	case "net remove-node":
		if o.name == "" {
			return usage("--name is required")
		}
		// Names are stored lowercase, as add-node writes them.
		o.name = strings.ToLower(o.name)
		nodes := doc.NK("nodes")
		found, key := false, ""
		if nodes != nil {
			for j := 0; j < nodes.Len(); j++ {
				name := nodes.NI(j).NK("name")
				if name != nil && name.Value == o.name {
					if k := nodes.NI(j).NK("key"); k != nil {
						key, _ = k.Value.(string)
					}
					_, _, err = nodes.DeleteIndex(j)
					if err != nil {
						return err
					}
					found = true
					break
				}
			}
		}
		if !found {
			return errors.New("node name not found")
		}
		if exists(filepath.Join(o.dir, "admin.hjson")) {
			if admin, err = loadAdminDoc(o.dir); err != nil {
				return err
			}
		}
		note, removed := "Removed node "+o.name, map[string]any{"removed": o.name, "key": key}
		if id, err := keys.ParseNodeID(key); err == nil {
			note += " (" + keys.NodeFingerprint(id) + ")"
			removed["fp"] = keys.NodeFingerprint(id)
		}
		if err = c.sign(o, doc, sourcePath, note, removed); err != nil {
			return err
		}
		fmt.Fprintf(c.stderr, "Run yggtail net publish so the members drop %s; until then they keep the old manifest.\n", o.name)
		if admin != nil && key != "" && editBootstrap(admin, nil, key) {
			if err = saveSource(filepath.Join(o.dir, "admin.hjson"), admin); err != nil {
				return c.afterSigned(o, err)
			}
		}
		if err = os.Remove(nodeKeyPath(o.dir, o.name)); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return c.afterSigned(o, err)
	case "net sign":
	default:
		return fmt.Errorf("unknown net command %q", cmd)
	}
	if err = c.sign(o, doc, sourcePath, "", nil); err != nil {
		if keyFile != "" {
			os.Remove(keyFile)
		}
		return err
	}
	if admin != nil && editBootstrap(admin, addresses, "") {
		// Only after network.signed was written.
		if err = saveSource(filepath.Join(o.dir, "admin.hjson"), admin); err != nil {
			return c.afterSigned(o, err)
		}
	}
	if cmd == "net add-node" {
		a, err := readAdmin(o.dir)
		if err != nil {
			return c.afterSigned(o, err)
		}
		if len(a.Bootstrap) == 0 {
			fmt.Fprintln(c.stderr, "Warning: admin.hjson has no bootstrap addresses; invites will rely on multicast in the LAN. Use --address for reachable nodes or edit admin.hjson")
		}
	}
	return nil
}

// checkNewNode refuses a node name or key that network.hjson already has,
// before a key is generated or anything is signed.
func checkNewNode(nodes *hjson.Node, name, key string) error {
	if nodes == nil {
		return nil
	}
	for j := 0; j < nodes.Len(); j++ {
		item := nodes.NI(j)
		if n := item.NK("name"); n != nil && n.Value == name {
			return negative(fmt.Errorf("node %s is already in network.hjson: pick another name, or remove it first with yggtail net remove-node --name %s", name, name))
		}
		if k := item.NK("key"); key != "" && k != nil {
			if s, _ := k.Value.(string); strings.EqualFold(s, key) {
				other := "?"
				if n := item.NK("name"); n != nil {
					other, _ = n.Value.(string)
				}
				return negative(fmt.Errorf("the key is already in network.hjson as node %s: each node needs its own key", other))
			}
		}
	}
	return nil
}

func signedPath(o options) string {
	if len(o.args) > 0 {
		return o.args[0]
	}
	return filepath.Join(o.dir, "network.signed")
}
func localManifest(path string) (*manifest.Manifest, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	// A copy that an editor or a transfer ended with a newline is still the
	// signer's envelope; the strict form (spec 5.2) is for the bytes inside.
	raw = bytes.TrimSpace(raw)
	m, _, err := manifest.VerifyLocal(raw)
	return m, raw, err
}

func saveSource(path string, doc *hjson.Node) error {
	out, err := hjson.Marshal(doc)
	if err != nil {
		return err
	}
	return statefile.Write(path, append(bytes.TrimRight(out, "\n"), '\n'), 0600)
}

// Quote string values in network.hjson so hexadecimal IDs that resemble
// floating-point exponents stay strings in untyped HJSON readers.
func marshalNetworkSource(v any) ([]byte, error) {
	opts := hjson.DefaultOptions()
	opts.QuoteAlways = true
	raw, err := hjson.MarshalWithOptions(v, opts)
	if err != nil {
		return nil, err
	}
	return append(bytes.TrimRight(raw, "\n"), '\n'), nil
}

func (c cli) initNet(o options) error {
	if o.domain == "" {
		return usage("--base-domain is required")
	}
	id := o.id
	if id == "" {
		var err error
		if id, err = manifest.NewID(); err != nil {
			return err
		}
	}
	domain := strings.ToLower(o.domain)
	if !manifest.ValidBaseDomain(domain) {
		return usage("invalid --base-domain")
	}
	path := filepath.Join(o.dir, "network.hjson")
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return fmt.Errorf("%s already holds a network (%s exists): use another --dir, or edit it and run yggtail net sign", o.dir, path)
		}
		return err
	}
	root := filepath.Join(o.dir, "root.key")
	key, err := c.loadKey(root)
	if errors.Is(err, os.ErrNotExist) {
		key, err = keys.GenerateMLDSA65()
		if err != nil {
			return err
		}
		pem, err := keys.MarshalMLDSA65(key)
		if err != nil {
			return err
		}
		defer clear(pem)
		if err = createFile(root, pem, 0600); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	all := []string{"*"}
	m := manifest.Manifest{V: manifest.Version, Network: manifest.Network{ID: id, BaseDomain: domain}, RootKeys: []keys.RootID{key.RootID()}, Nodes: []manifest.Node{}, ACL: []manifest.Rule{{From: all, To: all, Ports: all}}}
	raw, err := marshalNetworkSource(m)
	if err != nil {
		return err
	}
	if err = createFile(path, raw, 0600); err != nil {
		return err
	}
	if err = createFile(filepath.Join(o.dir, "admin.hjson"), []byte(config.AdminTemplate), 0600); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	fp := keys.RootFingerprint(key.RootID())
	return c.print(o, "Network "+id+", root "+fp, map[string]string{"id": id, "root_fp": fp})
}

func editRoots(cmd string, n *hjson.Node, arg string) error {
	if n == nil {
		return errors.New("missing root_keys")
	}
	if _, ok := n.Value.([]any); !ok {
		return errors.New("root_keys must be an array")
	}
	i := -1
	var roots []keys.RootID
	for j := 0; j < n.Len(); j++ {
		s, ok := n.NI(j).Value.(string)
		if !ok {
			return errors.New("invalid root_keys")
		}
		id, err := keys.ParseRootID(s)
		if err != nil {
			return err
		}
		roots = append(roots, id)
		if arg == s || arg == keys.RootFingerprint(id) {
			if i != -1 {
				return errors.New("ambiguous root key selector")
			}
			i = j
		}
	}
	if cmd == "net root add" {
		id, err := keys.ParseRootID(arg)
		if err != nil {
			return err
		}
		if err := manifest.ValidateRoots(append(roots, id)); err != nil {
			return err
		}
		return n.Append(id.String())
	}
	if i == -1 {
		return errors.New("root key not found")
	}
	if err := manifest.ValidateRoots(slices.Delete(roots, i, i+1)); err != nil {
		return err
	}
	_, _, err := n.DeleteIndex(i)
	return err
}

// printRoots shows the root set that network.hjson now lists; nothing is
// signed yet.
func (c cli) printRoots(o options, list *hjson.Node) error {
	fps := []string{}
	for j := 0; j < list.Len(); j++ {
		s, _ := list.NI(j).Value.(string)
		if id, err := keys.ParseRootID(s); err == nil {
			fps = append(fps, keys.RootFingerprint(id))
		}
	}
	text := "Root keys in network.hjson: " + strings.Join(fps, ", ") + "\nNot signed yet: sign with yggtail net sign and the root key you choose"
	return c.print(o, text, map[string]any{"root_fps": fps})
}

// sign signs doc into network.signed and prints the summary, after note
// (a line about the change) and with extra in the JSON object.
func (c cli) sign(o options, doc *hjson.Node, sourcePath, note string, extra map[string]any) error {
	path := filepath.Join(o.dir, "network.signed")
	prev, err := readOptional(path)
	if err != nil {
		return err
	}
	serial := uint64(time.Now().Unix())
	if prev != nil {
		m, _, err := manifest.Decode(prev)
		if err != nil {
			return fmt.Errorf("previous manifest: %w", err)
		}
		if m.Network.Serial == math.MaxUint64 {
			return errors.New("serial overflow")
		}
		serial = max(serial, m.Network.Serial+1)
	}
	if _, _, err = doc.NK("network").SetKey("serial", serial); err != nil {
		return err
	}
	src, err := marshalNetworkSource(doc)
	if err != nil {
		return err
	}
	m, warnings, err := manifest.ParseSource(src)
	if err != nil {
		return negative(err)
	}
	for _, w := range warnings {
		fmt.Fprintln(c.stderr, "Warning:", w)
	}
	files := o.roots
	if len(files) == 0 {
		files = []string{filepath.Join(o.dir, "root.key")}
	}
	var signers []*keys.MLDSA65Identity
	for _, p := range files {
		k, err := c.loadKey(p)
		if err != nil {
			return err
		}
		signers = append(signers, k)
	}
	// A signer outside root_keys still signs: nodes that trust it now
	// accept the manifest. Without one listed root the manifest would not
	// even verify against itself, so nothing is written and no serial is
	// spent.
	rooted := false
	for _, k := range signers {
		if slices.Contains(m.RootKeys, k.RootID()) {
			rooted = true
		} else {
			fmt.Fprintf(c.stderr, "Warning: signer %s is not in root_keys of this manifest\n", keys.RootFingerprint(k.RootID()))
		}
	}
	if !rooted {
		return negative(errors.New("no signer is in root_keys; pass --root-key-file with a key listed there"))
	}
	raw, err := manifest.Sign(m, signers...)
	if err != nil {
		return err
	}
	if err = statefile.Write(sourcePath, src, 0600); err != nil {
		return err
	}
	if err = statefile.Write(path, raw, 0600); err != nil {
		return err
	}
	roots := make([]keys.RootID, len(signers))
	for i, signer := range signers {
		roots[i] = signer.RootID()
	}
	return c.signSummary(o, m, raw, roots, note, extra)
}

func (c cli) signSummary(o options, m *manifest.Manifest, raw []byte, roots []keys.RootID, note string, extra map[string]any) error {
	e, err := manifest.ParseManifestEnvelope(raw)
	if err != nil {
		return err
	}
	signers, err := e.RootSigners(roots)
	if err != nil {
		return err
	}
	var fps []string
	for _, id := range signers {
		fps = append(fps, keys.RootFingerprint(id))
	}
	text := fmt.Sprintf("Serial %d, signed by %s", m.Network.Serial, strings.Join(fps, ", "))
	if note != "" {
		text = note + "\n" + text
	}
	data := map[string]any{"serial": m.Network.Serial, "signers": fps}
	maps.Copy(data, extra)
	return c.print(o, text, data)
}

// afterSigned reports an error of a step after network.signed was written.
// With --json the summary object is already on stdout, so the error goes to
// stderr and stdout keeps exactly one JSON value.
func (c cli) afterSigned(o options, err error) error {
	if err == nil || !o.json {
		return err
	}
	fmt.Fprintln(c.stderr, err)
	code := 3
	var ce cliError
	if errors.As(err, &ce) {
		code = ce.code
	}
	return cliError{code: code, err: err, shown: true}
}

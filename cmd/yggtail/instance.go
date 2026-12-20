package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/gologme/log"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/invite"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/node"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/statefile"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/trust"
	"golang.org/x/sys/unix"
)

func (c cli) runNode(o options) error {
	id, err := c.instance(o)
	if err != nil {
		return err
	}
	cfg, found, err := config.LoadOptional(c.configFile(id))
	if err != nil {
		return err
	}
	logger := log.New(c.stderr, "", log.LstdFlags)
	logger.SetCallDepth(2)
	for _, level := range []string{"error", "warn", "info", "debug"} {
		logger.EnableLevel(level)
		if level == cfg.LogLevel {
			break
		}
	}
	if !found {
		logger.Warnf("No config file %s; running on the defaults", c.configFile(id))
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// systemd Type=notify: ready once the node runs, stopping on a signal.
	service := takeNotifier()
	send := func(state string) {
		if err := service.notify(state); err != nil {
			logger.Warnln("Service manager notification:", err)
		}
	}
	go func() { <-ctx.Done(); send("STOPPING=1") }()
	return node.Run(ctx, id, cfg, filepath.Join(c.state, id), o.hints, logger, func() { send("READY=1") })
}

func (c cli) join(o options) error {
	var data []byte
	var err error
	if o.args[0] == "-" {
		data, err = io.ReadAll(io.LimitReader(c.stdin, int64(invite.MaxFile+1)))
	} else {
		data, err = readLimited(o.args[0], int64(invite.MaxFile+1))
	}
	if err != nil {
		return err
	}
	var pass []byte
	if o.passFile != "" {
		pass, err = c.passphraseFile(o.passFile)
	} else {
		pass, err = c.prompt("Invite passphrase: ")
	}
	if err != nil {
		return err
	}
	i, m, err := invite.Open(data, pass)
	clear(pass)
	if err != nil {
		return err
	}
	target := filepath.Join(c.state, i.ID)
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return fmt.Errorf("network %s is already joined", i.ID)
		}
		return err
	}
	var key *keys.MLDSA65Identity
	switch {
	case i.Key != "" && o.key != "":
		return usage("--key-file cannot be combined with an invite containing a key")
	case i.Key != "":
		seed, err := hex.DecodeString(i.Key)
		if err != nil {
			return err
		}
		key, err = keys.NewMLDSA65Identity(seed)
		clear(seed)
		if err != nil {
			return err
		}
	case o.key == "":
		return usage("the invite has no node key: supply the node's key with --key-file")
	default:
		if key, err = c.loadKey(o.key); err != nil {
			return err
		}
	}
	want, _ := invite.NodeKey(m, i.Name)
	wantID, err := keys.ParseNodeID(want)
	if err != nil {
		return err
	}
	if key.ID() != wantID {
		return fmt.Errorf("the node ID %s does not belong to %s: the manifest expects %s", keys.NodeFingerprint(key.ID()), i.Name, keys.NodeFingerprint(wantID))
	}
	if err = os.MkdirAll(c.state, 0700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(c.state, ".join-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err = trust.InitializeAt(stage, i.ID, m.RootKeys, m.Network.Serial, i.Manifest); err != nil {
		return err
	}
	if err = keys.SaveMLDSA65(filepath.Join(stage, "node.key"), key); err != nil {
		return err
	}
	if len(i.Bootstrap) > 0 {
		cache, err := json.Marshal(map[string]any{"v": node.PeerCacheVersion, "bootstrap": i.Bootstrap, "records": map[string]any{}, "dial": map[string]any{}})
		if err != nil {
			return err
		}
		if err = statefile.Write(filepath.Join(stage, "peers.cache"), cache, 0600); err != nil {
			return err
		}
	}
	if err = c.joinConfig(i.ID); err != nil {
		return err
	}
	if err = unix.Renameat2(unix.AT_FDCWD, stage, unix.AT_FDCWD, target, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err = syncDir(c.state); err != nil {
		return err
	}
	pub, fp := key.IDHex(), keys.NodeFingerprint(key.ID())
	start := c.startCommands(i.ID)
	text := "Joined network " + i.ID + " as " + i.Name + ". Start the node with:\n  " + strings.Join(start, "\n  ")
	return c.print(o, text, map[string]any{"id": i.ID, "name": i.Name, "key": pub, "fp": fp, "start": start})
}

// readLimited reads at most limit bytes of a file.
func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }
func (c cli) joinConfig(id string) error {
	path := c.configFile(id)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	template := config.Template
	noResolved := !exists(filepath.Join(c.run, "systemd/resolve/io.systemd.Resolve")) && !exists(filepath.Join(c.run, "systemd/resolve/stub-resolv.conf"))
	if noResolved {
		template = strings.Replace(template, `system: "resolved"`, `system: "off"`, 1)
	}
	err := createFile(path, []byte(template), 0644)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err == nil && noResolved {
		fmt.Fprintln(c.stderr, `systemd-resolved was not found, so the config sets dns.system: "off". Point /etc/resolv.conf, dnsmasq or unbound at the resolver address from yggtail status, or set dns.system: "resolv.conf".`)
	}
	return err
}

// startCommands returns the commands that start the instance under the
// detected init system. yggtail never runs them itself.
func (c cli) startCommands(id string) []string {
	service := "yggtail." + id
	switch {
	case exists(filepath.Join(c.run, "systemd/system")):
		return []string{"systemctl enable --now yggtail@" + id}
	case exists(filepath.Join(c.run, "openrc")):
		return []string{"ln -s " + filepath.Join(c.init, "yggtail") + " " + filepath.Join(c.init, service), "rc-update add " + service + " default", "rc-service " + service + " start"}
	case exists(filepath.Join(c.init, "S42yggtail")):
		return []string{filepath.Join(c.init, "S42yggtail") + " start"}
	default:
		return []string{"yggtail run --id " + id}
	}
}

// oldRoots returns the fingerprints of the roots trust.json lists, or nil
// when it cannot be read: trust reset also repairs a damaged file.
func oldRoots(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var st trust.State
	if json.Unmarshal(raw, &st) != nil {
		return nil
	}
	fps := []string{}
	for _, r := range st.RootKeys {
		fps = append(fps, keys.RootFingerprint(r))
	}
	return fps
}

func (c cli) reset(o options) error {
	if (o.file == "") == (len(o.roots) == 0) {
		return usage("supply --manifest-file or one or more --root IDs")
	}
	id, err := c.instance(o)
	if err != nil {
		return err
	}
	dir := filepath.Join(c.state, id)
	lock, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("stop the node before resetting trust: %w", err)
	}
	if _, err = c.loadKey(filepath.Join(dir, "node.key")); err != nil {
		return err
	}
	var roots []keys.RootID
	for _, s := range o.roots {
		id, err := keys.ParseRootID(s)
		if err != nil {
			return err
		}
		roots = append(roots, id)
	}
	var raw []byte
	var serial uint64
	if o.file != "" {
		var m *manifest.Manifest
		m, raw, err = localManifest(o.file)
		if err != nil {
			return err
		}
		if m.Network.ID != id {
			return errors.New("manifest belongs to a different network")
		}
		roots = m.RootKeys
		serial = m.Network.Serial
	}
	if err = manifest.ValidateRoots(roots); err != nil {
		return err
	}
	// One write replaces roots, rollback floor and manifest: none, or the
	// supplied manifest, whose serial may be lower (section 15 item 50).
	state, err := trust.NewState(id, roots, serial, raw)
	if err != nil {
		return err
	}
	b, err := json.Marshal(state)
	if err != nil {
		return err
	}
	old := oldRoots(filepath.Join(dir, "trust.json"))
	if err = statefile.Write(filepath.Join(dir, "trust.json"), b, 0600); err != nil {
		return err
	}
	fps := make([]string, len(roots))
	for i, r := range roots {
		fps[i] = keys.RootFingerprint(r)
	}
	before := "unreadable"
	if old != nil {
		before = strings.Join(old, ", ")
	}
	text := "Trust reset for network " + id + "\nRoot keys before: " + before + "\nRoot keys now:    " + strings.Join(fps, ", ")
	return c.print(o, text, map[string]any{"id": id, "old_root_fps": old, "root_fps": fps})
}

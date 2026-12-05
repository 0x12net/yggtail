package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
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
	cfg, err := config.Load(c.configFile(id))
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
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return node.Run(ctx, id, cfg, filepath.Join(c.state, id), o.hints, logger)
}

func (c cli) join(o options) error {
	if (o.file == "") == (len(o.args) == 0) {
		return usage("supply one invite or --manifest")
	}
	var i invite.Invite
	var m *manifest.Manifest
	var raw []byte
	var err error
	if o.file != "" {
		if o.passFile != "" {
			return usage("--passphrase-file requires an encrypted invite")
		}
		m, raw, err = localManifest(o.file)
		if err != nil {
			return err
		}
		i.ID = m.Network.ID
		i.RootKeys = m.RootKeys
	} else {
		if invite.IsEncrypted(o.args[0]) {
			var pass []byte
			if o.passFile == "" {
				pass, err = promptPassphrase()
			} else {
				pass, err = passphraseFile(o.passFile)
			}
			if err != nil {
				return err
			}
			i, err = invite.DecodeEncrypted(o.args[0], pass)
			clear(pass)
		} else {
			if o.passFile != "" {
				return usage("--passphrase-file requires an encrypted invite")
			}
			i, err = invite.Decode(o.args[0])
		}
		if err != nil {
			return err
		}
	}
	target := filepath.Join(c.state, i.ID)
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return fmt.Errorf("network %s is already joined", i.ID)
		}
		return err
	}
	var key ed25519.PrivateKey
	if i.Key != "" {
		if o.key != "" {
			return usage("--key cannot be combined with an invite containing a key")
		}
		seed, _ := hex.DecodeString(i.Key)
		key = ed25519.NewKeyFromSeed(seed)
		clear(seed)
	} else if o.key != "" {
		key, err = c.loadKey(o.key)
	} else {
		key, err = keys.Generate()
	}
	if err != nil {
		return err
	}
	pub := keys.PublicHex(key)
	if m != nil {
		found := false
		for _, n := range m.Nodes {
			if n.Key == pub {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("node public key %s is missing from manifest; generate a reusable key with yggtail keygen --out node.key, add its public key and join with --key node.key", pub)
		}
	}
	if err = os.MkdirAll(c.state, 0700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(c.state, ".join-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err = trust.Initialize(stage, i.ID, i.RootKeys); err != nil {
		return err
	}
	if err = keys.Save(filepath.Join(stage, "node.key"), key); err != nil {
		return err
	}
	if raw != nil {
		if err = statefile.Write(filepath.Join(stage, "manifest.signed"), raw, 0600); err != nil {
			return err
		}
	}
	if len(i.Bootstrap) > 0 {
		cache, err := json.Marshal(map[string]any{"v": 1, "bootstrap": i.Bootstrap, "records": map[string]any{}, "dial": map[string]any{}})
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
	fp := keys.Fingerprint(key.Public().(ed25519.PublicKey))
	msg := "Joined network " + i.ID
	if m == nil && i.Key == "" {
		msg += ". Send this to the admin: " + pub + " " + fp
	}
	if err = c.print(o, msg, map[string]string{"id": i.ID, "key": pub, "fp": fp}); err != nil {
		return err
	}
	if !o.nostart {
		return c.startService(i.ID)
	}
	return nil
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

func (c cli) startService(id string) error {
	run := func(args ...string) error {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Stdout = c.stderr
		cmd.Stderr = c.stderr
		return cmd.Run()
	}
	switch {
	case exists(filepath.Join(c.run, "systemd/system")):
		return run("systemctl", "enable", "--now", "yggtail@"+id)
	case exists(filepath.Join(c.run, "openrc")):
		service := "yggtail." + id
		target, link := filepath.Join(c.init, "yggtail"), filepath.Join(c.init, service)
		if err := os.Symlink(target, link); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return err
			}
			dest, err := filepath.EvalSymlinks(link)
			if err != nil || dest != target {
				return errors.New("OpenRC service path already exists with a different target")
			}
		}
		if err := run("rc-update", "add", service, "default"); err != nil {
			return err
		}
		return run("rc-service", service, "start")
	default:
		command := "yggtail run --id " + id
		if exists(filepath.Join(c.init, "S42yggtail")) {
			command = filepath.Join(c.init, "S42yggtail") + " start"
		}
		fmt.Fprintln(c.stderr, "Start the node with", command)
		return nil
	}
}

func (c cli) reset(o options) error {
	if (o.file == "") == (len(o.roots) == 0) {
		return usage("supply --manifest or one or more --root public keys")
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
	if _, err = os.Stat(filepath.Join(dir, "node.key")); err != nil {
		return err
	}
	roots := o.roots
	var raw []byte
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
	}
	if err = manifest.ValidateRoots(roots); err != nil {
		return err
	}
	// Drop the previous manifest before switching roots. The stored manifest
	// is not re-verified at startup, so a crash must leave the node pending
	// rather than keep a manifest approved by the old roots.
	path := filepath.Join(dir, "manifest.signed")
	if err = os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = syncDir(dir); err != nil {
		return err
	}
	b, err := json.Marshal(trust.State{V: 1, ID: id, RootKeys: roots})
	if err != nil {
		return err
	}
	if err = statefile.Write(filepath.Join(dir, "trust.json"), b, 0600); err != nil {
		return err
	}
	if raw != nil {
		if err = statefile.Write(path, raw, 0600); err != nil {
			return err
		}
	}
	return c.print(o, "Trust reset for network "+id, map[string]string{"id": id})
}

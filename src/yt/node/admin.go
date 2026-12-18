package node

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"github.com/yggdrasil-network/yggdrasil-go/src/admin"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/endpoints"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

// startAdmin opens the admin socket of the instance: cfg.Admin (a unix:// URI)
// or /run/yggtail/<id>.sock.
//
// Only root and the yggtail group may use it: through it one can publish
// manifests and inject addresses to connect to. /run/yggtail is 0750 and the
// socket 0660, owner root, group yggtail (the packages create the group).
// Without that group the group is the process's own and the socket is 0600.
// There is no TCP admin address. A leftover socket file of a dead process is
// replaced; a live one, or any other file at the path, is an error.
func (n *runtimeNode) startAdmin() (*admin.AdminSocket, error) {
	path := filepath.Join("/run/yggtail", n.id+".sock")
	if n.cfg.Admin != "" {
		var err error
		if path, err = config.AdminPath(n.cfg.Admin); err != nil {
			return nil, err
		}
	}
	dir := filepath.Dir(path)
	gid := os.Getegid()
	socketMode := os.FileMode(0600)
	if g, err := user.LookupGroup("yggtail"); err == nil {
		socketMode = 0660
		gid, err = strconv.Atoi(g.Gid)
		if err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, err
	}
	if dir == "/run/yggtail" {
		if err := os.Chown(dir, os.Geteuid(), gid); err != nil {
			return nil, err
		}
		if err := os.Chmod(dir, 0750); err != nil {
			return nil, err
		}
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("admin path already exists: %s", path)
		}
		c, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			c.Close()
			return nil, errors.New("admin socket already in use")
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	for _, op := range []func() error{func() error { return os.Chown(path, os.Geteuid(), gid) }, func() error { return os.Chmod(path, socketMode) }} {
		if err := op(); err != nil {
			l.Close()
			return nil, err
		}
	}
	a, err := admin.NewOnListener(n.core, n.log, l, n.handlers)
	if err != nil {
		l.Close()
	}
	return a, err
}

// handlers registers the yggtail requests on the upstream admin socket. The
// protocol is the upstream one: JSON requests
// {"request":"<name>","arguments":{...}} on the unix socket, each answered
// with the response below.
// The upstream handlers (getPeers, getSessions, ...) stay registered next to
// these. Every handler fails once the instance is stopping. Handlers run
// under n.mu except aclShow, which waits only for a service pass in
// progress, and the dns part of getStatus, so neither ever holds n.mu while
// nft or resolvectl runs.
//
//	getStatus              -> {id, state, serial, missed_rotation, root_fps[],
//	                           self{key,fp,name,address,subnet}, endpoints[],
//	                           nat, acl, acl_error, acl_last_drift, tun_error,
//	                           dns, links_count}
//	getNodes               -> [{name, key, address, tags[], domains[],
//	                           has_record, online}] for the manifest nodes
//	getLinks               -> [{key, name, uri, up, inbound, remote_addr,
//	                           rx_bytes, tx_bytes, uptime, latency}]
//	getManifest            -> the signed envelope of the current manifest
//	publishManifest {envelope}
//	                       -> {accepted, reason}, as for a received manifest
//	getManifestPropagation -> [{key, name, serial, public}]: the serial each
//	                           neighbor announced and whether it has a public
//	                           endpoint
//	getEndpoints           -> the signed endpoint records the node knows
//	connect {uri, forget}  -> {ok}: add or remove a bootstrap hint
//	aclShow                -> the generated nft table as text
func (n *runtimeNode) handlers(a *admin.AdminSocket) error {
	for _, name := range []string{"getStatus", "getNodes", "getLinks", "getManifest", "getManifestPropagation", "publishManifest", "connect", "aclShow", "getEndpoints"} {
		if err := a.AddHandler(name, name, nil, func(raw json.RawMessage) (any, error) {
			return n.request(name, raw)
		}); err != nil {
			return err
		}
	}
	return nil
}

// request answers one admin request.
func (n *runtimeNode) request(name string, raw json.RawMessage) (any, error) {
	n.mu.Lock()
	if n.stopped {
		n.mu.Unlock()
		return nil, errors.New("instance is stopping")
	}
	if name == "aclShow" {
		n.mu.Unlock()
		return n.aclShow()
	}
	res, err := n.handle(name, raw)
	n.mu.Unlock()
	if status, ok := res.(map[string]any); ok && name == "getStatus" {
		status["dns"] = n.dnsStatus()
	}
	return res, err
}

func (n *runtimeNode) handle(name string, raw json.RawMessage) (any, error) {
	v := n.view.Load()
	switch name {
	case "getEndpoints":
		return n.recordPayloads(), nil
	case "getManifest":
		if v.raw == nil {
			return nil, errors.New("no manifest")
		}
		return json.RawMessage(v.raw), nil
	case "publishManifest":
		var args struct {
			Envelope json.RawMessage `json:"envelope"`
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		reason := ""
		err := n.accept(args.Envelope, "")
		if err != nil {
			reason = err.Error()
		}
		return map[string]any{"accepted": err == nil, "reason": reason}, nil
	case "connect":
		var args struct {
			URI    string
			Forget bool
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, err
		}
		if err := n.hint(args.URI, args.Forget); err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, nil
	case "getStatus":
		st, _, _ := n.store.Snapshot()
		state := "pending"
		if v.active {
			state = "active"
		}
		var fps []string
		for _, key := range st.RootKeys {
			fps = append(fps, keys.RootFingerprint(key))
		}
		count := 0
		for _, p := range n.core.GetPeers() {
			if p.Up {
				count++
			}
		}
		subnet := n.core.Subnet()
		svc := n.serviceState()
		return map[string]any{"id": n.id, "serial": v.serial, "missed_rotation": n.store.Missed(), "state": state, "root_fps": fps, "acl": svc.acl, "acl_error": svc.aclError, "acl_last_drift": svc.aclLastDrift, "tun_error": svc.tunError, "endpoints": append([]endpoints.Endpoint{}, n.shown...), "nat": n.natType, "links_count": count, "self": map[string]string{"key": n.self, "fp": keys.NodeFingerprint(n.core.NodeID()), "address": n.core.Address().String(), "subnet": subnet.String(), "name": v.members[n.self].Name}}, nil
	case "getLinks":
		return n.links(n.core.GetPeers()), nil
	case "getNodes":
		_, m, _ := n.store.Snapshot()
		list := []map[string]any{}
		if m != nil {
			online := map[string]bool{n.self: true}
			for _, p := range n.core.GetPaths() {
				online[hex.EncodeToString(p.Key)] = true
			}
			for _, node := range m.Nodes {
				id, _ := keys.ParseNodeID(node.Key)
				list = append(list, map[string]any{"address": net.IP(address.NodeAddrForID(n.raw, id)[:]).String(), "key": node.Key, "name": node.Name, "tags": node.Tags, "domains": node.Domains, "has_record": n.records[node.Key].Seq > 0, "online": online[node.Key]})
			}
		}
		return list, nil
	case "getManifestPropagation":
		list := []map[string]any{}
		for key, o := range n.offers {
			list = append(list, map[string]any{"key": key, "name": v.members[key].Name, "serial": o.Serial, "public": n.hasPublic(key)})
		}
		return list, nil
	}
	return nil, errors.New("unknown request")
}
func (n *runtimeNode) links(peers []core.PeerInfo) []map[string]any {
	list := []map[string]any{}
	for _, p := range peers {
		k := hex.EncodeToString(p.Key)
		list = append(list, map[string]any{"key": k, "name": n.view.Load().members[k].Name, "uri": p.URI, "up": p.Up, "inbound": p.Inbound, "remote_addr": p.RemoteAddr, "rx_bytes": p.RXBytes, "tx_bytes": p.TXBytes, "uptime": p.Uptime.Seconds(), "latency": p.Latency.Seconds()})
	}
	return list
}

package acl

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

func (f *Firewall) dump() (string, error) {
	return f.nft("", "-s", "-n", "-a", "-j", "list", "table", "inet", "yggtail_"+f.ID)
}

// digest hashes a `nft -j list` output without its metainfo object, which
// carries the nft version and release name: upgrading the nftables package
// on a running node is not a change of the table. Output that does not
// parse is hashed as it is, so it never matches a parsed installation.
func digest(dump string) [sha256.Size]byte {
	var list struct {
		NFTables []json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal([]byte(dump), &list) != nil {
		return sha256.Sum256([]byte(dump))
	}
	h := sha256.New()
	for _, object := range list.NFTables {
		var keys map[string]json.RawMessage
		if json.Unmarshal(object, &keys) == nil {
			if _, meta := keys["metainfo"]; meta {
				continue
			}
		}
		h.Write(object)
		h.Write([]byte{0})
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}

// tableEvent reports whether a line of `nft monitor tables` adds or deletes
// the table of instance id. nft prints flags after the name, for example
// `add table inet yggtail_<id> { flags dormant; }`.
func tableEvent(line, id string) bool {
	op, object, _ := strings.Cut(line, " ")
	name := "table inet yggtail_" + id
	return (op == "delete" || op == "add") && (object == name || strings.HasPrefix(object, name+" "))
}

// Verify checks the exact stateless kernel listing saved on installation.
// The caller serializes this with Apply.
func (f *Firewall) Verify() error {
	dump, err := f.dump()
	if err != nil {
		return err
	}
	if digest(dump) != f.digest {
		return errors.New("instance nft table changed")
	}
	return nil
}

// monitorRetry is the pause before nft monitor is restarted; tests shorten it.
var monitorRetry = 5 * time.Second

// WatchTables requests verification on table events and after monitor loss.
// The caller also polls so missed events and edits within a table are covered.
func WatchTables(ctx context.Context, id string, changed chan<- struct{}, warn func(error)) {
	notify := func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	reported := false
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, "nft", "monitor", "tables")
		// The observer must also disappear if the daemon is killed.
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		out, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err == nil {
			s := bufio.NewScanner(out)
			for s.Scan() {
				if tableEvent(s.Text(), id) {
					notify()
				}
				reported = false
			}
			if s.Err() != nil {
				_ = cmd.Process.Kill()
			}
			_ = out.Close()
			err = cmd.Wait()
			if err == nil {
				err = errors.New("unexpected end of event stream")
			}
		}
		if ctx.Err() != nil {
			return
		}
		if !reported {
			warn(fmt.Errorf("nft monitor tables: %w", err))
			reported = true
		}
		notify()
		select {
		case <-ctx.Done():
			return
		case <-time.After(monitorRetry):
		}
	}
}

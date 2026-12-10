package acl

import (
	"bufio"
	"context"
	"crypto/sha256"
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

// Verify checks the exact stateless kernel listing saved on installation.
// The caller serializes this with Apply.
func (f *Firewall) Verify() error {
	dump, err := f.dump()
	if err != nil {
		return err
	}
	if sha256.Sum256([]byte(dump)) != f.digest {
		return errors.New("instance nft table changed")
	}
	return nil
}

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
				op, object, _ := strings.Cut(s.Text(), " ")
				if (op == "delete" || op == "add") && object == "table inet yggtail_"+id {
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
		case <-time.After(5 * time.Second):
		}
	}
}

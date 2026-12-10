package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sync"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/invite"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

// pushParallel bounds the destinations pushed to at the same time (section 6.7).
const pushParallel = 8

type pushResult struct {
	URI    string `json:"uri"`
	Result string `json:"result"` // accepted, not newer, rejected or error
	Error  string `json:"error,omitempty"`
}

// publish pushes the signed manifest from the admin machine to the pinned
// members in admin.hjson or --to (section 6.7, "Admin push").
func (c cli) publish(o options) error {
	// An explicit file other than ./network.signed is not tied to network.hjson.
	path := signedPath(o)
	own, _ := filepath.Abs(filepath.Join(o.dir, "network.signed"))
	given, _ := filepath.Abs(path)
	_, raw, err := checkSigned(o, path, own == given)
	if err != nil {
		return err
	}
	targets := o.to
	if len(targets) == 0 {
		a, err := readAdmin(o.dir)
		if err != nil {
			return err
		}
		targets = a.Bootstrap
	}
	results := []pushResult{}
	for _, s := range targets {
		if err := invite.ValidateURI(s); err != nil {
			fmt.Fprintf(c.stderr, "Warning: skipping %s: %v\n", s, err)
		} else if invite.PinnedKey(s) == "" {
			fmt.Fprintf(c.stderr, "Warning: skipping %s: no ?key= pins the member key\n", s)
		} else {
			results = append(results, pushResult{URI: s})
		}
	}
	if len(results) == 0 {
		return errors.New("no destination pins a member key: add addresses with yggtail net add-node --address, pass --to URI?key=<hex>, or use --local on a node")
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, pushParallel)
	for i := range results {
		wg.Add(1)
		go func(r *pushResult) {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			u, _ := url.Parse(r.URI)
			id, _ := keys.ParseNodeID(invite.PinnedKey(r.URI))
			if verdict, err := core.DialManifestPushWithSuite(context.Background(), u, id, raw, keys.MLDSA65Suite{}); err != nil {
				r.Result, r.Error = "error", err.Error()
			} else {
				r.Result = []string{"accepted", "not newer", "rejected"}[verdict]
			}
		}(&results[i])
	}
	wg.Wait()
	delivered := false
	text := ""
	for _, r := range results {
		line := r.Result
		switch r.Result {
		case "accepted":
			delivered = true
		case "not newer":
			delivered, line = true, "already newer or equal"
		case "rejected":
			line = "rejected: signature, network id, schema or size"
		case "error":
			line = r.Error
		}
		text += fmt.Sprintf("%s: %s\n", r.URI, line)
	}
	if err := c.print(o, text[:len(text)-1], results); err != nil {
		return err
	}
	if !delivered {
		return cliError{3, errors.New("no member accepted the manifest")}
	}
	return nil
}

package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"sync"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/invite"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

// Exit codes of net publish besides the common ones (package doc).
const (
	exitPartial     = 4 // fewer destinations than required accepted
	exitWaitTimeout = 5 // --wait saw no public neighbor take the manifest
)

// pushParallel bounds the destinations pushed to at the same time (section 6.7).
const pushParallel = 8

type pushResult struct {
	URI    string `json:"uri"`
	Result string `json:"result"` // accepted, not newer, rejected, error or skipped
	Error  string `json:"error,omitempty"`
}

// publish pushes the signed manifest from the admin machine to the pinned
// members in admin.hjson or --to (section 6.7, "Admin push").
func (c cli) publish(o options) error {
	// An explicit file other than ./network.signed is not tied to network.hjson.
	path := signedPath(o)
	own, _ := filepath.Abs(filepath.Join(o.dir, "network.signed"))
	given, _ := filepath.Abs(path)
	m, raw, err := checkSigned(o, path, own == given)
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
		} else if !isMember(m, invite.PinnedKey(s)) {
			return usage(fmt.Sprintf("%s: the pinned key is not a member of the manifest; nothing was sent", s))
		} else {
			results = append(results, pushResult{URI: s})
		}
	}
	if len(results) == 0 {
		return errors.New("no destination pins a member key: add addresses with yggtail net add-node --address, pass --to URI?key=<hex>, or use --local on a node")
	}
	// A member listed with several URIs (quic and tls) is one destination:
	// its URIs are tried in order until one answers, since a member takes one
	// push per source address per 10 s (section 6.7).
	var members []string
	uris := map[string][]int{}
	for i, r := range results {
		key := strings.ToLower(invite.PinnedKey(r.URI))
		if _, seen := uris[key]; !seen {
			members = append(members, key)
		}
		uris[key] = append(uris[key], i)
	}
	require := len(members)
	if o.require > 0 {
		if o.require > len(members) {
			return usage(fmt.Sprintf("--require %d exceeds the %d members pinned", o.require, len(members)))
		}
		require = o.require
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, pushParallel)
	for _, key := range members {
		wg.Add(1)
		go func(indexes []int) {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			answered := false
			for _, i := range indexes {
				r := &results[i]
				if answered {
					r.Result = "skipped"
					continue
				}
				u, _ := url.Parse(r.URI)
				id, _ := keys.ParseNodeID(invite.PinnedKey(r.URI))
				if verdict, err := core.DialManifestPushWithSuite(context.Background(), u, id, raw, keys.MLDSA65Suite{}); err != nil {
					r.Result, r.Error = "error", err.Error()
				} else {
					r.Result, answered = []string{"accepted", "not newer", "rejected"}[verdict], true
				}
			}
		}(uris[key])
	}
	wg.Wait()
	delivered := 0
	for _, key := range members {
		for _, i := range uris[key] {
			if r := results[i].Result; r == "accepted" || r == "not newer" {
				delivered++
			}
		}
	}
	text := ""
	for _, r := range results {
		line := r.Result
		switch r.Result {
		case "not newer":
			line = "already newer or equal"
		case "rejected":
			line = "rejected: signature, network id, schema or size"
		case "skipped":
			line = "skipped: the member answered on another address"
		case "error":
			line = r.Error
		}
		text += fmt.Sprintf("%s: %s\n", r.URI, line)
	}
	text += fmt.Sprintf("delivered to %d of %d members", delivered, len(members))
	var verdict cliError
	switch {
	case delivered == 0:
		verdict = cliError{code: 3, err: errors.New("no member accepted the manifest")}
	case delivered < require:
		verdict = cliError{code: exitPartial, err: fmt.Errorf("delivered to %d of %d members, %d required", delivered, len(members), require)}
	}
	summary := publishSummary{Results: results, Delivered: delivered, Members: len(members), Required: require}
	if verdict.err != nil && o.json {
		// One JSON object carries the results and the verdict.
		summary.Error, summary.Code, verdict.shown = verdict.err.Error(), verdict.code, true
	}
	if err := c.print(o, text, summary); err != nil {
		return err
	}
	if verdict.err != nil {
		return verdict
	}
	return nil
}

// publishSummary is the --json output of net publish.
type publishSummary struct {
	Results   []pushResult `json:"results"`
	Delivered int          `json:"delivered"`
	Members   int          `json:"members"`
	Required  int          `json:"required"`
	Error     string       `json:"error,omitempty"` // the verdict when it fails
	Code      int          `json:"code,omitempty"`  // and its exit code
}

// isMember reports whether key (hex) is the key of a node in m.
func isMember(m *manifest.Manifest, key string) bool {
	for _, n := range m.Nodes {
		if strings.EqualFold(n.Key, key) {
			return true
		}
	}
	return false
}

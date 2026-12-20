package acl

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

// largeManifest is at the manifest limits of section 5.3: 250 nodes in 25
// tags and 250 rules, each with names, tags and subnet selectors.
func largeManifest() *manifest.Manifest {
	key := func(v int) string {
		seed := make([]byte, 32)
		seed[0], seed[1], seed[2] = byte(v), byte(v>>8), 1
		return hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	}
	m := &manifest.Manifest{V: manifest.Version, Network: manifest.Network{ID: "a1b2c3", BaseDomain: "home.test", Serial: 1}, RootKeys: []keys.RootID{keys.RootID(key(1000))}, ACL: []manifest.Rule{}}
	for i := range 250 {
		m.Nodes = append(m.Nodes, manifest.Node{Name: fmt.Sprintf("node-%03d", i), Key: key(i), Tags: []string{fmt.Sprintf("t%02d", i%25), "all"}})
	}
	for i := range 250 {
		m.ACL = append(m.ACL, manifest.Rule{
			From:  []string{fmt.Sprintf("tag:t%02d", i%25), fmt.Sprintf("node-%03d", (i*7)%250)},
			To:    []string{fmt.Sprintf("tag:t%02d", (i+1)%25), fmt.Sprintf("subnet:node-%03d", (i*11)%250)},
			Ports: []string{fmt.Sprintf("tcp/%d", 1000+i), fmt.Sprintf("udp/%d-%d", 2000+i, 2100+i), "icmp"},
		})
	}
	return m
}

// BenchmarkCompile compiles the ACL of a manifest; Script renders the nft
// transaction of one node from it. Both run once per manifest change.
func BenchmarkCompile(b *testing.B) {
	for _, tc := range []struct {
		name string
		m    *manifest.Manifest
	}{{"example", example()}, {"limits", largeManifest()}} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				if _, err := Compile(tc.m); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkScript(b *testing.B) {
	for _, tc := range []struct {
		name string
		m    *manifest.Manifest
	}{{"example", example()}, {"limits", largeManifest()}} {
		b.Run(tc.name, func(b *testing.B) {
			p, err := Compile(tc.m)
			if err != nil {
				b.Fatal(err)
			}
			fw := Firewall{ID: tc.m.Network.ID, Interface: "yggtail-a1b2c3", Self: tc.m.Nodes[0].Key, DNSPort: 53}
			b.ReportAllocs()
			var size int
			for range b.N {
				s, err := fw.Script(p)
				if err != nil {
					b.Fatal(err)
				}
				size = len(s)
			}
			b.ReportMetric(float64(size), "script-bytes")
		})
	}
}

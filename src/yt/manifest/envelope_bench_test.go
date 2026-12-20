package manifest

import (
	"fmt"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

// BenchmarkVerify verifies a signed manifest against its trusted roots:
// the sample with one ML-DSA-65 root, and 250 nodes signed by all 8 roots.
func BenchmarkVerify(b *testing.B) {
	large := &Manifest{V: Version, Network: Network{ID: "a1b2c3", BaseDomain: "test.lab", Serial: 42}, ACL: []Rule{}}
	var roots []*keys.MLDSA65Identity
	for n := range 8 {
		r := root(byte(n))
		roots = append(roots, r)
		large.RootKeys = append(large.RootKeys, r.RootID())
	}
	for n := range 250 {
		large.Nodes = append(large.Nodes, Node{Name: fmt.Sprintf("node-%03d", n), Key: node(byte(n)).IDHex()})
	}
	small := sample()
	for _, tc := range []struct {
		name  string
		m     *Manifest
		roots []*keys.MLDSA65Identity
	}{{"nodes=2/roots=1", small, []*keys.MLDSA65Identity{root(0)}}, {"nodes=250/roots=8", large, roots}} {
		b.Run(tc.name, func(b *testing.B) {
			raw, err := Sign(tc.m, tc.roots...)
			if err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			for range b.N {
				if _, _, err := Verify(raw, tc.m.RootKeys); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

package node

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// cliStatusFields are the status --json fields the CLI adds to getStatus
// (withVersion in cmd/yggtail), so the node never sends them itself.
var cliStatusFields = []string{"version"}

// checkStatusDocumented holds getStatus to the "status --json for
// monitoring" table of docs/usage.md: every top-level field of the answer
// has a row, and every row is a field of the answer or one the CLI adds.
func checkStatusDocumented(t *testing.T, status map[string]any) {
	t.Helper()
	raw, err := os.ReadFile("../../../docs/usage.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, ok := strings.Cut(string(raw), "#### `status --json` for monitoring")
	if !ok {
		t.Fatal("docs/usage.md has no status --json table")
	}
	table, _, _ = strings.Cut(table, "\n#")
	rows := regexp.MustCompile("(?m)^\\| `(\\w+)` \\|").FindAllStringSubmatch(table, -1)
	documented := map[string]bool{}
	for _, r := range rows {
		documented[r[1]] = true
		if _, ok := status[r[1]]; !ok && !slices.Contains(cliStatusFields, r[1]) {
			t.Errorf("docs/usage.md lists status field %q that getStatus does not send", r[1])
		}
	}
	for k := range status {
		if !documented[k] {
			t.Errorf("getStatus field %q has no row in the status --json table of docs/usage.md", k)
		}
	}
}

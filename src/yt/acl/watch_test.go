package acl

import (
	"strings"
	"testing"
)

func TestInstalledTableIdentity(t *testing.T) {
	const table = `{"table":{"family":"inet","name":"yggtail_abcdef","handle":3}}`
	const chain = `{"chain":{"family":"inet","table":"yggtail_abcdef","name":"input","handle":1,"policy":"accept"}}`
	const rule = `{"rule":{"family":"inet","chain":"input","table":"yggtail_abcdef","handle":9,"expr":[{"drop":null}]}}`
	const set = `"set":{"family":"inet","table":"yggtail_abcdef","name":"src","handle":5`
	const elem = `{"element":{"family":"inet","table":"yggtail_abcdef","name":"src","elem":{"set":["fd00::1"]}}}`
	echo := `{"nftables":[{"add":` + table + `},{"add":` + chain + `},{"add":{` + set + `}}},{"add":` + elem + `},{"add":` + rule + `}]}`
	live := `{"nftables":[` + table + `,{` + set + `,"elem":["fd00::1"]}},` + chain + `,` + rule + `]}`
	if err := verifyInstall("yggtail_abcdef", echo, live); err != nil {
		t.Fatal(err)
	}
	changedTables := map[string]string{
		"missing":                "",
		"replaced":               strings.Replace(live, `"handle":3`, `"handle":2`, 1),
		"flushed":                strings.Replace(live, ","+rule, "", 1),
		"extra rule":             strings.Replace(live, rule, rule+","+rule, 1),
		"rule replaced in place": strings.Replace(live, "drop", "accept", 1),
		"set changed":            strings.Replace(live, "fd00::1", "fd00::2", 1),
	}
	for name, changed := range changedTables {
		t.Run(name, func(t *testing.T) {
			if err := verifyInstall("yggtail_abcdef", echo, changed); err == nil {
				t.Fatalf("accepted changed table: %s", changed)
			}
		})
	}
}

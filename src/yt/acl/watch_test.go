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

// An nftables upgrade changes only the metainfo object of the listing: the
// digest stays, while a change of the table changes it.
func TestDigestIgnoresMetainfo(t *testing.T) {
	const table = `{"table":{"family":"inet","name":"yggtail_abcdef","handle":3}}`
	const rule = `{"rule":{"family":"inet","chain":"input","table":"yggtail_abcdef","handle":9,"expr":[{"drop":null}]}}`
	dump := func(version, release, rules string) string {
		return `{"nftables":[{"metainfo":{"version":"` + version + `","release_name":"` + release + `","json_schema_version":1}},` + table + `,` + rules + `]}`
	}
	installed := digest(dump("1.0.9", "Old Doc Yak #3", rule))
	if digest(dump("1.1.1", "Commodore Bullmoose #2", rule)) != installed {
		t.Fatal("nft upgrade reads as drift")
	}
	if digest(dump("1.0.9", "Old Doc Yak #3", strings.Replace(rule, "drop", "accept", 1))) == installed {
		t.Fatal("changed rule not detected")
	}
	if digest(dump("1.0.9", "Old Doc Yak #3", rule+","+rule)) == installed {
		t.Fatal("extra rule not detected")
	}
	if digest("not json") == installed {
		t.Fatal("unreadable listing matches")
	}
}

// Table events are matched by name, also when nft prints flags after it.
func TestTableEvent(t *testing.T) {
	for line, want := range map[string]bool{
		"add table inet yggtail_abcdef":                       true,
		"delete table inet yggtail_abcdef":                    true,
		"add table inet yggtail_abcdef { flags dormant; }":    true,
		"delete table inet yggtail_abcdef { flags dormant; }": true,
		"add table inet yggtail_abcdef0":                      false,
		"add table inet yggtail_abcdef0 { flags dormant; }":   false,
		"add table ip yggtail_abcdef":                         false,
		"add chain inet yggtail_abcdef input":                 false,
		"# new generation 7 by process 1 (nft)":               false,
	} {
		if tableEvent(line, "abcdef") != want {
			t.Errorf("%q: want %v", line, want)
		}
	}
}

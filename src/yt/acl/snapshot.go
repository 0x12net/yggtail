package acl

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// nft reports installation as add events, but lists rules grouped by chain
// and set elements inside their set. Normalize these two views while keeping
// rule order, every expression, the hook configuration and kernel handles.
type tableSnapshot struct {
	table    string
	objects  []string
	rules    map[string][]string
	elements map[string][]string
}

func verifyInstall(name, echo, dump string) error {
	installed, err := snapshot(name, echo, true)
	if err != nil {
		return err
	}
	live, err := snapshot(name, dump, false)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(installed, live) {
		return errors.New("installed nft table changed before verification")
	}
	return nil
}

func snapshot(name, data string, echo bool) (tableSnapshot, error) {
	s := tableSnapshot{rules: make(map[string][]string), elements: make(map[string][]string)}
	var response struct {
		NFTables []map[string]any `json:"nftables"`
	}
	d := json.NewDecoder(strings.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&response); err != nil {
		return s, fmt.Errorf("read nft table: %w", err)
	}
	for _, event := range response.NFTables {
		if _, ok := event["metainfo"]; ok {
			continue
		}
		if echo {
			// The transaction also removes the previous table.
			if _, ok := event["delete"]; ok {
				continue
			}
			event, _ = event["add"].(map[string]any)
		}
		if len(event) != 1 {
			return s, errors.New("unexpected nft table event")
		}
		for kind, value := range event {
			obj, _ := value.(map[string]any)
			if obj["family"] != "inet" || (kind != "table" && obj["table"] != name) {
				return s, errors.New("unexpected nft table identity")
			}
			if err := s.add(name, kind, obj); err != nil {
				return s, err
			}
		}
	}
	if s.table == "" || len(s.rules) == 0 {
		return s, errors.New("missing installed nft table or rules")
	}
	slices.Sort(s.objects)
	for _, members := range s.elements {
		slices.Sort(members)
	}
	return s, nil
}

func (s *tableSnapshot) add(table, kind string, obj map[string]any) error {
	name, _ := obj["name"].(string)
	switch kind {
	case "table":
		if name != table {
			return errors.New("foreign nft table")
		}
		s.table = jsonText(obj) // the batch can create, delete and recreate this table
	case "rule":
		chain, _ := obj["chain"].(string)
		normalizeRuleSets(obj)
		s.rules[chain] = append(s.rules[chain], jsonText(obj))
	case "set", "element":
		members, ok := obj["elem"].([]any)
		if kind == "element" {
			set, _ := obj["elem"].(map[string]any)
			members, ok = set["set"].([]any)
		}
		if !ok && (kind == "element" || obj["elem"] != nil) {
			return errors.New("unexpected nft set elements")
		}
		for _, member := range members {
			s.elements[name] = append(s.elements[name], jsonText(member))
		}
		if kind == "set" {
			delete(obj, "elem")
			s.objects = append(s.objects, kind+jsonText(obj))
		}
	case "chain":
		s.objects = append(s.objects, kind+jsonText(obj))
	default:
		return fmt.Errorf("unexpected nft object %q", kind)
	}
	return nil
}

// Anonymous sets are unordered: nft can echo ICMP types in source order
// and later list those same members in numeric order.
func normalizeRuleSets(v any) {
	switch v := v.(type) {
	case map[string]any:
		for k, child := range v {
			normalizeRuleSets(child)
			if members, ok := child.([]any); ok && k == "set" {
				slices.SortFunc(members, func(a, b any) int { return strings.Compare(jsonText(a), jsonText(b)) })
			}
		}
	case []any:
		for _, child := range v {
			normalizeRuleSets(child)
		}
	}
}

func jsonText(value any) string {
	b, _ := json.Marshal(value) // all values came from a JSON decoder
	return string(b)
}

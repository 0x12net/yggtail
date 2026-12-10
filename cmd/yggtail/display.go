package main

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"

	"github.com/hjson/hjson-go/v4"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

// shape describes how the text output lays out one kind of object: known
// fields come first in the given order, fields the CLI does not know follow
// sorted, so a field added to the admin API is never lost.
type shape []field

type field struct {
	name string
	// list marks a list field: a JSON null (a nil slice on the node) prints
	// as [].
	list bool
	// sub is the shape of a nested object or of the elements of a list.
	sub shape
	// text, when set, turns the value into its readable form.
	text func(any) any
}

func (s shape) get(name string) (field, bool) {
	for _, f := range s {
		if f.name == name {
			return f, true
		}
	}
	return field{}, false
}

// layout turns a decoded admin response into values the HJSON encoder prints
// in order. Object fields that are null or an empty string are dropped; they
// carry no information in text.
func layout(v any, s shape) any {
	switch val := v.(type) {
	case map[string]any:
		out := hjson.NewOrderedMap()
		set := func(k string, f field) {
			item, ok := val[k]
			switch {
			case !ok:
			case item == nil && f.list:
				out.Set(k, []any{})
			case item == nil || item == "":
			case f.text != nil:
				out.Set(k, f.text(item))
			default:
				out.Set(k, layout(item, f.sub))
			}
		}
		for _, f := range s {
			set(f.name, f)
		}
		var rest []string
		for k := range val {
			if _, known := s.get(k); !known {
				rest = append(rest, k)
			}
		}
		slices.Sort(rest)
		for _, k := range rest {
			set(k, field{name: k})
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = layout(item, s)
		}
		return out
	}
	return v
}

// display prints v as HJSON, the format of the config and manifest files:
// no root braces, nesting by indentation, strings quoted only when needed
// (control characters are always escaped, so a value from the network cannot
// drive the terminal). The text parses back with hjson.Unmarshal.
func display(w io.Writer, v any, s shape) error {
	opts := hjson.DefaultOptions()
	opts.EmitRootBraces = false
	opts.Comments = false
	b, err := hjson.MarshalWithOptions(layout(v, s), opts)
	if err != nil {
		return err
	}
	if len(b) > 0 {
		b = append(b, '\n')
	}
	_, err = w.Write(b)
	return err
}

// view is the text form of one command: prepare reshapes the decoded
// response (it may change it in place), shape orders it.
type view struct {
	prepare func(any)
	shape   shape
}

var views = map[string]view{
	"status": {prepareStatus, shape{
		{name: "state"}, {name: "name"}, {name: "address"}, {name: "subnet"}, {name: "fp"},
		{name: "id"}, {name: "serial"}, {name: "links_count"}, {name: "nat"},
		{name: "endpoints", list: true, sub: shape{{name: "uri"}, {name: "source"}, {name: "scope"}}},
		{name: "acl"}, {name: "acl_error"}, {name: "acl_last_drift"},
		{name: "dns", sub: shape{{name: "state"}, {name: "error"}, {name: "system"}, {name: "listen"},
			{name: "upstreams", list: true}, {name: "registered"}, {name: "resolv_conf"}, {name: "warnings", list: true}}},
		{name: "root_fps", list: true},
		{name: "missed_rotation", sub: shape{{name: "serial"}, {name: "from"}, {name: "time"}, {name: "signer_fps", list: true}}},
	}},
	"peers": {eachRecord(keyToFP), shape{
		{name: "name"}, {name: "fp"}, {name: "uri"}, {name: "up"}, {name: "inbound"}, {name: "remote_addr"},
		{name: "latency", text: seconds(time.Microsecond)}, {name: "uptime", text: seconds(time.Second)},
		{name: "rx_bytes", text: bytesText}, {name: "tx_bytes", text: bytesText},
	}},
	"nodes": {eachRecord(keyToFP), shape{
		{name: "name"}, {name: "fp"}, {name: "address"}, {name: "online"}, {name: "has_record"},
		{name: "tags", list: true}, {name: "domains", list: true},
	}},
}

// prepareStatus lifts the node's own name, address, subnet and fingerprint
// to the top; the full key is left to --json.
func prepareStatus(v any) {
	status, ok := v.(map[string]any)
	if !ok {
		return
	}
	self, ok := status["self"].(map[string]any)
	if !ok {
		return
	}
	delete(self, "key")
	for _, k := range []string{"name", "address", "subnet", "fp"} {
		if item, ok := self[k]; ok {
			if _, taken := status[k]; !taken {
				status[k] = item
				delete(self, k)
			}
		}
	}
	if len(self) == 0 {
		delete(status, "self")
	}
}

func eachRecord(f func(map[string]any)) func(any) {
	return func(v any) {
		list, _ := v.([]any)
		for _, item := range list {
			if record, ok := item.(map[string]any); ok {
				f(record)
			}
		}
	}
}

// keyToFP replaces a 64-hex public key by its fingerprint, the form used by
// status and the root keys; a value that is not a key stays as it is.
func keyToFP(record map[string]any) {
	s, _ := record["key"].(string)
	k, err := keys.ParsePublic(s)
	if _, taken := record["fp"]; err != nil || taken {
		return
	}
	record["fp"] = keys.Fingerprint(k)
	delete(record, "key")
}

func number(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	return f, err == nil && f >= 0
}

// seconds prints a duration in seconds as 32ms or 30m24s, rounded to unit
// (and to milliseconds from one millisecond up).
func seconds(unit time.Duration) func(any) any {
	return func(v any) any {
		f, ok := number(v)
		if !ok || f > float64(1<<62)/float64(time.Second) {
			return v
		}
		d, step := time.Duration(f*float64(time.Second)), unit
		if step < time.Millisecond && d >= time.Millisecond {
			step = time.Millisecond
		}
		return d.Round(step).String()
	}
}

// bytesText prints a byte count as 512 B, 3.4 KiB or 180 KiB.
func bytesText(v any) any {
	f, ok := number(v)
	if !ok {
		return v
	}
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	i := 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	if i == 0 || f >= 10 {
		return fmt.Sprintf("%.0f %s", f, units[i])
	}
	return strconv.FormatFloat(f, 'f', 1, 64) + " " + units[i]
}

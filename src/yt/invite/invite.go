// Package invite encodes keyless, offline invitations to join a network.
package invite

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"io"
	"net/url"

	"strings"
)

const prefix = "yggtail://join/"

type Invite struct {
	V         int      `json:"v"`
	ID        string   `json:"id"`
	RootKeys  []string `json:"root_keys"`
	Bootstrap []string `json:"bootstrap"`
}

func ValidateURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 200 || !strings.Contains(raw, "://") || u.Fragment != "" || u.RawQuery != "" || (u.Scheme != "wss" && u.Path != "") {
		return errors.New("invalid bootstrap URI")
	}
	return config.ValidateEndpoint(raw, false)
}

func (i Invite) validate() error {
	if i.V != 1 || !manifest.ValidID(i.ID) {
		return errors.New("invalid invite version or network id")
	}
	if err := manifest.ValidateRoots(i.RootKeys); err != nil {
		return err
	}
	if len(i.Bootstrap) > 8 {
		return errors.New("too many bootstrap URIs")
	}
	for _, u := range i.Bootstrap {
		if err := ValidateURI(u); err != nil {
			return err
		}
	}
	return nil
}

func (i Invite) Encode() (string, error) {
	if err := i.validate(); err != nil {
		return "", err
	}
	if i.Bootstrap == nil {
		i.Bootstrap = []string{}
	}
	b, err := json.Marshal(i)
	if err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b), nil
}

func Decode(s string) (Invite, error) {
	var i Invite
	b64, ok := strings.CutPrefix(s, prefix)
	if !ok || len(b64) > 8192 {
		return i, errors.New("invalid invite format")
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(b64)
	if err != nil {
		return i, errors.New("invalid invite encoding")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&i); err != nil {
		return i, fmt.Errorf("invalid invite payload: %w", err)
	}
	if dec.Decode(new(any)) != io.EOF {
		return i, errors.New("unexpected data after invite")
	}
	return i, i.validate()
}

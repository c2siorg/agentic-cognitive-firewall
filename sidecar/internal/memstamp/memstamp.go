// Package memstamp issues and verifies memory integrity stamps.
//
// When the sidecar admits a memory write it returns a stamp for the stored
// value. The application keeps the stamp next to the value and sends it back
// when it reads the value, so the sidecar can check that the value is the one
// it admitted, under the same key, and carry the provenance it had when it was
// written: the values in it the agent had read in untrusted content.
//
// A stamp is signed with a key only the sidecar holds. It must not be the IPC
// key: the agent process holds that one, and could then sign its own stamps.
//
// Format:
//
//	acfm1.<key id>.<base64url claims JSON>.<base64url HMAC-SHA256>
//
// The MAC covers everything before the last dot.
package memstamp

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// Prefix names the stamp format and its version.
const Prefix = "acfm1"

// Limits on a stamp, so a stamp a client sends back cannot make the sidecar
// decode an unbounded document.
const (
	// MaxStampBytes is the longest stamp Verify accepts.
	MaxStampBytes = 64 << 10
	// MaxValues is the most untrusted values a stamp lists. A value with more
	// is stamped AllUntrusted instead.
	MaxValues = 256
	// MaxSources is the most sources kept per value, as in the session.
	MaxSources = 4
	// minKeyBytes is the shortest signing key accepted.
	minKeyBytes = 32
)

var (
	// ErrMalformed is returned for a stamp that does not parse.
	ErrMalformed = errors.New("memstamp: malformed stamp")
	// ErrUnknownKey is returned for a stamp signed with a key ID the sidecar
	// does not hold, for example one from before a key change.
	ErrUnknownKey = errors.New("memstamp: unknown key id")
	// ErrBadMAC is returned for a stamp whose signature does not verify.
	ErrBadMAC = errors.New("memstamp: signature does not verify")
)

var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// Source is where the agent read an untrusted value: the hook, and the tool
// for on_tool_result.
type Source struct {
	Hook string `json:"h"`
	Tool string `json:"t,omitempty"`
}

// Value is one untrusted value in the stored text, by its taint token key
// ("kind:value"), with the sources the writing session read it from.
type Value struct {
	Token   string   `json:"v"`
	Sources []Source `json:"s"`
}

// Claims is what a stamp vouches for.
type Claims struct {
	// Key is the memory key the value was written under.
	Key string `json:"k"`
	// Hash is the hex SHA-256 of the stored value.
	Hash string `json:"h"`
	// Untrusted lists the values in the stored text that the writing session
	// had read in untrusted content and nobody had vouched for.
	Untrusted []Value `json:"u,omitempty"`
	// AllUntrusted marks a value with more untrusted values than a stamp
	// lists, or written after the session stopped tracking new values: every
	// value in it is treated as untrusted when it is read.
	AllUntrusted bool `json:"a,omitempty"`
	// IssuedAt is the Unix time the stamp was issued.
	IssuedAt int64 `json:"t"`
}

// HashValue returns the hex SHA-256 of a stored value, as Claims.Hash holds it.
func HashValue(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// Stamper issues stamps with its current key and verifies stamps signed with
// the current key or a previous one.
type Stamper struct {
	current string
	keys    map[string][]byte
}

// New returns a Stamper that signs with key under keyID and also verifies
// stamps signed with the previous keys, by key ID. Every key must be at least
// 32 bytes and every key ID 1-32 characters from A-Z a-z 0-9 _ -.
func New(keyID string, key []byte, previous map[string][]byte) (*Stamper, error) {
	s := &Stamper{current: keyID, keys: map[string][]byte{}}
	if err := s.add(keyID, key); err != nil {
		return nil, err
	}
	for id, k := range previous {
		if id == keyID {
			return nil, fmt.Errorf("memstamp: previous key id %q is the current key id", id)
		}
		if err := s.add(id, k); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Stamper) add(id string, key []byte) error {
	if !keyIDPattern.MatchString(id) {
		return fmt.Errorf("memstamp: key id %q must be 1-32 characters from A-Z a-z 0-9 _ -", id)
	}
	if len(key) < minKeyBytes {
		return fmt.Errorf("memstamp: key %q is %d bytes, need at least %d", id, len(key), minKeyBytes)
	}
	s.keys[id] = append([]byte(nil), key...)
	return nil
}

// KeyID returns the ID of the key new stamps are signed with.
func (s *Stamper) KeyID() string { return s.current }

// Issue signs c and returns the stamp.
func (s *Stamper) Issue(c Claims) (string, error) {
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	head := Prefix + "." + s.current + "." + base64.RawURLEncoding.EncodeToString(body)
	return head + "." + base64.RawURLEncoding.EncodeToString(mac(s.keys[s.current], head)), nil
}

// Verify checks stamp's signature and returns its claims. It does not compare
// the claims with a value: the caller checks Key and Hash.
func (s *Stamper) Verify(stamp string) (Claims, error) {
	var c Claims
	if len(stamp) > MaxStampBytes {
		return c, ErrMalformed
	}
	parts := strings.Split(stamp, ".")
	if len(parts) != 4 || parts[0] != Prefix {
		return c, ErrMalformed
	}
	key, ok := s.keys[parts[1]]
	if !ok {
		return c, ErrUnknownKey
	}
	got, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return c, ErrMalformed
	}
	head := strings.Join(parts[:3], ".")
	if !hmac.Equal(got, mac(key, head)) {
		return c, ErrBadMAC
	}
	body, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return c, ErrMalformed
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Claims{}, ErrMalformed
	}
	if len(c.Untrusted) > MaxValues {
		return Claims{}, ErrMalformed
	}
	return c, nil
}

func mac(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// FromEnv builds the sidecar's Stamper from the environment:
//
//	ACF_MEMORY_KEY            hex-encoded signing key, at least 32 bytes
//	ACF_MEMORY_KEY_ID         its key ID (default "k1")
//	ACF_MEMORY_PREVIOUS_KEYS  older keys still accepted on reads, as
//	                          comma-separated id:hex pairs
//
// With no ACF_MEMORY_KEY it generates a random key for this process and
// reports ephemeral, so stamps stop verifying when the sidecar restarts. The
// memory key must differ from ACF_HMAC_KEY, which the agent process holds.
func FromEnv() (s *Stamper, ephemeral bool, err error) {
	raw := os.Getenv("ACF_MEMORY_KEY")
	if raw == "" {
		key := make([]byte, minKeyBytes)
		if _, err := rand.Read(key); err != nil {
			return nil, false, err
		}
		id := make([]byte, 4)
		if _, err := rand.Read(id); err != nil {
			return nil, false, err
		}
		s, err := New("eph-"+hex.EncodeToString(id), key, nil)
		return s, true, err
	}
	key, err := hex.DecodeString(raw)
	if err != nil {
		return nil, false, errors.New("memstamp: ACF_MEMORY_KEY is not valid hex: " + err.Error())
	}
	ipc, ipcErr := hex.DecodeString(os.Getenv("ACF_HMAC_KEY"))
	isIPCKey := func(k []byte) bool { return ipcErr == nil && len(ipc) > 0 && hmac.Equal(ipc, k) }
	if isIPCKey(key) {
		return nil, false, errors.New("memstamp: ACF_MEMORY_KEY must differ from ACF_HMAC_KEY; " +
			"the agent process holds the IPC key and could sign its own stamps")
	}
	id := os.Getenv("ACF_MEMORY_KEY_ID")
	if id == "" {
		id = "k1"
	}
	previous := map[string][]byte{}
	if p := strings.TrimSpace(os.Getenv("ACF_MEMORY_PREVIOUS_KEYS")); p != "" {
		for _, pair := range strings.Split(p, ",") {
			pid, phex, ok := strings.Cut(strings.TrimSpace(pair), ":")
			if !ok {
				return nil, false, fmt.Errorf("memstamp: ACF_MEMORY_PREVIOUS_KEYS entry %q is not id:hex", pair)
			}
			pkey, err := hex.DecodeString(phex)
			if err != nil {
				return nil, false, fmt.Errorf("memstamp: previous key %q is not valid hex", pid)
			}
			if isIPCKey(pkey) {
				// A stamp under a previous key still verifies, so the same
				// rule holds for every key the sidecar accepts.
				return nil, false, fmt.Errorf("memstamp: previous key %q must differ from ACF_HMAC_KEY", pid)
			}
			previous[pid] = pkey
		}
	}
	s, err = New(id, key, previous)
	return s, false, err
}

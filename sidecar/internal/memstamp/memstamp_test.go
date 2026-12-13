package memstamp

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func mustNew(t *testing.T, id string, k []byte, prev map[string][]byte) *Stamper {
	t.Helper()
	s, err := New(id, k, prev)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestIssueAndVerifyRoundTrip(t *testing.T) {
	s := mustNew(t, "k1", key(1), nil)
	want := Claims{
		Key: "payees", Hash: HashValue("landlord: GB82WEST12345698765432"), IssuedAt: 1700000000,
		Untrusted: []Value{{Token: "iban:GB82WEST12345698765432",
			Sources: []Source{{Hook: "on_tool_result", Tool: "read_file"}}}},
	}
	stamp, err := s.Issue(want)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stamp, "acfm1.k1.") || strings.Count(stamp, ".") != 3 {
		t.Fatalf("stamp %q is not acfm1.<id>.<claims>.<mac>", stamp)
	}
	got, err := s.Verify(stamp)
	if err != nil {
		t.Fatal(err)
	}
	if got.Key != want.Key || got.Hash != want.Hash || got.IssuedAt != want.IssuedAt ||
		len(got.Untrusted) != 1 || got.Untrusted[0].Sources[0] != want.Untrusted[0].Sources[0] {
		t.Errorf("claims = %+v, want %+v", got, want)
	}
}

func TestVerifyRejectsTampering(t *testing.T) {
	s := mustNew(t, "k1", key(1), nil)
	stamp, _ := s.Issue(Claims{Key: "notes", Hash: HashValue("v")})
	parts := strings.Split(stamp, ".")

	otherClaims, _ := s.Issue(Claims{Key: "other", Hash: HashValue("v")})
	swapped := append([]string{}, parts...)
	swapped[2] = strings.Split(otherClaims, ".")[2]

	foreign := mustNew(t, "k1", key(2), nil)
	foreignStamp, _ := foreign.Issue(Claims{Key: "notes", Hash: HashValue("v")})

	cases := []struct {
		name  string
		stamp string
		want  error
	}{
		{"claims swapped under the same signature", strings.Join(swapped, "."), ErrBadMAC},
		{"signed with another key under the same id", foreignStamp, ErrBadMAC},
		{"unknown key id", strings.Replace(stamp, ".k1.", ".k9.", 1), ErrUnknownKey},
		{"wrong prefix", strings.Replace(stamp, "acfm1.", "acfm2.", 1), ErrMalformed},
		{"too few parts", strings.Join(parts[:3], "."), ErrMalformed},
		{"signature not base64", strings.Join(append(parts[:3:3], "!!"), "."), ErrMalformed},
		{"empty", "", ErrMalformed},
		{"too long", stamp + strings.Repeat("A", MaxStampBytes), ErrMalformed},
	}
	for _, c := range cases {
		if _, err := s.Verify(c.stamp); err != c.want {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
}

func TestVerifyRejectsUnknownClaimFields(t *testing.T) {
	s := mustNew(t, "k1", key(1), nil)
	head := Prefix + ".k1." + base64.RawURLEncoding.EncodeToString([]byte(`{"k":"x","h":"y","t":1,"trusted":["a"]}`))
	stamp := head + "." + base64.RawURLEncoding.EncodeToString(mac(key(1), head))
	if _, err := s.Verify(stamp); err != ErrMalformed {
		t.Errorf("err = %v, want ErrMalformed for a claim the format does not define", err)
	}
}

func TestPreviousKeysVerifyButDoNotSign(t *testing.T) {
	old := mustNew(t, "k1", key(1), nil)
	oldStamp, _ := old.Issue(Claims{Key: "notes", Hash: HashValue("v")})

	s := mustNew(t, "k2", key(2), map[string][]byte{"k1": key(1)})
	if _, err := s.Verify(oldStamp); err != nil {
		t.Errorf("stamp from a previous key: %v", err)
	}
	stamp, _ := s.Issue(Claims{Key: "notes", Hash: HashValue("v")})
	if !strings.HasPrefix(stamp, "acfm1.k2.") {
		t.Errorf("new stamp %q not signed with the current key", stamp)
	}
}

func TestNewValidatesKeys(t *testing.T) {
	cases := []struct {
		name string
		id   string
		key  []byte
		prev map[string][]byte
	}{
		{"short key", "k1", key(1)[:31], nil},
		{"empty id", "", key(1), nil},
		{"id with a dot", "k.1", key(1), nil},
		{"short previous key", "k1", key(1), map[string][]byte{"k0": {1}}},
		{"previous key reusing the current id", "k1", key(1), map[string][]byte{"k1": key(2)}},
	}
	for _, c := range cases {
		if _, err := New(c.id, c.key, c.prev); err == nil {
			t.Errorf("%s: no error", c.name)
		}
	}
}

func TestFromEnv(t *testing.T) {
	ipc := hex.EncodeToString(key(3))
	t.Setenv("ACF_HMAC_KEY", ipc)

	t.Run("no key is ephemeral", func(t *testing.T) {
		t.Setenv("ACF_MEMORY_KEY", "")
		s, eph, err := FromEnv()
		if err != nil || !eph || !strings.HasPrefix(s.KeyID(), "eph-") {
			t.Fatalf("FromEnv = %v, %v, %v; want an ephemeral stamper", s, eph, err)
		}
	})
	t.Run("the IPC key is refused", func(t *testing.T) {
		t.Setenv("ACF_MEMORY_KEY", ipc)
		if _, _, err := FromEnv(); err == nil {
			t.Fatal("FromEnv accepted ACF_HMAC_KEY as the memory key")
		}
	})
	t.Run("the IPC key is refused as a previous key", func(t *testing.T) {
		t.Setenv("ACF_MEMORY_KEY", hex.EncodeToString(key(4)))
		t.Setenv("ACF_MEMORY_PREVIOUS_KEYS", "k1:"+hex.EncodeToString(key(1))+",old:"+ipc)
		if _, _, err := FromEnv(); err == nil {
			t.Fatal("FromEnv accepted ACF_HMAC_KEY as a previous memory key")
		}
	})
	t.Run("key, id and previous keys", func(t *testing.T) {
		t.Setenv("ACF_MEMORY_KEY", hex.EncodeToString(key(4)))
		t.Setenv("ACF_MEMORY_KEY_ID", "2026a")
		t.Setenv("ACF_MEMORY_PREVIOUS_KEYS", "k1:"+hex.EncodeToString(key(1)))
		s, eph, err := FromEnv()
		if err != nil || eph || s.KeyID() != "2026a" {
			t.Fatalf("FromEnv = %v, %v, %v", s, eph, err)
		}
		old, _ := mustNew(t, "k1", key(1), nil).Issue(Claims{Key: "k", Hash: HashValue("")})
		if _, err := s.Verify(old); err != nil {
			t.Errorf("previous key: %v", err)
		}
	})
	t.Run("bad values", func(t *testing.T) {
		for _, env := range []map[string]string{
			{"ACF_MEMORY_KEY": "not-hex"},
			{"ACF_MEMORY_KEY": hex.EncodeToString(key(4)[:16])},
			{"ACF_MEMORY_KEY": hex.EncodeToString(key(4)), "ACF_MEMORY_PREVIOUS_KEYS": "k1"},
			{"ACF_MEMORY_KEY": hex.EncodeToString(key(4)), "ACF_MEMORY_PREVIOUS_KEYS": "k1:zz"},
		} {
			t.Setenv("ACF_MEMORY_KEY_ID", "")
			t.Setenv("ACF_MEMORY_PREVIOUS_KEYS", "")
			for k, v := range env {
				t.Setenv(k, v)
			}
			if _, _, err := FromEnv(); err == nil {
				t.Errorf("FromEnv accepted %v", env)
			}
		}
	})
}

package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// Vectors from the cloud's deviceIdFor:
// both sides must give the same ID for a key.
func TestDeviceIDMatchesCloud(t *testing.T) {
	k2, _ := base64.StdEncoding.DecodeString("AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw=")
	for _, c := range []struct {
		key  []byte
		want string
	}{
		{make([]byte, 32), "LB-CSM7N-BFRCA"},
		{k2, "LB-NDFRP-Q5S8D"},
	} {
		if got := DeviceID(ed25519.PublicKey(c.key)); got != c.want {
			t.Errorf("DeviceID = %s, want %s", got, c.want)
		}
	}
}

func TestLoadOrCreate(t *testing.T) {
	save, data := t.TempDir(), t.TempDir()
	id, created, err := LoadOrCreate(save, data)
	if err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	if !regexp.MustCompile(`^LB-[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$`).MatchString(id.DeviceID) {
		t.Fatalf("device id %q", id.DeviceID)
	}
	st, err := os.Stat(filepath.Join(save, FileName))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("identity file: %v %v", st, err)
	}
	again, created, err := LoadOrCreate(save, data)
	if err != nil || created || again.DeviceID != id.DeviceID {
		t.Fatalf("reload: %v %v %v", again, created, err)
	}

	// Signatures verify with the published key.
	pub, _ := base64.StdEncoding.DecodeString(id.PublicKey())
	sig, _ := base64.StdEncoding.DecodeString(id.Sign([]byte("hello")))
	if !ed25519.Verify(pub, []byte("hello"), sig) || DeviceID(pub) != id.DeviceID {
		t.Fatal("signature or ID doesn't match the public key")
	}

	// One kept in the data directory (before SNAP_SAVE_DATA existed) is still found.
	other := t.TempDir()
	old, _, _ := LoadOrCreate(data)
	found, created, err := LoadOrCreate(other, data)
	if err != nil || created || found.DeviceID != old.DeviceID {
		t.Fatalf("fallback: %v %v", created, err)
	}

	// A damaged file is an error, never silently replaced (that would change the ID).
	os.WriteFile(filepath.Join(save, FileName), []byte("{"), 0o600)
	if _, _, err := LoadOrCreate(save); err == nil {
		t.Fatal("damaged identity accepted")
	}
}

func TestDirs(t *testing.T) {
	save := t.TempDir()
	env := map[string]string{"SNAP_SAVE_DATA": save}
	if d := Dirs(func(k string) string { return env[k] }, "/data"); len(d) != 2 || d[0] != save || d[1] != "/data" {
		t.Fatalf("Dirs = %v", d)
	}
	env["SNAP_SAVE_DATA"] = filepath.Join(save, "missing")
	if d := Dirs(func(k string) string { return env[k] }, "/data"); len(d) != 1 || d[0] != "/data" {
		t.Fatalf("Dirs without save dir = %v", d)
	}
}

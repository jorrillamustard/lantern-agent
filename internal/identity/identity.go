// Package identity is a Lantern device's own key. The
// bridge makes an Ed25519 key pair on first start; the private half never
// leaves the device. The factory registers the public half with the cloud,
// and the device signs its check-ins with it, so it can be claimed into a site
// and get a new cloud token without anyone typing a code on it.
package identity

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// FileName is the identity's file in its directory.
const FileName = "identity.json"

// crockford is base32 without I, L, O or U. The cloud uses the same alphabet.
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

type Identity struct {
	DeviceID string
	key      ed25519.PrivateKey
	// On a Lantern box the agent holds the key (agent.go).
	agent *agentClient
	pub   string
}

type file struct {
	Seed string `json:"seed"` // the private key's 32-byte seed, base64
}

// DeviceID is the ID for a public key: 50 bits of its SHA-256 as 10 Crockford
// base32 characters, "LB-XXXXX-XXXXX". It must match the cloud's deviceIdFor
// bit for bit.
func DeviceID(pub ed25519.PublicKey) string {
	d := sha256.Sum256(pub)
	var b [8]byte
	copy(b[1:], d[:7]) // the first 56 bits
	bits := binary.BigEndian.Uint64(b[:]) >> 6
	out := make([]byte, 10)
	for i := 9; i >= 0; i-- {
		out[i] = crockford[bits&31]
		bits >>= 5
	}
	return "LB-" + string(out[:5]) + "-" + string(out[5:])
}

func fromSeed(seed []byte) *Identity {
	k := ed25519.NewKeyFromSeed(seed)
	return &Identity{DeviceID: DeviceID(k.Public().(ed25519.PublicKey)), key: k}
}

// PublicKey is the raw public key, base64 (what the factory registers).
func (id *Identity) PublicKey() string {
	if id.agent != nil {
		return id.pub
	}
	return base64.StdEncoding.EncodeToString(id.key.Public().(ed25519.PublicKey))
}

// Sign signs exactly these bytes; base64, for the X-Lantern-Signature header.
func (id *Identity) Sign(msg []byte) string {
	if id.agent != nil {
		return id.signAgent(msg)
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(id.key, msg))
}

// Load reads the identity in dir; (nil, nil) if there is none.
func Load(dir string) (*Identity, error) {
	path := filepath.Join(dir, FileName)
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	seed, err := base64.StdEncoding.DecodeString(f.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s: not a valid key", path)
	}
	return fromSeed(seed), nil
}

// LoadOrCreate finds the identity in the first of dirs that has one, or makes
// a new one in dirs[0]. created is true if it was made now. A file that is
// there but unreadable is an error, never replaced: that would change the
// device's ID and orphan its registration.
func LoadOrCreate(dirs ...string) (id *Identity, created bool, err error) {
	if len(dirs) == 0 {
		return nil, false, errors.New("identity: no directory")
	}
	for _, d := range dirs {
		if d == "" {
			continue
		}
		if id, err := Load(d); err != nil || id != nil {
			return id, false, err
		}
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, false, err
	}
	b, _ := json.MarshalIndent(file{Seed: base64.StdEncoding.EncodeToString(seed)}, "", "  ")
	if err := os.MkdirAll(dirs[0], 0o700); err != nil {
		return nil, false, err
	}
	path := filepath.Join(dirs[0], FileName)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return nil, false, err
	}
	// Link, not rename: if another process made one meanwhile, keep theirs.
	if err := os.Link(tmp, path); err != nil {
		os.Remove(tmp)
		if errors.Is(err, os.ErrExist) {
			id, err := Load(dirs[0])
			return id, false, err
		}
		return nil, false, err
	}
	os.Remove(tmp)
	return fromSeed(seed), true, nil
}

// Dirs is where to keep the identity, best first. On Ubuntu Core,
// $SNAP_SAVE_DATA survives a factory reset from recovery mode, so the device
// keeps its ID (and its registration) and only its claim resets. Elsewhere, the
// bridge's data directory.
func Dirs(getenv func(string) string, dataDir string) []string {
	var out []string
	if s := getenv("SNAP_SAVE_DATA"); s != "" {
		if st, err := os.Stat(s); err == nil && st.IsDir() {
			out = append(out, s)
		}
	}
	return append(out, dataDir)
}

// PiSerial is the Raspberry Pi's board serial (for inventory and RMA), or "".
func PiSerial() string {
	for _, p := range []string{"/sys/firmware/devicetree/base/serial-number", "/proc/device-tree/serial-number"} {
		if b, err := os.ReadFile(p); err == nil {
			return strings.Trim(string(b), "\x00 \n")
		}
	}
	return ""
}

// Secret is a value only this key can make, for label (e.g. the box's setup
// Wi-Fi password): stable for the device, so the factory prints it once.
// Nil for an agent-held key.
func (id *Identity) Secret(label string) []byte {
	if id.key == nil {
		return nil
	}
	mac := hmac.New(sha256.New, id.key.Seed())
	mac.Write([]byte("lantern:" + label))
	return mac.Sum(nil)
}

// ID is the device ID (for uplink.Signer).
func (id *Identity) ID() string { return id.DeviceID }

package account

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func hexs(b []byte) string { return hex.EncodeToString(b) }

func TestGoldenADI(t *testing.T) {
	var encSeed, secondary []byte
	if stateDir := os.Getenv("GOLDEN_STATE"); stateDir != "" {
		if raw, err := os.ReadFile(filepath.Join(stateDir, "device.json")); err == nil {
			if prof, err := UnmarshalDeviceProfile(raw); err == nil {
				encSeed = prof.State.EncryptedSeed
				secondary = prof.State.Secondary
			}
		}
	}
	if len(encSeed) != 32 {
		encSeed = make([]byte, 32)
		for i := range encSeed {
			encSeed[i] = byte((i*29 + 11) & 0xff)
		}
	}
	if len(secondary) != 272 {
		secondary = make([]byte, 272)
		for i := range secondary {
			secondary[i] = byte((i*47 + 3) & 0xff)
		}
	}

	prof := &DeviceProfile{
		State: StateBody{
			Profile:       ProfileStore,
			ProfileData:   make([]byte, 60),
			EncryptedSeed: encSeed,
			Secondary:     secondary,
		},
	}
	seed, err := prof.State.Seed()
	if err != nil {
		t.Fatal(err)
	}
	dk, err := prof.DeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	const ts = int64(1700000000)
	otp, err := prof.OTPHeader(ts)
	if err != nil {
		t.Fatal(err)
	}

	doc := map[string]any{
		"vector": map[string]string{
			"encryptedSeed": hexs(encSeed),
			"seed":          hexs(seed),
			"secondary":     hexs(secondary),
			"deviceKey":     hexs(dk),
			"time":          "1700000000",
			"otp":           otp,
		},
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(filepath.Join(os.Getenv("GOLDEN_OUT"), "adi.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

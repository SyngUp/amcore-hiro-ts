package fairplay

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type goldenReader struct {
	i    int
	seed int
}

func (g *goldenReader) Read(p []byte) (int, error) {
	for k := range p {
		p[k] = byte((g.i*31 + g.seed*17 + 7) & 0xff)
		g.i++
	}
	return len(p), nil
}

func TestGoldenFairPlay(t *testing.T) {
	r2 := make([]byte, 21)
	for i := range r2 {
		r2[i] = byte((i*13 + 5) & 0xff)
	}
	dask, err := dFunc(r2)
	if err != nil {
		t.Fatal(err)
	}

	skr1, integrity, err := buildSessionKeyR1(r2, sessionKeyR1Params{
		HU:   deriveHUFromConfig(""),
		Rand: &goldenReader{seed: 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := verifySessionKeyR1(r2, skr1, integrity)
	if err != nil {
		t.Fatal(err)
	}

	in60 := make([]byte, 60)
	for i := range in60 {
		in60[i] = byte((i*19 + 1) & 0xff)
	}
	mid18 := make([]byte, 18)
	for i := range mid18 {
		mid18[i] = byte((i*23 + 9) & 0xff)
	}
	sbsTrack, err := GenerateSBSync(123456789012, SyncTypeTrack, in60, mid18, &SBSyncOptions{
		Timestamp: 1700000000,
		Rand:      &goldenReader{seed: 7},
	})
	if err != nil {
		t.Fatal(err)
	}
	sbsLease, err := GenerateSBSync(123456789012, SyncTypeLease, in60, mid18, &SBSyncOptions{
		Timestamp: 1700000000,
		Rand:      &goldenReader{seed: 9},
	})
	if err != nil {
		t.Fatal(err)
	}

	doc := map[string]any{
		"r2":           hex.EncodeToString(r2),
		"dask":         hex.EncodeToString(dask),
		"skrSeed":      3,
		"sessionKeyR1": hex.EncodeToString(skr1),
		"sk":           hex.EncodeToString(dec.SK),
		"r1":           hex.EncodeToString(dec.R1),
		"integrity":    hex.EncodeToString(integrity),
		"in60":         hex.EncodeToString(in60),
		"mid18":        hex.EncodeToString(mid18),
		"sbsTrack":     hex.EncodeToString(sbsTrack),
		"sbsLease":     hex.EncodeToString(sbsLease),
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(filepath.Join(os.Getenv("GOLDEN_OUT"), "fairplay.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

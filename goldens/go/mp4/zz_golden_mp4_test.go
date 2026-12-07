package mp4

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func makeBox(typ string, body []byte) []byte {
	out := make([]byte, 8+len(body))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(out)))
	copy(out[4:8], typ)
	copy(out[8:], body)
	return out
}

func TestGoldenMP4(t *testing.T) {
	outDir := os.Getenv("GOLDEN_OUT")
	if outDir == "" {
		t.Skip("GOLDEN_OUT not set")
	}

	// Build a realistic ISO/IEC 14496-12 ludt box with both tlou (v0) and alou (v1 with 2 sets).
	// tlou v0: version=0, flags=0, ids=0, truePeak=640 (20 - 20 = 0 dBFS => peak=1.0), count=1, [method=1, val=191 => -57.75+47.75=-10.0 LKFS]
	tlouPayload := []byte{
		0, 0, 0, 0, // version/flags
		0x00, 0x00, // ids (downmix=0, drc=0)
		0x00, 0x02, 0x80, // samplePeak=0, truePeak=640 (0x280)
		0x00, // reserved/method count padding? Wait: byte 5 is measurement_system/reliability, byte 6 is count
		0x01, // count = 1
		0x01, 191, 0x00, // programLoudness=1, val=191 (-10.0 LKFS)
	}
	// alou v1: 2 sets; set 0 has eq=1 (skipped), set 1 has eq=0, samplePeak=672 (-1 dBFS), lkfs val=183 (-12.0 LKFS)
	alouPayload := []byte{
		1, 0, 0, 0, // version=1
		0x02, // sets=2
		// set 0 (eq=1 -> skipped)
		0x01,
		0x00, 0x00,
		0x00, 0x02, 0x80,
		0x00, 0x01,
		0x01, 200, 0x00,
		// set 1 (eq=0 -> selected)
		0x00,
		0x00, 0x00,
		0x2a, 0x00, 0x00, // samplePeak = 0x2a0 = 672 (-1.0 dBFS), truePeak = 0
		0x00, 0x01,
		0x01, 183, 0x00, // -57.75 + 0.25*183 = -12.0 LKFS
	}

	ludt := makeBox("ludt", append(makeBox("alou", alouPayload), makeBox("tlou", tlouPayload)...))
	head := makeBox("moov", makeBox("trak", makeBox("udta", ludt)))
	loud, ok := ReadLoudness(head)

	alacSamples := [][]byte{
		{0x20, 0x00, 0x00, 0x10}, // CPE inst 0, unused 0 -> true
		{0x00, 0x00, 0x1f, 0xaa}, // SCE inst 0, unused 0 -> true
		{0x20, 0x00, 0x20, 0x00}, // unused != 0 -> false
		{0x40, 0x00, 0x00, 0x00}, // element 2 -> false
		{0x22, 0x00, 0x00, 0x00}, // instance 1 -> false
		{0x20, 0x00},             // too short -> false
	}
	aacSamples := [][]byte{
		{0x21, 0x10}, // CPE inst 0 -> true
		{0x00, 0xff}, // SCE inst 0 -> true
		{0x40, 0x00}, // element 2 -> false
		{0x22, 0x00}, // instance 1 -> false
		{},           // empty -> false
	}

	type sampleCheck struct {
		B64 string `json:"b64"`
		OK  bool   `json:"ok"`
	}
	alacChecks := make([]sampleCheck, len(alacSamples))
	for i, s := range alacSamples {
		alacChecks[i] = sampleCheck{B64: base64.StdEncoding.EncodeToString(s), OK: PlausibleALAC(s)}
	}
	aacChecks := make([]sampleCheck, len(aacSamples))
	for i, s := range aacSamples {
		aacChecks[i] = sampleCheck{B64: base64.StdEncoding.EncodeToString(s), OK: PlausibleAAC(s)}
	}

	doc := map[string]any{
		"loudnessHeadB64": base64.StdEncoding.EncodeToString(head),
		"loudnessOk":      ok,
		"loudness": map[string]any{
			"lkfs":           loud.LKFS,
			"peak":           loud.Peak,
			"gainDb":         loud.SoundCheckGain(),
			"albumLkfs":      loud.Album.LKFS,
			"albumPeak":      loud.Album.Peak,
			"albumGainDb":    loud.AlbumSoundCheckGain(),
		},
		"plausibleALAC": alacChecks,
		"plausibleAAC":  aacChecks,
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "mp4.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

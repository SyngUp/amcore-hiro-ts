package plist

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGoldenPlist(t *testing.T) {
	doc := map[string]any{
		"guid":    "ABC<&>\"'\t\n",
		"attempt": "1",
		"n":       int64(-42),
		"u":       uint64(18446744073709551615),
		"f":       1.5,
		"b":       true,
		"c":       false,
		"data":    []byte("0123456789012345678901234567890123456789012345678901234567890123456789"),
		"arr":     []any{"x", int64(1), map[string]any{}},
		"empty":   []any{},
		"nested":  map[string]any{"z": "1", "a": "2"},
		"date":    time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC),
	}
	raw, err := MarshalXML(doc)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]string{"xml": string(raw)})
	if err := os.WriteFile(filepath.Join(os.Getenv("GOLDEN_OUT"), "plist.json"), out, 0o600); err != nil {
		t.Fatal(err)
	}
}

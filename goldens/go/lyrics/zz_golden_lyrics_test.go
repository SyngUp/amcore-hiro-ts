package lyrics

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const sampleTTML = `<?xml version="1.0" encoding="UTF-8"?>
<tt xmlns="http://www.w3.org/ns/ttml"
    xmlns:itunes="http://music.apple.com/lyric-ttml-internal"
    xmlns:ttm="http://www.w3.org/ns/ttml#metadata"
    itunes:timing="Word" xml:lang="ja">
  <head>
    <metadata>
      <ttm:agent type="person" xml:id="v1"/>
      <ttm:agent type="person" xml:id="v2"/>
      <ttm:agent type="group" xml:id="v1000"/>
      <itunes:metadata>
        <songwriters><songwriter>Kenshi Yonezu</songwriter></songwriters>
        <translations>
          <translation type="subtitle" xml:lang="zh-Hans">
            <text for="L1">你好世界</text>
            <text for="L2">再见了</text>
          </translation>
        </translations>
        <transliterations>
          <transliteration xml:lang="ja-Latn">
            <text for="L1"><span begin="00:01.000" end="00:01.500">ko</span><span begin="00:01.500" end="00:02.000">nnichiwa</span></text>
          </transliteration>
        </transliterations>
      </itunes:metadata>
    </metadata>
  </head>
  <body>
    <div>
      <p begin="00:01.000" end="00:03.500" ttm:agent="v1" itunes:key="L1">
        <span begin="00:01.000" end="00:01.500">こん</span><span begin="00:01.500" end="00:02.000">にちは</span>
        <span ttm:role="x-bg">(<span begin="00:02.200" end="00:03.000">世界</span>)</span>
      </p>
      <p begin="00:04.000" end="00:06.250" ttm:agent="v2" itunes:key="L2">さようなら</p>
    </div>
  </body>
</tt>`

func TestGoldenLyrics(t *testing.T) {
	doc, err := ParseTTML(sampleTTML)
	if err != nil {
		t.Fatal(err)
	}
	lrcPlain, err := FormatLRC(doc, LRCOptions{})
	if err != nil {
		t.Fatal(err)
	}
	lrcWordTr, err := FormatLRC(doc, LRCOptions{
		WordTiming:    true,
		Translation:   true,
		Pronunciation: true,
		Language:      "zh",
	})
	if err != nil {
		t.Fatal(err)
	}
	resolved := ResolveLines(doc, "zh")
	type outLine struct {
		Key           string `json:"key"`
		Agent         string `json:"agent"`
		Other         bool   `json:"other"`
		AtMs          int64  `json:"atMs"`
		EndMs         int64  `json:"endMs"`
		Text          string `json:"text"`
		Translation   string `json:"translation"`
		Pronunciation string `json:"pronunciation"`
		Sung          bool   `json:"sung"`
		WordCount     int    `json:"wordCount"`
		BehindCount   int    `json:"behindCount"`
	}
	var rl []outLine
	for _, r := range resolved {
		rl = append(rl, outLine{
			Key:           r.Key,
			Agent:         r.Agent,
			Other:         r.Other,
			AtMs:          r.At.Milliseconds(),
			EndMs:         r.End.Milliseconds(),
			Text:          r.Text,
			Translation:   r.Translation,
			Pronunciation: r.Pronunciation,
			Sung:          r.Sung,
			WordCount:     len(r.Words),
			BehindCount:   len(r.Behind),
		})
	}
	out := map[string]any{
		"ttml":        sampleTTML,
		"timing":      string(doc.Timing),
		"language":    doc.Language,
		"songwriters": doc.Songwriters,
		"lrcPlain":    lrcPlain,
		"lrcWordTr":   lrcWordTr,
		"detected":    DetectLanguage(resolved),
		"resolved":    rl,
	}
	raw, _ := json.MarshalIndent(out, "", "  ")
	if err := os.WriteFile(filepath.Join(os.Getenv("GOLDEN_OUT"), "lyrics.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

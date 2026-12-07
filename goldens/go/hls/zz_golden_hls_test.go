package hls

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const goldenMaster = `#EXTM3U
#EXT-X-VERSION:7
#EXT-X-INDEPENDENT-SEGMENTS
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="audio-alac-stereo-44100-16",NAME="ALAC",CHANNELS="2",SAMPLE-RATE="44100",BIT-DEPTH="16"
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="audio-alac-stereo-192000-24",NAME="ALAC",CHANNELS="2"
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="audio-stereo-256",NAME="AAC",CHANNELS="2"
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="audio-atmos-2768",NAME="Atmos",CHANNELS="16/JOC"
#EXT-X-STREAM-INF:BANDWIDTH=1200000,AVERAGE-BANDWIDTH=1100000,CODECS="alac",AUDIO="audio-alac-stereo-44100-16"
alac/44/P1.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=5200000,CODECS="alac",AUDIO="audio-alac-stereo-192000-24"
https://aod.example.com/alac/192/P1.m3u8?x=1
#EXT-X-STREAM-INF:BANDWIDTH=280000,CODECS="mp4a.40.2",AUDIO="audio-stereo-256"
../aac/256.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=2900000,CODECS="ec-3",AUDIO="audio-atmos-2768"
atmos.m3u8
`

const goldenMedia = `#EXTM3U
#EXT-X-TARGETDURATION:19
#EXT-X-VERSION:7
#EXT-X-MEDIA-SEQUENCE:0
#EXT-X-PLAYLIST-TYPE:VOD
#EXT-X-MAP:URI="P1_A.mp4",BYTERANGE="1024@0"
#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://itunes.apple.com/P000000000/s1/e1",KEYFORMAT="com.apple.streamingkeydelivery",KEYFORMATVERSIONS="1"
#EXT-X-KEY:METHOD=SAMPLE-AES,URI="data:text/plain;base64,AAAAOHBzc2g=",KEYFORMAT="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"
#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://itunes.apple.com/P000000000/s1/e2",KEYFORMAT="com.apple.streamingkeydelivery",KEYFORMATVERSIONS="1"
#EXTINF:18.5,
#EXT-X-BYTERANGE:500000@1024
P1_A.mp4
#EXTINF:18.5,
#EXT-X-BYTERANGE:400000
P1_A.mp4
#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://itunes.apple.com/P000000000/s1/e3",KEYFORMAT="com.apple.streamingkeydelivery"
#EXTINF:3.25,
#EXT-X-BYTERANGE:12345
P1_A.mp4
#EXT-X-ENDLIST
`

func TestGoldenHLS(t *testing.T) {
	base := "https://aod-ssl.itunes.apple.com/itunes-assets/HLS/a/b/P1.m3u8"
	variants := ParseAudioMaster(goldenMaster, base)
	sel := map[string]any{}
	for _, c := range []struct {
		name  string
		codec string
		opts  SelectOptions
	}{
		{"alac", "alac", SelectOptions{}},
		{"lossless", "alac", SelectOptions{MaxSampleRate: 48000, MaxBitDepth: 24}},
		{"aac", "aac", SelectOptions{}},
		{"atmos", "atmos", SelectOptions{}},
		{"he", "he", SelectOptions{}},
	} {
		v, err := SelectAudioVariant(variants, c.codec, c.opts)
		if err != nil {
			sel[c.name] = map[string]string{"error": err.Error()}
		} else {
			sel[c.name] = v
		}
	}
	media, err := ParseMediaPlaylist(goldenMedia, base)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"base": base, "master": goldenMaster, "mediaBody": goldenMedia,
		"variants": variants, "select": sel, "media": media,
	})
	if err := os.WriteFile(filepath.Join(os.Getenv("GOLDEN_OUT"), "hls.json"), out, 0o600); err != nil {
		t.Fatal(err)
	}
}

package evidence

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"strings"
	"testing"
)

func TestCropSentinelBottomPNGRejectsAllSentinelPlaceholder(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 40, 20))
	sentinel := color.RGBA{0xff, 0, 0xff, 0xff}
	for y := 0; y < 20; y++ {
		for x := 0; x < 40; x++ {
			img.Set(x, y, sentinel)
		}
	}
	var raw bytes.Buffer
	if err := png.Encode(&raw, img); err != nil {
		t.Fatal(err)
	}
	_, err := cropSentinelBottomPNG(raw.Bytes())
	if err == nil || !strings.Contains(err.Error(), "sentinel background") {
		t.Fatalf("all-sentinel screenshot error = %v, want blank-content error", err)
	}
}

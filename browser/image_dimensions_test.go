package browser

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"testing"
)

func TestJPEGDimensionsReadsSOFWithoutDecoding(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 320, 180))
	for y := 0; y < 180; y++ {
		for x := 0; x < 320; x++ {
			img.Set(x, y, color.RGBA{R: 1, G: 2, B: 3, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 70}); err != nil {
		t.Fatal(err)
	}
	width, height, err := jpegDimensions(buf.Bytes())
	if err != nil || width != 320 || height != 180 {
		t.Fatalf("jpegDimensions = %d x %d, %v", width, height, err)
	}
	if _, _, err := jpegDimensions([]byte("not a jpeg")); err == nil {
		t.Fatal("non-JPEG bytes accepted")
	}
}

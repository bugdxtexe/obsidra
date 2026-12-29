package server

import (
	"mime"
	"mime/multipart"
	"strings"
	"testing"
)

func TestBuildUploadMultipartCarriesFieldFilenameTypeAndContent(t *testing.T) {
	body, ctype, err := buildUploadMultipart("avatar", "probe.svg", "image/svg+xml", "<svg/>", map[string]string{"csrf": "tok"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	mediaType, params, perr := mime.ParseMediaType(ctype)
	if perr != nil || mediaType != "multipart/form-data" || params["boundary"] == "" {
		t.Fatalf("content-type = %q (%v)", ctype, perr)
	}
	r := multipart.NewReader(strings.NewReader(string(body)), params["boundary"])
	form, ferr := r.ReadForm(1 << 20)
	if ferr != nil {
		t.Fatalf("read form: %v", ferr)
	}
	if got := form.Value["csrf"]; len(got) != 1 || got[0] != "tok" {
		t.Fatalf("extra field csrf = %v", got)
	}
	files := form.File["avatar"]
	if len(files) != 1 || files[0].Filename != "probe.svg" || files[0].Header.Get("Content-Type") != "image/svg+xml" {
		t.Fatalf("file part = %+v", files)
	}
	if _, _, err := buildUploadMultipart("", "a.txt", "text/plain", "x", nil); err == nil {
		t.Fatal("empty field must be rejected")
	}
}

func TestUploadVerdicts(t *testing.T) {
	if uploadVerdict(200) != "accepted" || uploadVerdict(201) != "accepted" || uploadVerdict(403) != "rejected" || uploadVerdict(302) != "redirect" || uploadVerdict(0) != "error" {
		t.Fatal("uploadVerdict mapping changed")
	}
	if got := uploadProbeVerdict([]uploadProbeResult{{Verdict: "accepted"}, {Verdict: "rejected"}}); got != "upload_accepted_some_variants" {
		t.Fatalf("verdict = %q", got)
	}
	if got := uploadProbeVerdict([]uploadProbeResult{{Verdict: "accepted"}, {Verdict: "accepted"}}); got != "upload_accepted_all_variants" {
		t.Fatalf("verdict = %q", got)
	}
	if got := uploadProbeVerdict([]uploadProbeResult{{Verdict: "rejected"}}); got != "upload_rejected" {
		t.Fatalf("verdict = %q", got)
	}
}

func TestDefaultUploadVariantsCoverNameAndTypeMismatch(t *testing.T) {
	v := defaultUploadVariants()
	if len(v) != 4 {
		t.Fatalf("variants = %d, want 4", len(v))
	}
	names := map[string]bool{}
	for _, x := range v {
		names[x.Filename] = true
	}
	if !names["probe.svg"] || !names["probe.html"] || !names["probe.txt"] {
		t.Fatalf("variant names = %v", names)
	}
	if v[3].Filename != "probe.txt" || v[3].ContentType != "text/html" {
		t.Fatalf("type-confusion variant = %+v", v[3])
	}
}

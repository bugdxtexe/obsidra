package frida

import (
	"os"
	"strings"
	"testing"
)

func TestEmbeddedScriptsNonEmpty(t *testing.T) {
	for _, s := range All() {
		if strings.TrimSpace(s.Content) == "" {
			t.Errorf("script %s embedded empty", s.Name)
		}
		if len(s.Content) < 200 {
			t.Errorf("script %s suspiciously small (%d bytes)", s.Name, len(s.Content))
		}
	}
	if got := len(All()); got != 3 {
		t.Fatalf("All() = %d scripts, want 3", got)
	}
}

func TestScriptModes(t *testing.T) {
	if NetworkObserver.Mode != ModePassive {
		t.Errorf("network-observer mode = %q, want passive", NetworkObserver.Mode)
	}
	for _, s := range []Script{OkHttpUnpin, TrustManagerUnpin} {
		if s.Mode != ModeActive {
			t.Errorf("%s mode = %q, want active", s.Name, s.Mode)
		}
	}
	if ByName("okhttp-unpin") == nil || ByName("nope") != nil {
		t.Error("ByName lookup broken")
	}
}

func TestNetworkObserverIsPassivePort(t *testing.T) {
	c := NetworkObserver.Content
	if !strings.Contains(c, "OBSIDRA_OBSERVE:") {
		t.Error("observer must emit OBSIDRA_OBSERVE: lines")
	}
	if strings.Contains(c, "'BAIZ_OBSERVE:'") {
		t.Error("observer still emits the Biaz prefix")
	}
	// Passive contract: no TLS-bypass or mutation hooks.
	for _, banned := range []string{"CertificatePinner", "checkServerTrusted", "TrustManagerImpl", "SSLContext", "proceed()"} {
		if strings.Contains(c, banned) {
			t.Errorf("passive observer references active hook seam %q", banned)
		}
	}
	for _, seam := range []string{"java.net.URL", "okhttp3.Request$Builder"} {
		if !strings.Contains(c, seam) {
			t.Errorf("observer missing seam %q", seam)
		}
	}
}

func TestOkHttpUnpinSeams(t *testing.T) {
	c := OkHttpUnpin.Content
	for _, want := range []string{
		"okhttp3.CertificatePinner", "'check'",
		"com.android.org.conscrypt.TrustManagerImpl", "checkServerTrusted",
		"OkHostnameVerifier",
		"OBSIDRA_UNPIN:",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("okhttp-unpin missing %q", want)
		}
	}
}

func TestTrustManagerUnpinSeams(t *testing.T) {
	c := TrustManagerUnpin.Content
	for _, want := range []string{
		"javax.net.ssl.SSLContext", "'init'",
		"X509TrustManager", "registerClass",
		"setDefaultHostnameVerifier",
		"AbstractVerifier",
		"onReceivedSslError",
		"OBSIDRA_UNPIN:",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("trustmanager-unpin missing %q", want)
		}
	}
}

func TestReadmeDocumentsModesAndEvidence(t *testing.T) {
	raw, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{"Passive", "Active", "diagnostic, not plaintext evidence", "network-observer.js", "okhttp-unpin.js", "trustmanager-unpin.js"} {
		if !strings.Contains(text, want) {
			t.Errorf("README missing %q", want)
		}
	}
}

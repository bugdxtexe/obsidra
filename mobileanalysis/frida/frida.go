// Package frida embeds Obsidra's shipped Frida hook library.
//
// The scripts are data assets: they are never executed by Obsidra itself.
// An operator (or an agent driving a provisioned device) loads them with a
// version-matched Frida client against the frida-server started by
// mobile_ensure_device bootstrap_frida. See README.md in this directory for
// when each script applies and how its output may be used as evidence.
package frida

import _ "embed"

// Mode classifies a hook script by whether it changes target behavior.
type Mode string

const (
	// ModePassive scripts only observe; they never alter requests, TLS
	// validation, or app state.
	ModePassive Mode = "passive"
	// ModeActive scripts mutate app behavior (e.g. TLS unpinning). Their
	// output must not be cited as evidence of the app's own posture.
	ModeActive Mode = "active"
)

// Script is one embedded hook from the library.
type Script struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Mode    Mode   `json:"mode"`
	Content string `json:"content"`
}

//go:embed network-observer.js
var networkObserverJS string

//go:embed okhttp-unpin.js
var okhttpUnpinJS string

//go:embed trustmanager-unpin.js
var trustmanagerUnpinJS string

// NetworkObserver is the passive request-inventory observer
// (OBSIDRA_OBSERVE: lines; diagnostic only, never plaintext evidence).
var NetworkObserver = Script{
	Name:    "network-observer",
	Path:    "mobileanalysis/frida/network-observer.js",
	Mode:    ModePassive,
	Content: networkObserverJS,
}

// OkHttpUnpin bypasses OkHttp CertificatePinner and Conscrypt
// TrustManagerImpl checks for MITM capture.
var OkHttpUnpin = Script{
	Name:    "okhttp-unpin",
	Path:    "mobileanalysis/frida/okhttp-unpin.js",
	Mode:    ModeActive,
	Content: okhttpUnpinJS,
}

// TrustManagerUnpin is the generic SSLContext/X509TrustManager/hostname
// bypass for non-OkHttp stacks.
var TrustManagerUnpin = Script{
	Name:    "trustmanager-unpin",
	Path:    "mobileanalysis/frida/trustmanager-unpin.js",
	Mode:    ModeActive,
	Content: trustmanagerUnpinJS,
}

// All returns the shipped library in a stable order: passive observer first,
// then the active unpinning scripts.
func All() []Script {
	return []Script{NetworkObserver, OkHttpUnpin, TrustManagerUnpin}
}

// ByName returns the named script ("network-observer", "okhttp-unpin",
// "trustmanager-unpin") or nil.
func ByName(name string) *Script {
	for _, s := range All() {
		if s.Name == name {
			out := s
			return &out
		}
	}
	return nil
}

package server

import (
	"context"
	"errors"
	"iter"
	"strings"
	"testing"
	"time"

	"obsidra-sdk/llm"
	"obsidra/agent"
)

// TestMobileTargetFromText: the description contract — a package or APK/IPA is enough,
// while ordinary web targets and domains must never be mistaken for mobile.
func TestMobileTargetFromText(t *testing.T) {
	cases := []struct {
		text string
		want string
	}{
		{"Authorized lab: /app/data/lab/InsecureBankv2.apk on emulator-5554", "/app/data/lab/InsecureBankv2.apk"},
		{"Download https://example.com/builds/App-release.apk and test it", "https://example.com/builds/App-release.apk"},
		{"package: com.android.insecurebankv2", "com.android.insecurebankv2"},
		{"app id = com.example.paynow", "com.example.paynow"},
		{"Android app com.android.insecurebankv2 on our emulator", "com.android.insecurebankv2"},
		{"Mobile target owasp.mstg.uncrackable1 on the test device", "owasp.mstg.uncrackable1"},
		{"test https://portal.vipprefered.com and api.vipprefered.com for IDOR", ""},
		{"Find vulnerabilities in example.com web application", ""},
		{"scope: cert.portal.vipprefered.com and www-cert.playercashadvantage.com", ""},
		// K Health policy prose says "mobile application" while the table entry is a
		// hostname; patientgpt.pennmedicine.k must not become a package.
		{"| URL | patientgpt.pennmedicine.k-test.connect-visit.com | critical | yes | yes | Our mobile application is freely available", ""},
		// Live Task #4 regression (LG UPlus Bug Bounty): Korean .co.kr web domains and
		// URLs/wildcards next to "mobile applications" must never be mistaken for packages.
		{"LG UPlus mobile applications: uplus.co.kr, onsalemobile.uplus.co.kr, utvmobile.lguplus.co.kr, https://api.plasmascan.to/v1", ""},
		{"Mobile app program scope: *.portal.example.co.uk and app.shop.jp and api.company.tech", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := mobileTargetFromText(c.text); got != c.want {
			t.Errorf("mobileTargetFromText(%q) = %q, want %q", c.text, got, c.want)
		}
	}
}

// TestMaybeAutoDispatchMobileIdempotent: a task that names a mobile target gets the lane
// exactly once (marker setting), while a task without one is never dispatched.
func TestMaybeAutoDispatchMobileIdempotent(t *testing.T) {
	f := newAPIFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		ctx:           ctx,
		m:             &Manager{pg: f.pg, dir: t.TempDir()},
		chatBusy:      map[string]bool{},
		chatCancel:    map[string]context.CancelCauseFunc{},
		triggerQ:      map[string][]triggeredRun{},
		triggerActive: map[string]int{},
		triggerCfg:    map[string]triggerBehavior{},
	}
	ca := agent.NewChatAgent(mobileDispatchTestProvider{}, "test", t.TempDir(), nil, 10000)
	ca.SetNonStreaming(func() bool { return true })
	s.chatAgent = ca
	// The agent must exist: seeding also proves the earlier migrations still apply.
	s.seedMobilePentestAgent()
	cleanup := func(id string) {
		_, _ = f.pg.Exec(`DELETE FROM settings WHERE key LIKE $1`, "mobile_auto_dispatch_task_"+id+"%")
		_, _ = f.pg.Exec(`DELETE FROM conversations WHERE title LIKE $1`, "auto mobile dispatch · task#"+id+"%")
	}
	t.Cleanup(func() {
		cancel()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			s.queueMu.Lock()
			active := s.triggerActive["mobile_pentest"]
			s.queueMu.Unlock()
			s.chatMu.Lock()
			busy := len(s.chatBusy)
			s.chatMu.Unlock()
			if active == 0 && busy == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		cleanup("9901")
		cleanup("9902")
		cleanup("9903")
	})

	mobileTask := &Task{ID: "9901", Description: "Authorized lab: APK /app/data/lab/InsecureBankv2.apk on emulator-5554", Goal: ""}
	s.maybeAutoDispatchMobile(mobileTask)
	s.maybeAutoDispatchMobile(mobileTask) // a second creation path must not double-dispatch
	if v, _, _ := f.pg.GetSetting("mobile_auto_dispatch_task_9901"); v != "true" {
		t.Fatalf("auto-dispatch marker not set, got %q", v)
	}

	webTask := &Task{ID: "9902", Description: "Test https://portal.example.com for IDOR", Goal: ""}
	s.maybeAutoDispatchMobile(webTask)
	if v, _, _ := f.pg.GetSetting("mobile_auto_dispatch_task_9902"); v == "true" {
		t.Fatal("a non-mobile task was dispatched to the mobile lane")
	}

	// A dispatch that cannot be enqueued (no chat agent) must not leave a
	// permanent marker that suppresses retry after the server recovers.
	noAgent := &Server{m: &Manager{pg: f.pg}}
	noAgentTask := &Task{ID: "9903", Description: "Authorized lab: APK /app/data/lab/x.apk", Goal: ""}
	noAgent.maybeAutoDispatchMobile(noAgentTask)
	if v, _, _ := f.pg.GetSetting("mobile_auto_dispatch_task_9903"); v == "true" {
		t.Fatal("auto-dispatch marker was set even though the run was not enqueued")
	}

	explicit := &Task{ID: "9901", Description: "APK /app/data/lab/x.apk - call request_mobile_pentest yourself", Goal: ""}
	// even with the marker cleared, an explicit instruction must win
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key='mobile_auto_dispatch_task_9901'`); err != nil {
		t.Fatal(err)
	}
	s.maybeAutoDispatchMobile(explicit)
	if v, _, _ := f.pg.GetSetting("mobile_auto_dispatch_task_9901"); strings.TrimSpace(v) == "true" {
		t.Fatal("explicit request_mobile_pentest instruction was auto-dispatched anyway")
	}
}

func TestMobileTargetsFromTextExplicitScopeEntries(t *testing.T) {
	text := "In-scope assets:\n" +
		"1142114207 [APPLE_STORE_APP_ID — artifact identifier, NOT a hostname: do not derive hosts from it]\n" +
		"1257641454 [APPLE_STORE_APP_ID — artifact identifier, NOT a hostname: do not derive hosts from it]\n" +
		"1343620481 [APPLE_STORE_APP_ID — artifact identifier, NOT a hostname: do not derive hosts from it]\n" +
		"1481198245 [APPLE_STORE_APP_ID — artifact identifier, NOT a hostname: do not derive hosts from it]\n" +
		"647268330 [APPLE_STORE_APP_ID — artifact identifier, NOT a hostname: do not derive hosts from it]\n" +
		"com.grab.merchant [GOOGLE_PLAY_APP_ID — artifact identifier, NOT a hostname: do not derive hosts from it]\n" +
		"com.grabpay.merchant [GOOGLE_PLAY_APP_ID — artifact identifier, NOT a hostname: do not derive hosts from it]\n" +
		"com.grabtaxi.driver2 [GOOGLE_PLAY_APP_ID — artifact identifier, NOT a hostname: do not derive hosts from it]\n" +
		"com.grabtaxi.passenger [GOOGLE_PLAY_APP_ID — artifact identifier, NOT a hostname: do not derive hosts from it]\n" +
		"com.moveit.app.customer [GOOGLE_PLAY_APP_ID — artifact identifier, NOT a hostname: do not derive hosts from it]\n" +
		"ovo.id [GOOGLE_PLAY_APP_ID — artifact identifier, NOT a hostname: do not derive hosts from it]"
	got := mobileTargetsFromText(text)
	want := []string{
		"com.grab.merchant",
		"com.grabpay.merchant",
		"com.grabtaxi.driver2",
		"com.grabtaxi.passenger",
		"com.moveit.app.customer",
		"ovo.id",
		"https://apps.apple.com/app/id1142114207",
		"https://apps.apple.com/app/id1257641454",
		"https://apps.apple.com/app/id1343620481",
		"https://apps.apple.com/app/id1481198245",
		"https://apps.apple.com/app/id647268330",
	}
	if len(got) != len(want) {
		t.Fatalf("mobileTargetsFromText = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("mobileTargetsFromText[%d] = %q, want %q (all: %v)", i, got[i], want[i], got)
		}
	}
}

type mobileDispatchTestProvider struct{}

func (mobileDispatchTestProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, errors.New("mobile dispatch test provider")
}

func (mobileDispatchTestProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, errors.New("test expects non-streaming"))
	}
}

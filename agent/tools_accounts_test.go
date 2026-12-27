package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"obsidra-sdk/agentcore"
	"obsidra-sdk/llm"
	acperm "obsidra-sdk/permission"
	"obsidra-sdk/tool"
	"obsidra/account"
	"obsidra/db"
	"obsidra/intercept"
)

const (
	accountTestPassword  = "unit-test-password-7d557f70"
	accountTestToken     = "unit-test-provider-token-0d493313"
	accountTestOTP       = "675219"
	accountTestMessageID = "provider-controlled-message-canary-60f25252"
	accountTestLinkRule  = `https://target\.example/verify\?token=[A-Za-z0-9_-]+`
)

type fakeAccountVault struct {
	accounts     map[string]account.Account
	err          error
	panicValue   any
	revealCalls  int
	acquireCalls int
	acquireErrAt int
	acquireErr   error
	renewCalls   int
	renewErrAt   int
	renewErr     error
	releaseCalls int
	releaseErrAt int
	releaseErr   error
}

func newFakeAccountVault(records ...account.Account) *fakeAccountVault {
	v := &fakeAccountVault{accounts: map[string]account.Account{}}
	for _, record := range records {
		v.accounts[record.ID] = record
	}
	return v
}

func (v *fakeAccountVault) check() error {
	if v.panicValue != nil {
		panic(v.panicValue)
	}
	return v.err
}

func (v *fakeAccountVault) List() ([]account.PublicAccount, error) {
	if err := v.check(); err != nil {
		return nil, err
	}
	out := make([]account.PublicAccount, 0, len(v.accounts))
	for _, record := range v.accounts {
		out = append(out, record.Public())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (v *fakeAccountVault) Reveal(id string) (account.Account, error) {
	if err := v.check(); err != nil {
		return account.Account{}, err
	}
	v.revealCalls++
	record, ok := v.accounts[id]
	if !ok {
		return account.Account{}, account.ErrNotFound
	}
	return record, nil
}

func (v *fakeAccountVault) Save(record account.Account) error {
	if err := v.check(); err != nil {
		return err
	}
	if record.ID == "" {
		return errors.New("missing ID")
	}
	v.accounts[record.ID] = record
	return nil
}

func (v *fakeAccountVault) Delete(id string) error {
	if err := v.check(); err != nil {
		return err
	}
	if _, ok := v.accounts[id]; !ok {
		return account.ErrNotFound
	}
	delete(v.accounts, id)
	return nil
}

func (v *fakeAccountVault) Acquire(id, owner string, ttl time.Duration) (account.PublicAccount, error) {
	v.acquireCalls++
	if v.acquireErrAt == v.acquireCalls {
		return account.PublicAccount{}, v.acquireErr
	}
	if err := v.check(); err != nil {
		return account.PublicAccount{}, err
	}
	record, ok := v.accounts[id]
	if !ok {
		return account.PublicAccount{}, fmt.Errorf("%w: %s", account.ErrNotFound, id)
	}
	record.LeaseOwner = owner
	record.LeaseExpiresAt = time.Now().Add(ttl)
	v.accounts[id] = record
	return record.Public(), nil
}

func (v *fakeAccountVault) Renew(id, owner string, ttl time.Duration) error {
	v.renewCalls++
	if v.renewErrAt == v.renewCalls {
		return v.renewErr
	}
	if err := v.check(); err != nil {
		return err
	}
	record, ok := v.accounts[id]
	if !ok || record.LeaseOwner != owner {
		return account.ErrNotLeaseOwner
	}
	record.LeaseExpiresAt = time.Now().Add(ttl)
	v.accounts[id] = record
	return nil
}

func (v *fakeAccountVault) Release(id, owner string) error {
	v.releaseCalls++
	if v.releaseErrAt == v.releaseCalls {
		return v.releaseErr
	}
	if err := v.check(); err != nil {
		return err
	}
	record, ok := v.accounts[id]
	if !ok || record.LeaseOwner != owner {
		return account.ErrNotLeaseOwner
	}
	record.LeaseOwner = ""
	record.LeaseExpiresAt = time.Time{}
	v.accounts[id] = record
	return nil
}

func (v *fakeAccountVault) mutationAllowed(record account.Account, owner string) error {
	if record.LeaseOwner != "" && time.Now().Before(record.LeaseExpiresAt) && record.LeaseOwner != owner {
		return account.ErrLeaseHeld
	}
	return nil
}

func (v *fakeAccountVault) SaveOwned(record account.Account, owner string) error {
	if existing, present := v.accounts[record.ID]; present {
		if err := v.mutationAllowed(existing, owner); err != nil {
			return err
		}
		record.CreatedAt = existing.CreatedAt
		record.LeaseOwner = existing.LeaseOwner
		record.LeaseExpiresAt = existing.LeaseExpiresAt
	}
	return v.Save(record)
}

func (v *fakeAccountVault) DeleteOwned(id, owner string) error {
	if record, present := v.accounts[id]; present {
		if err := v.mutationAllowed(record, owner); err != nil {
			return err
		}
	}
	return v.Delete(id)
}

func (v *fakeAccountVault) RevealOwned(id, owner string) (account.Account, error) {
	if record, present := v.accounts[id]; present {
		if err := v.mutationAllowed(record, owner); err != nil {
			return account.Account{}, err
		}
	}
	return v.Reveal(id)
}

func (v *fakeAccountVault) PatchVerification(id, owner, status, verificationError string) error {
	record, present := v.accounts[id]
	if !present {
		return account.ErrNotFound
	}
	if err := v.mutationAllowed(record, owner); err != nil {
		return err
	}
	record.Status = status
	record.VerificationError = verificationError
	v.accounts[id] = record
	return nil
}

type fakeAccountMailbox struct {
	createCalls    int
	pollCalls      int
	checkCalls     int
	createErr      error
	createErrAt    int
	createIDs      []string
	createPassword string
	pollErr        error
	checkErr       error
	checkResult    account.CheckResult
	panicValue     any
	lastRule       account.MatchRule
	msg            account.Message // optional fixed message returned by Poll
}

func (m *fakeAccountMailbox) CreateInbox(_ context.Context, record account.Account) (account.Account, error) {
	m.createCalls++
	if m.panicValue != nil {
		panic(m.panicValue)
	}
	if m.createErr != nil && (m.createErrAt == 0 || m.createErrAt == m.createCalls) {
		return account.Account{}, m.createErr
	}
	if index := m.createCalls - 1; index < len(m.createIDs) {
		record.ID = m.createIDs[index]
	}
	// A caller-set address survives provisioning, which is what the real IMAP adapter does
	// (it preserves the account address and only falls back to the IMAP user when empty);
	// mail.tm provisions its own address, so an empty email still gets a minted one.
	if record.Email == "" {
		record.Email = fmt.Sprintf("user%d@example.test", m.createCalls)
	}
	if record.Provider == "" {
		record.Provider = "mailtm"
	}
	record.ProviderAccountID = fmt.Sprintf("provider-account-%d", m.createCalls)
	if m.createPassword != "" {
		record.Password = m.createPassword
	}
	record.ProviderToken = accountTestToken
	return record, nil
}

func (m *fakeAccountMailbox) Poll(_ context.Context, _ account.Account, match account.MatchRule) (account.Message, error) {
	m.pollCalls++
	if m.panicValue != nil {
		panic(m.panicValue)
	}
	if m.pollErr != nil {
		return account.Message{}, m.pollErr
	}
	m.lastRule = match
	if m.msg.ID != "" {
		return m.msg, nil
	}
	return account.Message{ID: accountTestMessageID, Text: "Your code is " + accountTestOTP}, nil
}

func (m *fakeAccountMailbox) EmailCheck(context.Context) (account.CheckResult, error) {
	m.checkCalls++
	if m.panicValue != nil {
		panic(m.panicValue)
	}
	if m.checkErr != nil {
		return account.CheckResult{}, m.checkErr
	}
	return m.checkResult, nil
}

func newAccountToolForTest(vault *fakeAccountVault, mailbox *fakeAccountMailbox, now func() time.Time) tool.CoreTool {
	return newObsidraTestAccountTool(accountToolDependencies{
		loadVault: func() (accountVault, error) { return vault, nil },
		loadConfig: func() (account.Config, error) {
			return account.Config{Provider: "mailtm", IMAPPassword: accountTestPassword}, nil
		},
		mailboxFor: func(account.Config) account.Mailbox { return mailbox },
		now:        now,
		authorize: func(context.Context, string, json.RawMessage) acperm.Decision {
			return acperm.Allowed()
		},
	})
}

func resetAccountRegistrationCoordinatorForTest() {
	accountRegistrationCoordinator.Lock()
	defer accountRegistrationCoordinator.Unlock()
	accountRegistrationCoordinator.lastAttempt = map[string]time.Time{}
}

func callAccountTool(t *testing.T, coreTool tool.CoreTool, input string) tool.Result {
	t.Helper()
	result, err := coreTool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("tool returned a transport error: %v", err)
	}
	return result
}

func assertNoAccountSecrets(t *testing.T, result tool.Result) {
	t.Helper()
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal tool result: %v", err)
	}
	for _, surface := range []string{result.Flatten(), string(encoded)} {
		for _, secret := range []string{accountTestPassword, accountTestToken, accountTestOTP} {
			if strings.Contains(surface, secret) {
				t.Fatalf("tool result exposed secret material: %q", surface)
			}
		}
	}
}

func TestObsidraTestAccountDefinitionAndPlanHaveZeroNetwork(t *testing.T) {
	vaultLoads := 0
	configLoads := 0
	mailbox := &fakeAccountMailbox{checkResult: account.CheckResult{Provider: "mailtm", OK: true}}
	coreTool := newObsidraTestAccountTool(accountToolDependencies{
		loadVault: func() (accountVault, error) {
			vaultLoads++
			return newFakeAccountVault(), nil
		},
		loadConfig: func() (account.Config, error) {
			configLoads++
			return account.Config{}, nil
		},
		mailboxFor: func(account.Config) account.Mailbox {
			t.Fatal("plan constructed a mailbox")
			return nil
		},
	})
	if coreTool.Name() != "obsidra_test_account" {
		t.Fatalf("Name() = %q", coreTool.Name())
	}
	schema, err := json.Marshal(coreTool.InputSchema())
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Properties struct {
			Action struct {
				Enum []string `json:"enum"`
			} `json:"action"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(schema, &decoded); err != nil {
		t.Fatal(err)
	}
	wantActions := []string{"plan", "register", "import", "list", "get", "verify", "confirm", "delete", "email_check", "lease", "renew_lease", "release_lease", "lease_status", "save_session", "role_coverage"}
	if !reflect.DeepEqual(decoded.Properties.Action.Enum, wantActions) {
		t.Fatalf("actions = %v, want %v", decoded.Properties.Action.Enum, wantActions)
	}

	result := callAccountTool(t, coreTool, `{"action":"plan","signup_url":"https://target.example/register","max_accounts":2}`)
	if result.IsError || !strings.Contains(result.Flatten(), `"network_requests":0`) {
		t.Fatalf("plan result = %q", result.Flatten())
	}
	if mailbox.createCalls+mailbox.pollCalls+mailbox.checkCalls != 0 || vaultLoads != 0 || configLoads != 0 {
		t.Fatalf("plan touched dependencies: mailbox=%d vault=%d config=%d", mailbox.createCalls+mailbox.pollCalls+mailbox.checkCalls, vaultLoads, configLoads)
	}

	result = callAccountTool(t, NewToolSet(nil, "").obsidraTestAccount(), `{"action":"plan","host":"target.example"}`)
	if result.IsError {
		t.Fatalf("lazy nil-store plan failed: %q", result.Flatten())
	}
}

func TestObsidraTestAccountListRequiresExplicitReveal(t *testing.T) {
	vault := newFakeAccountVault(account.Account{
		ID: "a", Host: "target.example", Email: "a@example.test", Password: accountTestPassword,
		Provider: "mailtm", ProviderToken: accountTestToken,
	})
	mailbox := &fakeAccountMailbox{checkResult: account.CheckResult{Provider: "mailtm", OK: true}}
	coreTool := newAccountToolForTest(vault, mailbox, time.Now)

	result := callAccountTool(t, coreTool, `{"action":"list"}`)
	assertNoAccountSecrets(t, result)
	if result.IsError || !strings.Contains(result.Flatten(), `"id":"a"`) || vault.revealCalls != 0 {
		t.Fatalf("list result = %q, reveals=%d", result.Flatten(), vault.revealCalls)
	}

	result = callAccountTool(t, coreTool, `{"action":"get","id":"a"}`)
	assertNoAccountSecrets(t, result)
	if result.IsError || vault.revealCalls != 0 {
		t.Fatalf("unrevealed get = %q, reveals=%d", result.Flatten(), vault.revealCalls)
	}

	result = callAccountTool(t, coreTool, `{"action":"get","id":"a","reveal":true}`)
	if result.IsError || vault.revealCalls != 1 || !strings.Contains(result.Flatten(), accountTestPassword) || !strings.Contains(result.Flatten(), accountTestToken) {
		t.Fatalf("explicit reveal did not return exactly the stored credentials: %q, reveals=%d", result.Flatten(), vault.revealCalls)
	}
	if strings.Contains(result.Flatten(), `"accounts"`) {
		t.Fatalf("get unexpectedly returned a list: %q", result.Flatten())
	}
}

func TestObsidraTestAccountRegisterLimitsAndCooldown(t *testing.T) {
	resetAccountRegistrationCoordinatorForTest()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	vault := newFakeAccountVault()
	mailbox := &fakeAccountMailbox{}
	coreTool := newAccountToolForTest(vault, mailbox, func() time.Time { return now })

	result := callAccountTool(t, coreTool, `{"action":"register","host":"target.example","max_accounts":2,"roles":["viewer","editor"]}`)
	assertNoAccountSecrets(t, result)
	if result.IsError || mailbox.createCalls != 2 || len(vault.accounts) != 2 {
		t.Fatalf("register result=%q calls=%d saved=%d", result.Flatten(), mailbox.createCalls, len(vault.accounts))
	}
	result = callAccountTool(t, coreTool, `{"action":"register","host":"target.example"}`)
	if !result.IsError || !strings.Contains(result.Flatten(), "cooldown") || mailbox.createCalls != 2 {
		t.Fatalf("cooldown result=%q calls=%d", result.Flatten(), mailbox.createCalls)
	}
	assertNoAccountSecrets(t, result)
	now = now.Add(61 * time.Second)
	result = callAccountTool(t, coreTool, `{"action":"register","host":"target.example"}`)
	if result.IsError || mailbox.createCalls != 3 {
		t.Fatalf("post-cooldown register=%q calls=%d", result.Flatten(), mailbox.createCalls)
	}

	vault = newFakeAccountVault()
	mailbox = &fakeAccountMailbox{}
	coreTool = newAccountToolForTest(vault, mailbox, time.Now)
	result = callAccountTool(t, coreTool, `{"action":"register","host":"target.example","max_accounts":3}`)
	if !result.IsError || !strings.Contains(result.Flatten(), "2") || mailbox.createCalls != 0 {
		t.Fatalf("per-call limit result=%q calls=%d", result.Flatten(), mailbox.createCalls)
	}

	records := make([]account.Account, 0, 8)
	for i := 0; i < 8; i++ {
		records = append(records, account.Account{ID: fmt.Sprintf("existing-%d", i), Host: "target.example", Provider: "manual"})
	}
	vault = newFakeAccountVault(records...)
	mailbox = &fakeAccountMailbox{}
	coreTool = newAccountToolForTest(vault, mailbox, time.Now)
	result = callAccountTool(t, coreTool, `{"action":"register","host":"target.example"}`)
	if !result.IsError || !strings.Contains(result.Flatten(), "8") || mailbox.createCalls != 0 {
		t.Fatalf("per-target limit result=%q calls=%d", result.Flatten(), mailbox.createCalls)
	}
}

func TestObsidraTestAccountEmailCheckDoesNotEchoProviderDetails(t *testing.T) {
	for _, test := range []struct {
		name        string
		checkErr    error
		checkResult account.CheckResult
	}{
		{name: "local error", checkErr: fmt.Errorf("password=%s token=%s otp=%s", accountTestPassword, accountTestToken, accountTestOTP)},
		{name: "provider failure", checkResult: account.CheckResult{Provider: "mailtm", OK: false, Detail: accountTestPassword + accountTestToken + accountTestOTP}},
		{name: "unsafe success detail", checkResult: account.CheckResult{Provider: "mailtm", OK: true, Detail: accountTestPassword + accountTestToken + accountTestOTP}},
		{name: "unsafe provider label", checkResult: account.CheckResult{Provider: accountTestPassword + accountTestToken + accountTestOTP, OK: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			mailbox := &fakeAccountMailbox{checkErr: test.checkErr, checkResult: test.checkResult}
			coreTool := newAccountToolForTest(newFakeAccountVault(), mailbox, time.Now)
			result := callAccountTool(t, coreTool, `{"action":"email_check"}`)
			assertNoAccountSecrets(t, result)
			if mailbox.checkCalls != 1 {
				t.Fatalf("email check calls = %d", mailbox.checkCalls)
			}
			if !test.checkResult.OK && !result.IsError {
				t.Fatalf("provider failure was hidden as success: %q", result.Flatten())
			}
		})
	}
}

func TestObsidraTestAccountRemainingActionsAndVerificationBoundary(t *testing.T) {
	vault := newFakeAccountVault(account.Account{
		ID: "a", Host: "target.example", Role: "viewer", Email: "a@example.test", Password: accountTestPassword,
		Provider: "mailtm", ProviderToken: accountTestToken, Status: "pending_verification",
	})
	mailbox := &fakeAccountMailbox{checkResult: account.CheckResult{Provider: "mailtm", OK: true}}
	coreTool := newAccountToolForTest(vault, mailbox, time.Now)

	result := callAccountTool(t, coreTool, `{"action":"import","id":"imported","host":"target.example","email":"imported@example.test","password":"`+accountTestPassword+`","provider_token":"`+accountTestToken+`"}`)
	assertNoAccountSecrets(t, result)
	if result.IsError || vault.accounts["imported"].Password != accountTestPassword {
		t.Fatalf("import result = %q", result.Flatten())
	}

	result = callAccountTool(t, coreTool, fmt.Sprintf(`{"action":"verify","id":"a","link_regex":%q}`, accountTestLinkRule))
	assertNoAccountSecrets(t, result)
	if result.IsError || mailbox.lastRule.LinkRegex != accountTestLinkRule {
		t.Fatalf("verify result=%q regex=%q", result.Flatten(), mailbox.lastRule.LinkRegex)
	}
	if strings.Contains(result.Flatten(), accountTestMessageID) {
		t.Fatalf("default verification exposed provider-controlled message ID: %q", result.Flatten())
	}

	result = callAccountTool(t, coreTool, `{"action":"verify","id":"a","reveal":true}`)
	if result.IsError || !strings.Contains(result.Flatten(), accountTestOTP) || !strings.Contains(result.Flatten(), accountTestMessageID) {
		t.Fatalf("explicit verification reveal = %q", result.Flatten())
	}

	result = callAccountTool(t, coreTool, `{"action":"verify","id":"a","link_regex":"["}`)
	assertNoAccountSecrets(t, result)
	if !result.IsError {
		t.Fatalf("invalid full-URL regex succeeded: %q", result.Flatten())
	}

	for _, input := range []string{
		`{"action":"lease","id":"a","owner":"worker-1","lease_ttl_s":60}`,
		`{"action":"lease_status","owner":"worker-1","host":"target.example"}`,
		`{"action":"renew_lease","id":"a","owner":"worker-1","lease_ttl_s":60}`,
		`{"action":"release_lease","id":"a","owner":"worker-1"}`,
	} {
		result = callAccountTool(t, coreTool, input)
		assertNoAccountSecrets(t, result)
		if result.IsError {
			t.Fatalf("action failed for %s: %q", input, result.Flatten())
		}
	}

	result = callAccountTool(t, coreTool, `{"action":"delete","id":"imported"}`)
	assertNoAccountSecrets(t, result)
	if result.IsError {
		t.Fatalf("delete failed: %q", result.Flatten())
	}
	if _, exists := vault.accounts["imported"]; exists {
		t.Fatal("delete retained the local account")
	}
}

func TestObsidraTestAccountErrorsPanicsAndJSONDoNotLeakSecrets(t *testing.T) {
	resetAccountRegistrationCoordinatorForTest()
	secretError := fmt.Errorf("password=%s provider_token=%s otp=%s", accountTestPassword, accountTestToken, accountTestOTP)
	vault := newFakeAccountVault()
	vault.err = secretError
	mailbox := &fakeAccountMailbox{}
	coreTool := newAccountToolForTest(vault, mailbox, time.Now)
	result := callAccountTool(t, coreTool, `{"action":"list"}`)
	assertNoAccountSecrets(t, result)
	if !result.IsError {
		t.Fatal("vault error was returned as success")
	}

	vault.err = nil
	vault.panicValue = secretError.Error()
	result = callAccountTool(t, coreTool, `{"action":"list"}`)
	assertNoAccountSecrets(t, result)
	if !result.IsError || !strings.Contains(result.Flatten(), "internal error") {
		t.Fatalf("panic was not safely contained: %q", result.Flatten())
	}

	vault = newFakeAccountVault()
	mailbox = &fakeAccountMailbox{createErr: secretError}
	coreTool = newAccountToolForTest(vault, mailbox, time.Now)
	result = callAccountTool(t, coreTool, `{"action":"register","host":"target.example"}`)
	assertNoAccountSecrets(t, result)
	if !result.IsError {
		t.Fatal("provider registration error was returned as success")
	}

	resetAccountRegistrationCoordinatorForTest()
	vault = newFakeAccountVault()
	mailbox = &fakeAccountMailbox{panicValue: secretError.Error()}
	coreTool = newAccountToolForTest(vault, mailbox, time.Now)
	result = callAccountTool(t, coreTool, `{"action":"register","host":"target.example"}`)
	assertNoAccountSecrets(t, result)
	if !result.IsError {
		t.Fatal("provider panic was returned as success")
	}

	result = callAccountTool(t, coreTool, `{"action":"`+accountTestPassword+accountTestToken+accountTestOTP+`"}`)
	assertNoAccountSecrets(t, result)
	if !result.IsError || !strings.Contains(result.Flatten(), "unknown action") {
		t.Fatalf("unknown action result = %q", result.Flatten())
	}

	encoded, err := json.Marshal(account.Account{ID: "a", Password: accountTestPassword, ProviderToken: accountTestToken})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), accountTestPassword) || strings.Contains(string(encoded), accountTestToken) {
		t.Fatalf("account JSON exposed credentials: %s", encoded)
	}
}

func TestBuiltinToolSeedsAccountIsBound(t *testing.T) {
	found := false
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key != "obsidra_test_account" {
			continue
		}
		found = true
		if got := strings.Join(seed.Agents, ","); got != "mainagent,planner,worker" {
			t.Fatalf("default account tool bindings = %v, want mainagent,planner,worker", seed.Agents)
		}
		if seed.Desc == "" || seed.Schema == nil {
			t.Fatal("account tool seed lacks its real description or schema")
		}
	}
	if !found {
		t.Fatal("BuiltinToolSeeds does not contain obsidra_test_account")
	}
}

func newProductionAccountToolForTest(vault *fakeAccountVault, mailbox *fakeAccountMailbox) tool.CoreTool {
	return newObsidraTestAccountTool(accountToolDependencies{
		loadVault: func() (accountVault, error) { return vault, nil },
		loadConfig: func() (account.Config, error) {
			return account.Config{Provider: "mailtm", IMAPPassword: accountTestPassword}, nil
		},
		mailboxFor: func(account.Config) account.Mailbox { return mailbox },
	})
}

func captureAccountSensitiveCall(t *testing.T, productionContext string, coreTool tool.CoreTool, raw json.RawMessage) db.Activity {
	t.Helper()
	var results []db.Activity
	for _, activity := range captureAccountActivities(t, productionContext, coreTool, raw, "") {
		if activity.Kind == "tool_result" {
			results = append(results, activity)
		}
	}
	if len(results) != 1 {
		t.Fatalf("tool results = %d, want exactly one", len(results))
	}
	return results[0]
}

func captureAccountActivities(t *testing.T, productionContext string, coreTool tool.CoreTool, raw json.RawMessage, finalText string, preToolText ...string) []db.Activity {
	t.Helper()
	beforeTool := "preparing account action"
	if len(preToolText) != 0 {
		beforeTool = preToolText[0]
	}
	turn := 0
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		turn++
		var events []llm.StreamEvent
		if turn == 1 {
			events = []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: beforeTool},
				{Type: llm.SEToolUseStart, ToolID: "account-bypass-probe", ToolName: coreTool.Name()},
				{Type: llm.SEToolInputJSON, Text: string(raw)},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		} else {
			if finalText == "" {
				finalText = "finished"
			}
			events = []llm.StreamEvent{
				{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 1}},
				{Type: llm.SEThinkingDelta, Text: "reviewing " + finalText},
				{Type: llm.SETextDelta, Text: finalText},
				{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 1}},
			}
		}
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}}
	var activities []db.Activity
	ctx := intercept.WithTaskContext(context.Background(), "", productionContext, nil)
	_, _, err := captureRun(ctx, agentcore.Options{
		Provider: provider, Tools: []tool.CoreTool{coreTool}, PermissionMode: acperm.ModeBypass,
		WorkingDir: t.TempDir(), MaxTurns: 2,
	}, "exercise account action", func(activity db.Activity) {
		activities = append(activities, activity)
	})
	if err != nil {
		t.Fatalf("production captureRun failed: %v", err)
	}
	return activities
}

func TestObsidraTestAccountSensitiveActionsNeedIndependentAuthorization(t *testing.T) {
	priorAuthorization := AuthorizeAccountAction
	t.Cleanup(func() { AuthorizeAccountAction = priorAuthorization })
	for _, productionContext := range []string{"worker", "mainagent", "chat"} {
		for _, action := range []string{"register", "import", "delete", "verify", "email_check"} {
			t.Run(productionContext+"/"+action, func(t *testing.T) {
				id := "stored-" + productionContext + "-" + action
				vault := newFakeAccountVault(account.Account{
					ID: id, Host: "target.example", Provider: "mailtm", Email: "account@example.test",
					Password: accountTestPassword, ProviderToken: accountTestToken,
				})
				mailbox := &fakeAccountMailbox{checkResult: account.CheckResult{Provider: "mailtm", OK: true}}
				coreTool := newProductionAccountToolForTest(vault, mailbox)
				var raw json.RawMessage
				switch action {
				case "register":
					raw = json.RawMessage(fmt.Sprintf(`{"action":"register","host":"bypass-%s.example"}`, productionContext))
				case "import":
					raw = json.RawMessage(fmt.Sprintf(`{"action":"import","id":%q,"host":"target.example","password":%q,"provider_token":%q}`, id+"-import", accountTestPassword, accountTestToken))
				default:
					raw = json.RawMessage(fmt.Sprintf(`{"action":%q,"id":%q}`, action, id))
				}

				AuthorizeAccountAction = nil
				before := len(vault.accounts)
				denied := captureAccountSensitiveCall(t, productionContext, coreTool, raw)
				if !denied.IsError {
					t.Fatalf("ModeBypass bypassed missing authorization: %+v", denied)
				}
				if len(vault.accounts) != before || mailbox.createCalls+mailbox.pollCalls+mailbox.checkCalls != 0 {
					t.Fatalf("unauthorized %s caused side effects: saved=%d mailbox calls=%d", action, len(vault.accounts), mailbox.createCalls+mailbox.pollCalls+mailbox.checkCalls)
				}

				resetAccountRegistrationCoordinatorForTest()
				approvals := 0
				AuthorizeAccountAction = func(_ context.Context, gotAction string, metadata json.RawMessage) acperm.Decision {
					approvals++
					if gotAction != action {
						t.Fatalf("authorizer action = %q, want %q", gotAction, action)
					}
					for _, secret := range []string{accountTestPassword, accountTestToken, accountTestOTP} {
						if strings.Contains(string(metadata), secret) {
							t.Fatalf("authorization metadata exposed secret material: %s", metadata)
						}
					}
					return acperm.Allowed()
				}
				allowed := captureAccountSensitiveCall(t, productionContext, coreTool, raw)
				if allowed.IsError || approvals != 1 {
					t.Fatalf("explicit authorization did not allow %s: approvals=%d result=%+v", action, approvals, allowed)
				}
			})
		}
	}
}

func TestObsidraTestAccountDenialIsCachedAgainstRetryLoops(t *testing.T) {
	priorAuthorization := AuthorizeAccountAction
	t.Cleanup(func() { AuthorizeAccountAction = priorAuthorization })
	vault := newFakeAccountVault(account.Account{
		ID: "denial-cache-probe", Host: "target.example", Provider: "mailtm", Email: "account@example.test",
		Password: accountTestPassword, ProviderToken: accountTestToken,
	})
	coreTool := newProductionAccountToolForTest(vault, &fakeAccountMailbox{})
	approvals := 0
	AuthorizeAccountAction = func(_ context.Context, _ string, _ json.RawMessage) acperm.Decision {
		approvals++
		return acperm.Denied("engagement authorization was not granted")
	}
	// Unique ids per run: the denial cache is process-global with a 3-minute
	// TTL, so a fixed id leaks iteration 1's denial into iteration 2 under
	// `go test -count=N` (approvals would stay 0 on the first call).
	probeID := fmt.Sprintf("denial-cache-probe-%d", time.Now().UnixNano())
	raw := fmt.Sprintf(`{"action":"get","id":%q,"reveal":true}`, probeID)
	first := callAccountTool(t, coreTool, raw)
	if !first.IsError || approvals != 1 {
		t.Fatalf("first denied call: approvals=%d result=%+v", approvals, first)
	}
	if !strings.Contains(first.Flatten(), "engagement authorization was not granted") {
		t.Fatalf("denial reason not surfaced to the model: %q", first.Flatten())
	}
	second := callAccountTool(t, coreTool, raw)
	if !second.IsError || approvals != 1 {
		t.Fatalf("identical retry must short-circuit on the cached denial: approvals=%d result=%+v", approvals, second)
	}
	if !strings.Contains(second.Flatten(), "do not retry") {
		t.Fatalf("cached denial missing do-not-retry guidance: %q", second.Flatten())
	}
	// A different account id is a different call and must still ask.
	third := callAccountTool(t, coreTool, fmt.Sprintf(`{"action":"get","id":%q,"reveal":true}`, probeID+"-other"))
	if !third.IsError || approvals != 2 {
		t.Fatalf("different id should reach the authorizer again: approvals=%d result=%+v", approvals, third)
	}
}

func TestObsidraTestAccountCanonicalTargetsShareLimitsAcrossInstances(t *testing.T) {
	resetAccountRegistrationCoordinatorForTest()
	for _, variant := range []struct{ input, want string }{
		{input: "target.example", want: "target.example"},
		{input: "target.example:443", want: "target.example"},
		{input: "TARGET.example.:443", want: "target.example"},
		{input: "https://target.example:443", want: "target.example"},
		{input: "http://target.example:80", want: "target.example"},
		{input: "bücher.example.", want: "xn--bcher-kva.example"},
		{input: "2001:0db8:0:0:0:0:0:1", want: "2001:db8::1"},
	} {
		if got, ok := accountToolHost(accountToolInput{Host: variant.input}); !ok || got != variant.want {
			t.Errorf("canonical host %q = %q, %v; want %q", variant.input, got, ok, variant.want)
		}
	}
	if got, ok := accountToolHost(accountToolInput{Host: "https://[2001:0db8:0:0:0:0:0:1]:443/register"}); !ok || got != "2001:db8::1" {
		t.Fatalf("https IP form = %q, %v; want canonical 2001:db8::1", got, ok)
	}

	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	vault := newFakeAccountVault()
	firstMailbox := &fakeAccountMailbox{}
	secondMailbox := &fakeAccountMailbox{}
	first := newAccountToolForTest(vault, firstMailbox, func() time.Time { return now })
	second := newAccountToolForTest(vault, secondMailbox, func() time.Time { return now })

	result := callAccountTool(t, first, `{"action":"register","host":"target.example","max_accounts":2}`)
	assertNoAccountSecrets(t, result)
	if result.IsError || len(vault.accounts) != 2 {
		t.Fatalf("initial register = %q saved=%d", result.Flatten(), len(vault.accounts))
	}
	result = callAccountTool(t, second, `{"action":"register","signup_url":"https://TARGET.example.:443/register","max_accounts":2}`)
	assertNoAccountSecrets(t, result)
	if !result.IsError || !strings.Contains(result.Flatten(), "cooldown") || secondMailbox.createCalls != 0 {
		t.Fatalf("independent instance bypassed canonical cooldown: %q calls=%d", result.Flatten(), secondMailbox.createCalls)
	}

	for _, step := range []struct {
		tool  tool.CoreTool
		input string
	}{
		{second, `{"action":"register","host":"http://target.example:80","max_accounts":2}`},
		{first, `{"action":"register","host":"TARGET.example.:443","max_accounts":2}`},
		{second, `{"action":"register","signup_url":"https://target.example./register","max_accounts":2}`},
	} {
		now = now.Add(61 * time.Second)
		result = callAccountTool(t, step.tool, step.input)
		assertNoAccountSecrets(t, result)
		if result.IsError {
			t.Fatalf("equivalent target registration after cooldown failed: %q", result.Flatten())
		}
	}
	if got := len(vault.accounts); got != 8 || firstMailbox.createCalls+secondMailbox.createCalls != 8 {
		t.Fatalf("shared registration state saved=%d provider calls=%d, want 8", got, firstMailbox.createCalls+secondMailbox.createCalls)
	}

	now = now.Add(61 * time.Second)
	result = callAccountTool(t, first, `{"action":"register","host":"target.example:443"}`)
	assertNoAccountSecrets(t, result)
	if !result.IsError || !strings.Contains(result.Flatten(), "8") || len(vault.accounts) != 8 || firstMailbox.createCalls+secondMailbox.createCalls != 8 {
		t.Fatalf("independent instances exceeded target cap: %q saved=%d calls=%d", result.Flatten(), len(vault.accounts), firstMailbox.createCalls+secondMailbox.createCalls)
	}
}

func TestObsidraTestAccountRegisterSecondItemFailureReturnsPartial(t *testing.T) {
	resetAccountRegistrationCoordinatorForTest()
	vault := newFakeAccountVault()
	mailbox := &fakeAccountMailbox{
		createErrAt: 2,
		createErr:   fmt.Errorf("provider failed with %s %s %s", accountTestPassword, accountTestToken, accountTestOTP),
		createIDs:   []string{"public-first", "failed-second"},
	}
	coreTool := newAccountToolForTest(vault, mailbox, time.Now)
	result := callAccountTool(t, coreTool, `{"action":"register","host":"partial-register.example","max_accounts":2}`)
	assertNoAccountSecrets(t, result)
	if !result.IsError {
		t.Fatalf("second-item failure returned success: %q", result.Flatten())
	}
	var body struct {
		Partial      bool     `json:"partial"`
		Count        int      `json:"count"`
		CompletedIDs []string `json:"completed_ids"`
		Accounts     []struct {
			ID string `json:"id"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &body); err != nil {
		t.Fatalf("partial result is not safe JSON: %v", err)
	}
	if !body.Partial || body.Count != 1 || !reflect.DeepEqual(body.CompletedIDs, []string{"public-first"}) ||
		len(body.Accounts) != 1 || body.Accounts[0].ID != "public-first" {
		t.Fatalf("partial result did not identify exactly completed public IDs: %q", result.Flatten())
	}
	if _, saved := vault.accounts["public-first"]; !saved {
		t.Fatal("partial result did not refer to the saved account")
	}
	if _, saved := vault.accounts["failed-second"]; saved {
		t.Fatal("failed second account was persisted")
	}
}

func TestObsidraTestAccountLeaseSecondItemFailureReturnsPartial(t *testing.T) {
	vault := newFakeAccountVault(
		account.Account{ID: "lease-first", Host: "target.example", Password: accountTestPassword, Provider: "manual"},
		account.Account{ID: "lease-second", Host: "target.example", ProviderToken: accountTestToken, Provider: "mailtm"},
	)
	vault.acquireErrAt = 2
	vault.acquireErr = account.ErrLeaseHeld
	coreTool := newAccountToolForTest(vault, &fakeAccountMailbox{}, time.Now)
	result := callAccountTool(t, coreTool, `{"action":"lease","ids":["lease-first","lease-second"],"owner":"worker-partial","lease_ttl_s":60}`)
	assertNoAccountSecrets(t, result)
	if !result.IsError {
		t.Fatalf("second-item lease failure returned success: %q", result.Flatten())
	}
	var body struct {
		Partial      bool     `json:"partial"`
		Count        int      `json:"count"`
		CompletedIDs []string `json:"completed_ids"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &body); err != nil {
		t.Fatalf("partial lease result is not safe JSON: %v", err)
	}
	if !body.Partial || body.Count != 1 || !reflect.DeepEqual(body.CompletedIDs, []string{"lease-first"}) {
		t.Fatalf("partial lease did not identify exactly completed IDs: %q", result.Flatten())
	}
	if vault.accounts["lease-first"].LeaseOwner != "worker-partial" || vault.accounts["lease-second"].LeaseOwner != "" {
		t.Fatalf("partial lease records do not reflect completed work: %#v", vault.accounts)
	}
}

func TestObsidraTestAccountRenewAndReleaseSecondItemFailuresReturnPartial(t *testing.T) {
	for _, action := range []string{"renew_lease", "release_lease"} {
		t.Run(action, func(t *testing.T) {
			vault := newFakeAccountVault(
				account.Account{ID: "lease-first", Host: "target.example", Password: accountTestPassword, Provider: "manual", LeaseOwner: "worker-partial", LeaseExpiresAt: time.Now().Add(time.Hour)},
				account.Account{ID: "lease-second", Host: "target.example", ProviderToken: accountTestToken, Provider: "mailtm", LeaseOwner: "worker-partial", LeaseExpiresAt: time.Now().Add(time.Hour)},
			)
			vault.renewErrAt = 2
			vault.releaseErrAt = 2
			vault.renewErr = fmt.Errorf("%w: %s", account.ErrNotLeaseOwner, accountTestPassword)
			vault.releaseErr = fmt.Errorf("%w: %s", account.ErrNotLeaseOwner, accountTestToken)
			coreTool := newAccountToolForTest(vault, &fakeAccountMailbox{}, time.Now)
			result := callAccountTool(t, coreTool, fmt.Sprintf(`{"action":%q,"ids":["lease-first","lease-second"],"owner":"worker-partial","lease_ttl_s":60}`, action))
			assertNoAccountSecrets(t, result)
			if !result.IsError {
				t.Fatalf("second-item %s failure returned success: %q", action, result.Flatten())
			}
			var body struct {
				Partial      bool     `json:"partial"`
				Count        int      `json:"count"`
				CompletedIDs []string `json:"completed_ids"`
				FailedIDs    []string `json:"failed_ids"`
				Failures     []struct {
					ID    string `json:"id"`
					Error string `json:"error"`
				} `json:"failures"`
			}
			if err := json.Unmarshal([]byte(result.Flatten()), &body); err != nil {
				t.Fatalf("partial %s result is not safe JSON: %v", action, err)
			}
			if !body.Partial || body.Count != 1 || !reflect.DeepEqual(body.CompletedIDs, []string{"lease-first"}) || !reflect.DeepEqual(body.FailedIDs, []string{"lease-second"}) ||
				len(body.Failures) != 1 || body.Failures[0].ID != "lease-second" || body.Failures[0].Error != "caller is not the lease owner" {
				t.Fatalf("partial %s metadata = %q", action, result.Flatten())
			}
			if action == "release_lease" && (vault.accounts["lease-first"].LeaseOwner != "" || vault.accounts["lease-second"].LeaseOwner != "worker-partial") {
				t.Fatalf("release partial state is inaccurate: %#v", vault.accounts)
			}
			if action == "renew_lease" && (vault.accounts["lease-first"].LeaseOwner != "worker-partial" || vault.accounts["lease-second"].LeaseOwner != "worker-partial") {
				t.Fatalf("renew partial state is inaccurate: %#v", vault.accounts)
			}
		})
	}
}

func TestObsidraTestAccountCaptureAndReplayWithholdSecrets(t *testing.T) {
	priorAuthorization := AuthorizeAccountAction
	t.Cleanup(func() { AuthorizeAccountAction = priorAuthorization })
	const disclosureMarker = "OBSIDRA_TEST_ACCOUNT_REVEAL_NOT_RECORDED"
	for _, test := range []struct {
		name   string
		raw    string
		deny   bool
		reveal bool
	}{
		{name: "denied import", deny: true, raw: fmt.Sprintf(`{"action":"import","id":"imported","host":"TARGET.example.:443","password":%q,"provider_token":%q}`, accountTestPassword, accountTestToken)},
		{name: "register reveal", reveal: true, raw: `{"action":"register","host":"capture-register.example","reveal":true}`},
		{name: "get reveal", reveal: true, raw: `{"action":"get","id":"stored","reveal":true}`},
		{name: "verify reveal", reveal: true, raw: `{"action":"verify","id":"stored","reveal":true}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			vault := newFakeAccountVault(account.Account{ID: "stored", Host: "target.example", Provider: "mailtm", Email: "account@example.test", Password: accountTestPassword, ProviderToken: accountTestToken})
			mailbox := &fakeAccountMailbox{checkResult: account.CheckResult{Provider: "mailtm", OK: true}}
			if test.name == "register reveal" {
				mailbox.createPassword = accountTestPassword
			}
			coreTool := newProductionAccountToolForTest(vault, mailbox)
			AuthorizeAccountAction = nil
			if !test.deny {
				AuthorizeAccountAction = func(context.Context, string, json.RawMessage) acperm.Decision { return acperm.Allowed() }
			}
			resetAccountRegistrationCoordinatorForTest()
			echo := accountTestPassword + " " + accountTestToken
			if test.name == "verify reveal" {
				echo = accountTestOTP
			}
			finalText := "model echoed " + echo
			activities := captureAccountActivities(t, "worker", coreTool, json.RawMessage(test.raw), finalText)
			kinds := map[string]bool{}
			for _, activity := range activities {
				kinds[activity.Kind] = true
				encoded, err := json.Marshal(activity)
				if err != nil {
					t.Fatalf("marshal captured %s: %v", activity.Kind, err)
				}
				for _, secret := range []string{accountTestPassword, accountTestToken, accountTestOTP} {
					if strings.Contains(string(encoded), secret) {
						t.Fatalf("captured %s exposed secret material: %s", activity.Kind, encoded)
					}
				}
			}
			for _, kind := range []string{"tool_use", "tool_result", "text", "thinking", "usage", "result"} {
				if !kinds[kind] {
					t.Fatalf("capture test did not inspect activity kind %q", kind)
				}
			}
			if test.reveal && !strings.Contains(fmt.Sprint(activities), disclosureMarker) {
				t.Fatalf("reveal output lacks an explicit non-persistence marker: %#v", activities)
			}
		})
	}

	rawInput := json.RawMessage(fmt.Sprintf(`{"action":"import","password":%q,"provider_token":%q}`, accountTestPassword, accountTestToken))
	messages := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "historical-call", Name: "obsidra_test_account", Input: rawInput}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "historical-call", Content: []llm.ContentBlock{llm.TextBlock("password=" + accountTestPassword)}}}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(accountTestPassword + " " + accountTestToken)}},
	}
	history, err := json.Marshal(approvalHistory(messages))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(history), accountTestPassword) || strings.Contains(string(history), accountTestToken) {
		t.Fatalf("approval replay retained raw secrets: %s", history)
	}
}

func TestObsidraTestAccountGetRevealModeBypassNeedsAuthorization(t *testing.T) {
	priorAuthorization := AuthorizeAccountAction
	t.Cleanup(func() { AuthorizeAccountAction = priorAuthorization })
	vault := newFakeAccountVault(account.Account{ID: "stored", Password: accountTestPassword, ProviderToken: accountTestToken, Provider: "mailtm"})
	coreTool := newProductionAccountToolForTest(vault, &fakeAccountMailbox{})
	raw := json.RawMessage(`{"action":"get","id":"stored","reveal":true}`)
	AuthorizeAccountAction = nil
	denied := captureAccountSensitiveCall(t, "worker", coreTool, raw)
	if !denied.IsError || vault.revealCalls != 0 {
		t.Fatalf("ModeBypass bypassed reveal authorization: result=%+v reveal calls=%d", denied, vault.revealCalls)
	}
	approvals := 0
	AuthorizeAccountAction = func(context.Context, string, json.RawMessage) acperm.Decision {
		approvals++
		return acperm.Allowed()
	}
	allowed := captureAccountSensitiveCall(t, "worker", coreTool, raw)
	if allowed.IsError || approvals != 1 {
		t.Fatalf("explicit reveal authorization rejected: approvals=%d result=%+v", approvals, allowed)
	}
}

func TestObsidraTestAccountCaptureLearnsSecretsBeforePendingFlush(t *testing.T) {
	priorAuthorization := AuthorizeAccountAction
	t.Cleanup(func() { AuthorizeAccountAction = priorAuthorization })
	AuthorizeAccountAction = nil
	vault := newFakeAccountVault()
	coreTool := newProductionAccountToolForTest(vault, &fakeAccountMailbox{})
	raw := json.RawMessage(fmt.Sprintf(`{"action":"import","id":"pre-tool-denied","host":"TARGET.example.:443","password":%q}`, accountTestPassword))
	activities := captureAccountActivities(t, "worker", coreTool, raw, "", "pre-tool password: "+accountTestPassword)
	if len(activities) == 0 {
		t.Fatal("no production activities captured")
	}
	for _, activity := range activities {
		encoded, err := json.Marshal(activity)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), accountTestPassword) {
			t.Fatalf("pre-tool %s activity retained the password: %s", activity.Kind, encoded)
		}
	}
	if len(vault.accounts) != 0 {
		t.Fatal("denied import mutated the vault")
	}

	// Capture filtering is a persistence boundary, not redaction of the tool's
	// explicitly authorized direct response.
	AuthorizeAccountAction = func(context.Context, string, json.RawMessage) acperm.Decision {
		return acperm.Allowed()
	}
	directVault := newFakeAccountVault(account.Account{ID: "direct", Provider: "mailtm", Password: accountTestPassword, ProviderToken: accountTestToken})
	direct := callAccountTool(t, newProductionAccountToolForTest(directVault, &fakeAccountMailbox{}), `{"action":"get","id":"direct","reveal":true}`)
	if direct.IsError || !strings.Contains(direct.Flatten(), accountTestPassword) || !strings.Contains(direct.Flatten(), accountTestToken) {
		t.Fatalf("sanitization changed the raw direct response: %q", direct.Flatten())
	}
}

// Review findings p1-accounts-05(b), p1-accounts-05(c) and p1-accounts-07.
// (b) a lease TTL was unbounded, so 9e9 seconds held an account until 2312;
// (c) get with reveal ignored leases entirely, disclosing a password another owner
// held exclusively; (7) the link allowlist was the model's own regex, so ".*" made
// the extractor return a link on any host and of any length.
func TestAccountToolCapsLeaseTTL(t *testing.T) {
	if _, ok := accountToolTTL(accountToolInput{LeaseTTLSeconds: 9_000_000_000}); ok {
		t.Fatal("an unbounded lease TTL must be refused: it permanently blocks every other owner")
	}
	if _, ok := accountToolTTL(accountToolInput{LeaseTTLSeconds: int64(maxAccountLeaseTTL/time.Second) + 1}); ok {
		t.Fatal("a TTL just past the cap must be refused")
	}
	got, ok := accountToolTTL(accountToolInput{LeaseTTLSeconds: 3600})
	if !ok || got != time.Hour {
		t.Fatalf("an ordinary TTL must still work, got %v ok=%v", got, ok)
	}
	if got, ok := accountToolTTL(accountToolInput{}); !ok || got != 300*time.Second {
		t.Fatalf("the default TTL must stay 300s, got %v ok=%v", got, ok)
	}
}

func TestAccountVerificationLinkStaysOnTheAccountHost(t *testing.T) {
	if err := accountToolLinkAllowed("https://target.example/verify?token=abc", "target.example"); err != nil {
		t.Fatalf("a same-host link must be allowed: %v", err)
	}
	if err := accountToolLinkAllowed("https://target.example./verify", "target.example"); err != nil {
		t.Fatalf("a trailing root dot must not break the check: %v", err)
	}
	cases := map[string]string{
		"another host":        "https://evil.example/verify",
		"a longer host":       "https://target.example.evil.test/verify",
		"a protocol-relative": "//evil.example/verify",
		"a relative path":     "/verify",
		"an over-long link":   "https://target.example/verify?" + strings.Repeat("A", 3000),
	}
	for name, link := range cases {
		if err := accountToolLinkAllowed(link, "target.example"); err == nil {
			t.Fatalf("%s must be refused: %s", name, link)
		}
	}
}

// get with reveal must go through the lease-aware read, not the raw one.
func TestAccountToolRevealRespectsAnActiveLease(t *testing.T) {
	vault := &fakeAccountVault{accounts: map[string]account.Account{
		"acct-1": {
			ID: "acct-1", Email: "leased@target.example", Host: "target.example",
			Status: "created", LeaseOwner: "taskA", LeaseExpiresAt: time.Now().Add(time.Hour),
		},
	}}
	runtime := &accountToolRuntime{
		deps:  accountToolDependencies{now: time.Now},
		vault: vault,
	}
	result, err := runtime.get(accountToolInput{Action: "get", ID: "acct-1", Owner: "taskB", Reveal: true})
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	body := fmt.Sprint(result)
	if strings.Contains(body, accountTestPassword) || strings.Contains(body, "leased@target.example") {
		t.Fatalf("a foreign owner must not receive the leased account: %s", body)
	}
}

// The wiring, not just the helper: verify with a permissive model-supplied regex and
// a message whose only link is on another host must be refused. Without the check in
// the verify path the helper above could exist and never be called.
func TestAccountVerifyRefusesAForeignLinkDespiteAPermissiveRegex(t *testing.T) {
	vault := &fakeAccountVault{accounts: map[string]account.Account{
		"acct-1": {ID: "acct-1", Email: "user@target.example", Host: "target.example", Status: "created"},
	}}
	mailbox := &hostileLinkMailbox{link: "https://evil.example/verify?token=" + strings.Repeat("A", 64)}
	runtime := &accountToolRuntime{
		deps: accountToolDependencies{
			now:        time.Now,
			loadVault:  func() (accountVault, error) { return vault, nil },
			loadConfig: func() (account.Config, error) { return account.Config{}, nil },
			mailboxFor: func(account.Config) account.Mailbox { return mailbox },
		},
		vault: vault,
	}
	result, err := runtime.verify(t.Context(), accountToolInput{
		Action: "verify", ID: "acct-1", Owner: "taskA", Reveal: true, LinkRegex: ".*",
	})
	if err != nil {
		t.Fatalf("verify returned a transport error: %v", err)
	}
	// A refusal is reported inside the result (accountToolError), not as a Go error.
	if body := fmt.Sprint(result); !strings.Contains(body, "not on the account's host") {
		t.Fatalf("a link on another host must be refused even when the model's regex accepts anything, got %s", body)
	}
}

// hostileLinkMailbox answers Poll with one message whose only link is off-host.
type hostileLinkMailbox struct {
	fakeAccountMailbox
	link string
}

func (m *hostileLinkMailbox) Poll(context.Context, account.Account, account.MatchRule) (account.Message, error) {
	return account.Message{ID: accountTestMessageID, Text: "Confirm: " + m.link}, nil
}

// Review finding p1-accounts-06(c): the register limits were keyed by the exact
// host string, so each of example.org, www.example.org, example.org:8443 and
// example.org:8444 got its own 60 s cooldown and its own eight-account quota. Both
// limits are now keyed by the registrable domain.
func TestAccountTargetReducesToTheRegistrableDomain(t *testing.T) {
	cases := map[string]string{
		"example.org":      "example.org",
		"www.example.org":  "example.org",
		"WWW.Example.ORG":  "example.org",
		"example.org.":     "example.org",
		"example.org:8443": "example.org",
		"a.b.example.org":  "example.org",
		"example.co.uk":    "example.co.uk",
		"a.example.co.uk":  "example.co.uk",
		"203.0.113.9":      "203.0.113.9",
		"203.0.113.9:443":  "203.0.113.9",
		"[2001:db8::9]":    "2001:db8::9",
		"localhost":        "localhost",
	}
	for host, want := range cases {
		if got := accountToolTarget(host); got != want {
			t.Fatalf("target(%q) = %q, want %q", host, got, want)
		}
	}
}

// The cooldown must be shared by every spelling of one target: registering on
// www.example.org has to put example.org in cooldown, and vice versa.
func TestAccountRegisterCooldownIsSharedAcrossSpellingsOfATarget(t *testing.T) {
	resetAccountRegistrationCoordinatorForTest()
	t.Cleanup(resetAccountRegistrationCoordinatorForTest)

	first := accountToolTarget("www.shared.example.org")
	second := accountToolTarget("shared.example.org:8443")
	if first != second {
		t.Fatalf("spellings of one target disagree: %q vs %q", first, second)
	}
	// Drive the coordinator the way register does, then check the other spelling.
	accountRegistrationCoordinator.Lock()
	accountRegistrationCoordinator.lastAttempt[first] = time.Now()
	accountRegistrationCoordinator.Unlock()
	accountRegistrationCoordinator.Lock()
	last, exists := accountRegistrationCoordinator.lastAttempt[second]
	accountRegistrationCoordinator.Unlock()
	if !exists || time.Since(last) > accountToolRegisterCooldown {
		t.Fatal("a registration on one spelling must start the cooldown for the whole target")
	}
}

// Review finding p1-accounts-05(a): the lease owner was the model-supplied string, so
// any caller that named another task's owner was that owner. The owner now comes from
// the run identity attached to ctx, which the model cannot choose.
func TestAccountToolOwnerComesFromTheRunIdentity(t *testing.T) {
	cases := []struct {
		name     string
		ctx      context.Context
		supplied string
		want     string
	}{
		{"worker run", WithRunInfo(context.Background(), RunInfo{TaskID: 7, IntentID: 3}), "someone-else", "task-7-worker-3"},
		{"task run", WithRunInfo(context.Background(), RunInfo{TaskID: 7}), "someone-else", "task-7"},
		{"chat session", WithRunInfo(context.Background(), RunInfo{SessionID: "s-9"}), "someone-else", "chat-s-9"},
		{"no identity keeps the argument", context.Background(), "  worker-a ", "worker-a"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := accountToolOwner(tc.ctx, tc.supplied); got != tc.want {
				t.Fatalf("owner = %q, want %q", got, tc.want)
			}
		})
	}
}

// A caller cannot act on a lease by naming its owner: the identity in ctx wins.
func TestAccountToolLeaseCannotBeHijackedByNamingTheOwner(t *testing.T) {
	vault := &fakeAccountVault{accounts: map[string]account.Account{
		"acct-1": {
			ID: "acct-1", Email: "leased@target.example", Host: "target.example", Status: "created",
			LeaseOwner: "task-7-worker-3", LeaseExpiresAt: time.Now().Add(time.Hour),
		},
	}}
	runtime := &accountToolRuntime{deps: accountToolDependencies{now: time.Now}, vault: vault}

	// A run that is NOT the owner, typing the owner string, must be refused.
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 8, IntentID: 1})
	if result, err := runtime.dispatch(ctx, accountToolInput{Action: "get", ID: "acct-1", Owner: "task-7-worker-3", Reveal: true}); err != nil {
		t.Fatalf("dispatch: %v", err)
	} else if body := fmt.Sprint(result); strings.Contains(body, "leased@target.example") {
		t.Fatalf("naming the owner must not grant the lease: %s", body)
	}

	// The owning run reaches it.
	ownerCtx := WithRunInfo(context.Background(), RunInfo{TaskID: 7, IntentID: 3})
	if result, err := runtime.dispatch(ownerCtx, accountToolInput{Action: "get", ID: "acct-1", Reveal: true}); err != nil {
		t.Fatalf("dispatch: %v", err)
	} else if body := fmt.Sprint(result); !strings.Contains(body, "leased@target.example") {
		t.Fatalf("the owning run must receive its leased account: %s", body)
	}
}

// Review finding p1-accounts-06(a): register provisioned a mailbox without ever
// checking the target against the task's declared scope, so a task could register on
// hosts outside the operator's target set (the approval ask was the only gate).
func TestAccountRegisterRefusesAHostOutsideTheTaskScope(t *testing.T) {
	vault := &fakeAccountVault{accounts: map[string]account.Account{}}
	mailbox := &fakeAccountMailbox{}
	checked := ""
	runtime := &accountToolRuntime{deps: accountToolDependencies{
		now:        time.Now,
		loadVault:  func() (accountVault, error) { return vault, nil },
		loadConfig: func() (account.Config, error) { return account.Config{}, nil },
		mailboxFor: func(account.Config) account.Mailbox { return mailbox },
		scopeAllows: func(_ int64, host string) (bool, error) {
			checked = host
			return host == "in-scope.example", nil
		},
	}, vault: vault}
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 42})

	result, err := runtime.dispatch(ctx, accountToolInput{
		Action: "register", Host: "out-of-scope.example", Count: 1, Owner: "ignored",
	})
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if body := fmt.Sprint(result); !strings.Contains(body, "outside the task scope") {
		t.Fatalf("a host outside the declared scope must be refused, got %s", body)
	}
	if checked != "out-of-scope.example" {
		t.Fatalf("the scope checker saw %q", checked)
	}
	if mailbox.createCalls != 0 {
		t.Fatalf("a refused registration must not provision a mailbox (%d calls)", mailbox.createCalls)
	}
}

// Review finding p1-accounts-06(b): the 60 s registration cooldown lived in a
// package-level map, so a restart (or a second process) forgot it and the anti-bulk
// control could be reset by restarting the server. With a shared state wired, the
// cooldown is read from and written to it.
type countingCooldownState struct {
	mu     sync.Mutex
	stored map[string]time.Time
	reads  int
	writes int
}

func (c *countingCooldownState) LastAttempt(target string) (time.Time, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	at, ok := c.stored[target]
	return at, ok, nil
}

func (c *countingCooldownState) SetLastAttempt(target string, at time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writes++
	if c.stored == nil {
		c.stored = map[string]time.Time{}
	}
	c.stored[target] = at
	return nil
}

func TestAccountRegisterCooldownUsesTheSharedState(t *testing.T) {
	vault := &fakeAccountVault{accounts: map[string]account.Account{}}
	state := &countingCooldownState{stored: map[string]time.Time{}}
	// The target is already in cooldown, recorded by a previous process.
	state.stored[accountToolTarget("target.example")] = time.Now().Add(-5 * time.Second)

	runtime := &accountToolRuntime{deps: accountToolDependencies{
		now:               time.Now,
		loadVault:         func() (accountVault, error) { return vault, nil },
		loadConfig:        func() (account.Config, error) { return account.Config{}, nil },
		mailboxFor:        func(account.Config) account.Mailbox { return &fakeAccountMailbox{} },
		registrationState: state,
	}, vault: vault}

	result, err := runtime.dispatch(context.Background(), accountToolInput{
		Action: "register", Host: "target.example", Count: 1,
	})
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if body := fmt.Sprint(result); !strings.Contains(body, "cooldown for this target") {
		t.Fatalf("a cooldown recorded by another process must still apply, got %s", body)
	}
	if state.reads == 0 {
		t.Fatal("the shared state was never consulted")
	}
	if state.writes != 0 {
		t.Fatalf("a refused registration must not record an attempt (%d writes)", state.writes)
	}
}

// The settings-backed implementation round-trips through JSON, which is what makes the
// cooldown survive a restart.
func TestSettingsRegistrationStateRoundTrips(t *testing.T) {
	var storedKey, storedValue string
	state := settingsRegistrationState{
		read: func(key string) (string, bool, error) {
			if key != storedKey || storedKey == "" {
				return "", false, nil
			}
			return storedValue, true, nil
		},
		write: func(key, value string) error {
			storedKey, storedValue = key, value
			return nil
		},
	}
	stamp := time.Now().UTC().Truncate(time.Second)
	if err := state.SetLastAttempt("example.org", stamp); err != nil {
		t.Fatalf("set: %v", err)
	}
	got, found, err := state.LastAttempt("example.org")
	if err != nil || !found {
		t.Fatalf("get: found=%v err=%v", found, err)
	}
	if !got.Equal(stamp) {
		t.Fatalf("round trip = %s, want %s", got, stamp)
	}
	if _, found, _ := state.LastAttempt("other.example"); found {
		t.Fatal("an unrelated target must have no record")
	}
	// Corrupt state must be an error, not a silent unlock.
	storedValue = "{not json"
	if _, _, err := state.LastAttempt("example.org"); err == nil {
		t.Fatal("corrupt cooldown state must be reported")
	}
}

// A provisioned provider is addressed by the account email. Importing one without an
// address would leave the poller matching an empty recipient, and recipientMatches
// treats an empty target as "any message" — on a shared alias inbox that would credit
// this account with another account's verification mail.
func TestAccountImportRequiresAnAddressForProvisionedProviders(t *testing.T) {
	for _, provider := range []string{"imap", "mailtm"} {
		t.Run(provider, func(t *testing.T) {
			vault := newFakeAccountVault()
			coreTool := newAccountToolForTest(vault, &fakeAccountMailbox{}, time.Now)
			result := callAccountTool(t, coreTool, fmt.Sprintf(
				`{"action":"import","id":"no-address","host":"target.example","provider":%q}`, provider))
			if !result.IsError || !strings.Contains(result.Flatten(), "requires its email address") {
				t.Fatalf("import of a %s account without an address = %q, want a refusal", provider, result.Flatten())
			}
			if _, present := vault.accounts["no-address"]; present {
				t.Fatalf("a refused %s import was still persisted", provider)
			}
		})
	}

	// A manual account is never polled, so an address stays optional for it.
	vault := newFakeAccountVault()
	coreTool := newAccountToolForTest(vault, &fakeAccountMailbox{}, time.Now)
	if result := callAccountTool(t, coreTool, `{"action":"import","id":"manual-1","host":"target.example"}`); result.IsError {
		t.Fatalf("manual import without an address was refused: %q", result.Flatten())
	}
	if _, present := vault.accounts["manual-1"]; !present {
		t.Fatal("a manual import without an address was not persisted")
	}
}

// Verification is selected by recipient address. An account with no address matches the
// first message any mailbox returns, so verify must refuse before dialling rather than
// credit the wrong account on a shared inbox.
func TestAccountVerifyRefusesAnAccountWithoutAnAddress(t *testing.T) {
	vault := newFakeAccountVault(account.Account{
		ID: "no-address", Host: "target.example", Provider: "mailtm", Status: "pending_verification",
	})
	mailbox := &fakeAccountMailbox{}
	coreTool := newAccountToolForTest(vault, mailbox, time.Now)

	result := callAccountTool(t, coreTool, `{"action":"verify","id":"no-address"}`)
	if !result.IsError || !strings.Contains(result.Flatten(), "cannot be attributed") {
		t.Fatalf("verify on an account without an address = %q, want a refusal", result.Flatten())
	}
	if mailbox.pollCalls != 0 {
		t.Fatalf("verify polled the mailbox %d times for an unattributable account", mailbox.pollCalls)
	}
}

// The per-task alias gate is scoped to the alias provider, so a task that did not opt in
// still imports a default-provider account as long as it carries an address. (The aliased
// import path itself is covered by the task opt-in tests.)
func TestAccountImportAcceptsADefaultProviderAddressWithoutTaskOptIn(t *testing.T) {
	vault := newFakeAccountVault()
	coreTool := newAccountToolForTest(vault, &fakeAccountMailbox{}, time.Now)

	result := callAccountTool(t, coreTool, `{"action":"import","id":"mailtm-1","host":"target.example","provider":"mailtm","email":"agent@mail.example"}`)
	if result.IsError {
		t.Fatalf("a default-provider import with an address was refused: %q", result.Flatten())
	}
	stored, present := vault.accounts["mailtm-1"]
	if !present {
		t.Fatal("a default-provider import was not persisted")
	}
	if stored.Provider != "mailtm" || stored.Email != "agent@mail.example" {
		t.Fatalf("stored provider/email = %q / %q", stored.Provider, stored.Email)
	}
}

// In live campaigns, 154/221 verify failures occurred because workers called verify
// without link_regex on HTML confirmation emails (which skipped link extraction and
// hit ErrNoVerification or footer-year ErrAmbiguousVerification). When link_regex is
// omitted and the message has a single confirmation link on the account's own host,
// verify must extract it automatically.
func TestAccountVerifyExtractsHostLinkWhenLinkRegexOmitted(t *testing.T) {
	vault := newFakeAccountVault(account.Account{
		ID:       "acc-link-default",
		Host:     "target.example",
		Provider: "mailtm",
		Email:    "agent@mail.example",
		Status:   "pending_verification",
	})
	mailbox := &fakeAccountMailbox{
		msg: account.Message{
			ID:      "msg-html-1",
			To:      []string{"agent@mail.example"},
			Subject: "Confirm your account",
			// GD-20 (account lane): extraction no longer guesses the action
			// link among several distinct host links (always ambiguous), so
			// this fixture carries the single host verification link.
			HTML: `<html><body>
				<a href="https://target.example/auth/verify?token=xyz987654">Verify Account</a>
			</body></html>`,
		},
	}
	coreTool := newAccountToolForTest(vault, mailbox, time.Now)
	result := callAccountTool(t, coreTool, `{"action":"verify","id":"acc-link-default","reveal":true}`)
	if result.IsError {
		t.Fatalf("verify without link_regex failed on host verification link: %s", result.Flatten())
	}
	if !strings.Contains(result.Flatten(), "https://target.example/auth/verify?token=xyz987654") {
		t.Fatalf("verify output missing extracted link: %s", result.Flatten())
	}
}

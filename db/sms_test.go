package db

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSMSCacheEncryptsBodiesAndQueries(t *testing.T) {
	d := openScratchDB(t, "_sms_it")
	d.SetMasterKey(secretKey(7))
	ctx := context.Background()
	name := "sms-cache-" + strings.ReplaceAll(t.Name(), "/", "-")
	acct := &SMSAccount{Label: name, PhoneE164: "+16063660099", ProjectID: "pho_prj_test", ResourceID: "pho_res_test", Enabled: true}
	if err := d.SaveSMSAccount(ctx, acct); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM sms_accounts WHERE id=$1`, acct.ID) })

	t1 := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)
	msgs := []SMSMessage{
		{ProviderMsgID: "pho_msg_a", Direction: "received", Sender: "+15550001111", Body: "Your verification code is 482913", ReceivedAt: &t1, ProviderCreatedAt: &t1, Status: "received"},
		{ProviderMsgID: "pho_msg_b", Direction: "received", Sender: "+15550002222", Body: "Hello from support", ReceivedAt: &t2, ProviderCreatedAt: &t2, Status: "received"},
	}
	if n, err := d.UpsertSMSMessages(ctx, acct.ID, msgs); err != nil || n != 2 {
		t.Fatalf("Upsert = %d, %v", n, err)
	}
	// At-rest body is sealed when a master key is set.
	var stored string
	if err := d.QueryRow(`SELECT body FROM sms_messages WHERE account_id=$1 AND provider_msg_id='pho_msg_a'`, acct.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, "482913") || !strings.HasPrefix(stored, encryptedPrefixForTest()) {
		t.Fatalf("stored SMS body is not encrypted: %q", stored)
	}
	got, err := d.ListSMSMessages(ctx, acct.ID, SMSMessageFilter{}, 10)
	if err != nil || len(got) != 2 {
		t.Fatalf("ListSMSMessages = %d (%v)", len(got), err)
	}
	if got[0].ProviderMsgID != "pho_msg_b" || got[1].Body != "Your verification code is 482913" {
		t.Fatalf("decrypted list = %+v", got)
	}
	otpOnly, err := d.ListSMSMessages(ctx, acct.ID, SMSMessageFilter{BodyContains: "482913"}, 10)
	if err != nil || len(otpOnly) != 1 || otpOnly[0].ProviderMsgID != "pho_msg_a" {
		t.Fatalf("body filter = %+v (%v)", otpOnly, err)
	}
	senderOnly, err := d.ListSMSMessages(ctx, acct.ID, SMSMessageFilter{SenderContains: "2222"}, 10)
	if err != nil || len(senderOnly) != 1 || senderOnly[0].ProviderMsgID != "pho_msg_b" {
		t.Fatalf("sender filter = %+v (%v)", senderOnly, err)
	}
	one, err := d.GetSMSMessageByProviderID(ctx, acct.ID, "pho_msg_a")
	if err != nil || one.Body != "Your verification code is 482913" || one.Sender != "+15550001111" {
		t.Fatalf("GetSMSMessageByProviderID = %+v (%v)", one, err)
	}
	latest, err := d.LatestSMSMessageID(ctx, acct.ID)
	if err != nil || latest == 0 {
		t.Fatalf("LatestSMSMessageID = %d (%v)", latest, err)
	}
	after, err := d.ListSMSMessages(ctx, acct.ID, SMSMessageFilter{AfterID: latest}, 10)
	if err != nil || len(after) != 0 {
		t.Fatalf("after watermark = %+v (%v)", after, err)
	}
	// Re-upsert must not duplicate and must keep the row id.
	if _, err := d.UpsertSMSMessages(ctx, acct.ID, msgs[:1]); err != nil {
		t.Fatal(err)
	}
	// An update that omits content must not wipe the cached body or sender.
	blank := msgs[:1]
	blank[0].Body = ""
	blank[0].Sender = ""
	if _, err := d.UpsertSMSMessages(ctx, acct.ID, blank); err != nil {
		t.Fatal(err)
	}
	if one, err := d.GetSMSMessageByProviderID(ctx, acct.ID, "pho_msg_a"); err != nil || one.Body == "" || one.Sender == "" {
		t.Fatalf("blank upsert wiped cached message: %+v (%v)", one, err)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM sms_messages WHERE account_id=$1`, acct.ID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("idempotent upsert count = %d (%v)", count, err)
	}
	if err := d.UpdateSMSSyncState(ctx, acct.ID, time.Now(), "rate limited"); err != nil {
		t.Fatal(err)
	}
	row, err := d.GetSMSAccount(ctx, acct.ID)
	if err != nil || row.LastSyncError != "rate limited" || row.LastSyncAt != nil {
		t.Fatalf("failed sync state = %+v (%v), want error only and no success watermark", row, err)
	}
	okAt := time.Now().UTC().Add(-time.Minute)
	if err := d.UpdateSMSSyncState(ctx, acct.ID, okAt, ""); err != nil {
		t.Fatal(err)
	}
	row, err = d.GetSMSAccount(ctx, acct.ID)
	if err != nil || row.LastSyncError != "" || row.LastSyncAt == nil || !row.LastSyncAt.Equal(okAt) {
		t.Fatalf("sync state = %+v (%v)", row, err)
	}
}

func TestSaveSMSAccountRejectsDuplicateProviderCoordinates(t *testing.T) {
	d := openScratchDB(t, "_sms_conflict_it")
	ctx := context.Background()
	first := &SMSAccount{Label: "sms-one", ProjectID: "pho_prj_conflict", ResourceID: "pho_res_conflict", Enabled: true}
	if err := d.SaveSMSAccount(ctx, first); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM sms_accounts WHERE id=$1`, first.ID) })
	second := &SMSAccount{Label: "sms-two", ProjectID: "pho_prj_other", ResourceID: "pho_res_other", Enabled: true}
	if err := d.SaveSMSAccount(ctx, second); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM sms_accounts WHERE id=$1`, second.ID) })
	dup := &SMSAccount{Label: "sms-dup", ProjectID: first.ProjectID, ResourceID: first.ResourceID, Enabled: true}
	if err := d.SaveSMSAccount(ctx, dup); err != ErrSMSAccountConflict {
		t.Fatalf("duplicate insert = %v, want ErrSMSAccountConflict", err)
	}
	// Re-pointing another row at the same coordinates also conflicts.
	second.ProjectID, second.ResourceID = first.ProjectID, first.ResourceID
	if err := d.SaveSMSAccount(ctx, second); err != ErrSMSAccountConflict {
		t.Fatalf("duplicate update = %v, want ErrSMSAccountConflict", err)
	}
}

func TestSMSLeaseSinglePerTaskAndTouchFences(t *testing.T) {
	d := openScratchDB(t, "_sms_lease_fence_it")
	ctx := context.Background()
	acctA := &SMSAccount{Label: "sms-lease-a", ProjectID: "pho_prj_lf_a", ResourceID: "pho_res_lf_a", Enabled: true}
	acctB := &SMSAccount{Label: "sms-lease-b", ProjectID: "pho_prj_lf_b", ResourceID: "pho_res_lf_b", Enabled: true}
	for _, acct := range []*SMSAccount{acctA, acctB} {
		if err := d.SaveSMSAccount(ctx, acct); err != nil {
			t.Fatal(err)
		}
		id := acct.ID
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM sms_accounts WHERE id=$1`, id) })
	}
	task, err := d.CreateTask("sms lease task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.CreateTask("sms other task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM sms_task_bindings WHERE task_id IN ($1,$2)`, task.ID, other.ID)
		_ = d.DeleteTask(task.ID)
		_ = d.DeleteTask(other.ID)
	})
	if _, err := d.ClaimSMSAccount(ctx, acctA.ID, task.ID, "task-a", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimSMSAccount(ctx, acctB.ID, task.ID, "task-b", time.Hour); err != nil {
		t.Fatal(err)
	}
	active, err := d.ActiveSMSBindingForTask(ctx, task.ID)
	if err != nil || active.ID != acctB.ID {
		t.Fatalf("active after switch = %+v (%v), want account %d", active, err, acctB.ID)
	}
	releasedA, err := d.GetSMSAccount(ctx, acctA.ID)
	if err != nil || releasedA.BoundTaskID != nil {
		t.Fatalf("previous account was not released when switching: %+v (%v)", releasedA, err)
	}
	if ok, err := d.TouchSMSBinding(ctx, acctB.ID, task.ID, time.Hour); err != nil || !ok {
		t.Fatalf("touch live lease = %v (%v), want true", ok, err)
	}
	if bound, err := d.SMSAccountBoundToTask(ctx, acctB.ID, task.ID); err != nil || !bound {
		t.Fatalf("bound check live = %v (%v)", bound, err)
	}
	if _, err := d.ReleaseSMSBinding(ctx, acctB.ID, task.ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.TouchSMSBinding(ctx, acctB.ID, task.ID, time.Hour); err != nil || ok {
		t.Fatalf("touch released lease = %v (%v), want false", ok, err)
	}
	if bound, err := d.SMSAccountBoundToTask(ctx, acctB.ID, task.ID); err != nil || bound {
		t.Fatalf("bound check released = %v (%v), want false", bound, err)
	}
	if _, err := d.ClaimSMSAccount(ctx, acctA.ID, other.ID, "other", time.Hour); err != nil {
		t.Fatalf("other task could not claim released account: %v", err)
	}
}

func TestSMSMessageBodyFilterScansPastFirstPageAndAfterIDIsNewestFirst(t *testing.T) {
	d := openScratchDB(t, "_sms_body_filter_it")
	ctx := context.Background()
	acct := &SMSAccount{Label: "sms-body-filter", ProjectID: "pho_prj_bf", ResourceID: "pho_res_bf", Enabled: true}
	if err := d.SaveSMSAccount(ctx, acct); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM sms_accounts WHERE id=$1`, acct.ID) })
	base := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	msgs := make([]SMSMessage, 0, 231)
	msgs = append(msgs, SMSMessage{ProviderMsgID: "pho_msg_needle", Direction: "received", Sender: "+15550001111", Body: "needle code 482913", ReceivedAt: &base, ProviderCreatedAt: &base})
	for i := 1; i <= 230; i++ {
		ts := base.Add(time.Duration(i) * time.Second)
		msgs = append(msgs, SMSMessage{
			ProviderMsgID: fmt.Sprintf("pho_msg_noise_%03d", i), Direction: "received", Sender: "+15550001111",
			Body: fmt.Sprintf("noise message %03d", i), ReceivedAt: &ts, ProviderCreatedAt: &ts,
		})
	}
	if n, err := d.UpsertSMSMessages(ctx, acct.ID, msgs); err != nil || n != 231 {
		t.Fatalf("upsert = %d (%v), want 231", n, err)
	}
	// The only matching body is older than the newest 200 rows.
	found, err := d.ListSMSMessages(ctx, acct.ID, SMSMessageFilter{BodyContains: "482913"}, 5)
	if err != nil || len(found) != 1 || found[0].ProviderMsgID != "pho_msg_needle" {
		t.Fatalf("body filter past first page = %+v (%v)", found, err)
	}
	needleRow, err := d.GetSMSMessageByProviderID(ctx, acct.ID, "pho_msg_needle")
	if err != nil {
		t.Fatal(err)
	}
	newest, err := d.ListSMSMessages(ctx, acct.ID, SMSMessageFilter{BodyContains: "noise", AfterID: needleRow.ID}, 1)
	if err != nil || len(newest) != 1 || newest[0].Body != "noise message 230" {
		t.Fatalf("after-id newest matching = %+v (%v)", newest, err)
	}
}

func TestEncryptPlaintextSecretsReSealsSMSBodies(t *testing.T) {
	d := openScratchDB(t, "_sms_reseal_it")
	ctx := context.Background()
	acct := &SMSAccount{Label: "sms-reseal", ProjectID: "pho_prj_reseal", ResourceID: "pho_res_reseal", Enabled: true}
	if err := d.SaveSMSAccount(ctx, acct); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM sms_accounts WHERE id=$1`, acct.ID) })
	msg := SMSMessage{ProviderMsgID: "pho_msg_reseal", Direction: "received", Body: "Your code is 482913"}
	if _, err := d.UpsertSMSMessages(ctx, acct.ID, []SMSMessage{msg}); err != nil {
		t.Fatal(err)
	}
	var before string
	if err := d.QueryRow(`SELECT body FROM sms_messages WHERE account_id=$1 AND provider_msg_id=$2`, acct.ID, msg.ProviderMsgID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if before != msg.Body {
		t.Fatalf("pre-key cached body was unexpectedly sealed: %q", before)
	}
	d.SetMasterKey(secretKey(11))
	if count, err := d.PlaintextSecretCount(); err != nil || count < 1 {
		t.Fatalf("PlaintextSecretCount = %d (%v), want at least the SMS body", count, err)
	}
	if n, err := d.EncryptPlaintextSecrets(); err != nil || n < 1 {
		t.Fatalf("EncryptPlaintextSecrets = %d (%v), want at least 1", n, err)
	}
	var after string
	if err := d.QueryRow(`SELECT body FROM sms_messages WHERE account_id=$1 AND provider_msg_id=$2`, acct.ID, msg.ProviderMsgID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(after, encryptedPrefixForTest()) || strings.Contains(after, "482913") {
		t.Fatalf("SMS body was not re-sealed: %q", after)
	}
	if again, err := d.EncryptPlaintextSecrets(); err != nil || again != 0 {
		t.Fatalf("second EncryptPlaintextSecrets = %d (%v), want 0", again, err)
	}
	got, err := d.ListSMSMessages(ctx, acct.ID, SMSMessageFilter{}, 5)
	if err != nil || len(got) != 1 || got[0].Body != msg.Body {
		t.Fatalf("decrypted re-sealed message = %+v (%v)", got, err)
	}
}

func encryptedPrefixForTest() string { return "enc:v1:" }

func TestSMSBindingsAreTaskScoped(t *testing.T) {
	d := openScratchDB(t, "_sms_bind_it")
	ctx := context.Background()
	acct := &SMSAccount{Label: "sms-bind-" + t.Name(), ProjectID: "pho_prj_bind", ResourceID: "pho_res_bind", Enabled: true}
	if err := d.SaveSMSAccount(ctx, acct); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM sms_accounts WHERE id=$1`, acct.ID) })
	taskA, err := d.CreateTask("sms task a", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := d.CreateTask("sms task b", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	aID, bID := taskA.ID, taskB.ID
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM sms_task_bindings WHERE task_id IN ($1,$2)`, aID, bID)
		_ = d.DeleteTask(aID)
		_ = d.DeleteTask(bID)
	})

	bound, err := d.ClaimSMSAccount(ctx, acct.ID, aID, "task-a", time.Hour)
	if err != nil || bound.TaskID != aID {
		t.Fatalf("claim A = %+v (%v)", bound, err)
	}
	// Same task renews idempotently.
	again, err := d.ClaimSMSAccount(ctx, acct.ID, aID, "task-a", 2*time.Hour)
	if err != nil || again.ID != bound.ID {
		t.Fatalf("renew A = %+v (%v)", again, err)
	}
	// Another task is refused while A holds the lease.
	if _, err := d.ClaimSMSAccount(ctx, acct.ID, bID, "task-b", time.Hour); err != ErrSMSAccountBusy {
		t.Fatalf("claim B while A holds lease = %v, want ErrSMSAccountBusy", err)
	}
	acc, err := d.GetSMSAccount(ctx, acct.ID)
	if err != nil || acc.BoundTaskID == nil || *acc.BoundTaskID != aID {
		t.Fatalf("account binding view = %+v (%v)", acc, err)
	}
	active, err := d.ActiveSMSBindingForTask(ctx, aID)
	if err != nil || active.ID != acct.ID {
		t.Fatalf("ActiveSMSBindingForTask = %+v (%v)", active, err)
	}
	if _, err := d.ActiveSMSBindingForTask(ctx, bID); err != ErrSMSAccountNotFound {
		t.Fatalf("task B active binding = %v, want not found", err)
	}
	// Release lets B claim it.
	if ok, err := d.ReleaseSMSBinding(ctx, acct.ID, aID); err != nil || !ok {
		t.Fatalf("release A = %v (%v)", ok, err)
	}
	if _, err := d.ClaimSMSAccount(ctx, acct.ID, bID, "task-b", time.Hour); err != nil {
		t.Fatalf("claim B after release: %v", err)
	}
	// Expiry releases on next operation.
	if _, err := d.ExecContext(ctx, `UPDATE sms_task_bindings SET expires_at=now()-interval '1 minute' WHERE account_id=$1 AND released_at IS NULL`, acct.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimSMSAccount(ctx, acct.ID, aID, "task-a", time.Hour); err != nil {
		t.Fatalf("claim A after expiry: %v", err)
	}
	if err := d.SaveSMSAccount(ctx, &SMSAccount{ID: acct.ID, Provider: "photon", Label: "disabled", ProjectID: acct.ProjectID, ResourceID: acct.ResourceID, Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimSMSAccount(ctx, acct.ID, bID, "task-b", time.Hour); err != ErrSMSAccountDisabled {
		t.Fatalf("disabled claim = %v, want ErrSMSAccountDisabled", err)
	}
}

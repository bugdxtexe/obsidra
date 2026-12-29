package db

import (
	"context"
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
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM sms_messages WHERE account_id=$1`, acct.ID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("idempotent upsert count = %d (%v)", count, err)
	}
	if err := d.UpdateSMSSyncState(ctx, acct.ID, time.Now(), "rate limited"); err != nil {
		t.Fatal(err)
	}
	row, err := d.GetSMSAccount(ctx, acct.ID)
	if err != nil || row.LastSyncError != "rate limited" || row.LastSyncAt == nil {
		t.Fatalf("sync state = %+v (%v)", row, err)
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

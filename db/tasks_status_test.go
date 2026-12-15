package db

import (
	"testing"
	"time"
)

func TestStampFirstRunMarksTaskRunningAndNeverRegressesTerminal(t *testing.T) {
	d := openSchemaTestDB(t)
	task, err := d.CreateTask("status task", "task status probe", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	var status string
	if err := d.QueryRow(`SELECT status FROM tasks WHERE id=$1`, task.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "created" {
		t.Fatalf("initial task status = %q, want created", status)
	}
	deadline, err := d.StampFirstRun(task.ID, 3600)
	if err != nil || deadline == nil {
		t.Fatalf("StampFirstRun deadline=%v err=%v", deadline, err)
	}
	var activeSince, firstRun *time.Time
	if err := d.QueryRow(`SELECT status,active_since,first_run_at FROM tasks WHERE id=$1`, task.ID).
		Scan(&status, &activeSince, &firstRun); err != nil {
		t.Fatal(err)
	}
	if status != "running" {
		t.Fatalf("task status after first run = %q, want running", status)
	}
	if activeSince == nil || firstRun == nil {
		t.Fatalf("active_since=%v first_run_at=%v, want both set", activeSince, firstRun)
	}

	// The clock stamps are idempotent; the status remains running.
	deadline2, err := d.StampFirstRun(task.ID, 3600)
	if err != nil || deadline2 == nil || !deadline2.Equal(*deadline) {
		t.Fatalf("second StampFirstRun moved deadline: %v -> %v err=%v", deadline, deadline2, err)
	}
	// A terminal writer wins; a late stamp must not regress it back to running.
	won, err := d.SetTerminalStatusGuarded(task.ID, "done")
	if err != nil || !won {
		t.Fatalf("terminal guard won=%v err=%v", won, err)
	}
	if _, err := d.StampFirstRun(task.ID, 3600); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT status FROM tasks WHERE id=$1`, task.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "done" {
		t.Fatalf("late StampFirstRun regressed terminal status to %q", status)
	}
}

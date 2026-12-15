package server

import (
	"fmt"
	"testing"
)

// TestSetTaskStatusGuardedInvokesTerminalHook pins the terminal transition hook
// used to release cloud-device leases when a task ends by timeout settlement
// (the path that left 12 task-84 pads leased until TTL).
func TestSetTaskStatusGuardedInvokesTerminalHook(t *testing.T) {
	f := newAPIFixture(t)
	task, err := f.pg.CreateTask("terminal hook task", "desc", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })

	m := &Manager{pg: f.pg, tasks: map[string]*Task{}}
	tid := fmt.Sprint(task.ID)
	got := make(chan string, 2)
	m.onTaskTerminal = func(id string) { got <- id }

	won, err := m.SetTaskStatusGuarded(tid, "timeout")
	if err != nil {
		t.Fatal(err)
	}
	if !won {
		t.Fatal("SetTaskStatusGuarded did not win a fresh task's first terminal transition")
	}
	select {
	case id := <-got:
		if id != tid {
			t.Fatalf("terminal hook got task %q, want %q", id, tid)
		}
	default:
		t.Fatal("terminal hook was not invoked for a won timeout transition")
	}

	// A second terminal transition must not invoke the hook again.
	if won, err := m.SetTaskStatusGuarded(tid, "done"); err != nil || won {
		t.Fatalf("second guarded terminal call won=%v err=%v, want false/nil", won, err)
	}
	select {
	case id := <-got:
		t.Fatalf("terminal hook invoked again for already-terminal task %s", id)
	default:
	}
}

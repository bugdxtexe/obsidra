package traffic

import "testing"

// TR-13: the main recorder must be able to drop one task's host policies
// without disturbing another task's policies on the same host. Registration
// is per-task (SetHostPolicyForTask); reads merge across tasks (strictest
// RPS, header union); clearing task A must recompute both from task B alone
// in the local map AND the shared registry (jump instances read the latter).
func TestClearHostPoliciesForTask(t *testing.T) {
	const taskA, taskB = int64(88001), int64(88002)
	main := &Traffic{}
	// Start clean in case a previous run/test leaked these task IDs/hosts.
	main.ClearHostPoliciesForTask(taskA, nil)
	main.ClearHostPoliciesForTask(taskB, nil)
	defer main.ClearHostPoliciesForTask(taskA, nil)
	defer main.ClearHostPoliciesForTask(taskB, nil)
	defer main.ClearHostPoliciesForTask(0, nil)

	main.SetHostPolicyForTask(taskA, "api.clearhost.test", HostTrafficPolicy{
		MaxRPS: 5, Burst: 1,
		RequiredHeaders: map[string]string{"X-A": "1", "X-Shared": "a"},
	})
	main.SetHostPolicyForTask(taskB, "api.clearhost.test", HostTrafficPolicy{
		MaxRPS:          50,
		RequiredHeaders: map[string]string{"X-B": "2"},
	})

	pol, ok := main.hostPolicyFor("api.clearhost.test")
	if !ok {
		t.Fatal("merged policy missing")
	}
	if pol.RequiredHeaders["X-A"] != "1" || pol.RequiredHeaders["X-B"] != "2" {
		t.Fatalf("merged headers = %v, want X-A and X-B", pol.RequiredHeaders)
	}
	if pol.MaxRPS != 5 {
		t.Fatalf("merged MaxRPS = %v, want strictest 5", pol.MaxRPS)
	}

	main.ClearHostPoliciesForTask(taskA, []string{"api.clearhost.test"})

	pol, ok = main.hostPolicyFor("api.clearhost.test")
	if !ok {
		t.Fatal("task B policy missing after clearing task A")
	}
	if _, present := pol.RequiredHeaders["X-A"]; present {
		t.Fatalf("cleared task A header still applied on main: %v", pol.RequiredHeaders)
	}
	if _, present := pol.RequiredHeaders["X-Shared"]; present {
		t.Fatalf("cleared task A shared header still applied on main: %v", pol.RequiredHeaders)
	}
	if pol.RequiredHeaders["X-B"] != "2" {
		t.Fatalf("task B header lost after clearing task A: %v", pol.RequiredHeaders)
	}
	if pol.MaxRPS != 50 {
		t.Fatalf("MaxRPS after clear = %v, want recomputed 50", pol.MaxRPS)
	}

	// Shared registry: jump instance for task B still sees B's policy,
	// jump instance for cleared task A sees neither A's nor B's.
	jumpB := &Traffic{}
	jumpB.SetPolicyTaskID(taskB)
	if polB, ok := jumpB.hostPolicyFor("api.clearhost.test"); !ok || polB.RequiredHeaders["X-B"] != "2" {
		t.Fatalf("jump B policy = %+v ok=%v, want X-B", polB, ok)
	}
	jumpA := &Traffic{}
	jumpA.SetPolicyTaskID(taskA)
	if polA, ok := jumpA.hostPolicyFor("api.clearhost.test"); ok {
		if _, leaked := polA.RequiredHeaders["X-A"]; leaked {
			t.Fatalf("jump A still sees cleared X-A: %v", polA.RequiredHeaders)
		}
		if _, leaked := polA.RequiredHeaders["X-B"]; leaked {
			t.Fatalf("jump A leaked task B policy: %v", polA.RequiredHeaders)
		}
	}
}

// TR-13: clearing with a bare domain must also drop that task's "*.domain"
// registration (task_policy registers root domains as "*.domain"), and
// clearing must never remove another owner's (incl. task 0) entries.
func TestClearHostPoliciesForTaskWildcardAndTaskZero(t *testing.T) {
	const taskA, taskB = int64(88003), int64(88004)
	main := &Traffic{}
	main.ClearHostPoliciesForTask(taskA, nil)
	main.ClearHostPoliciesForTask(taskB, nil)
	defer main.ClearHostPoliciesForTask(taskA, nil)
	defer main.ClearHostPoliciesForTask(taskB, nil)
	defer main.ClearHostPoliciesForTask(0, nil)

	main.SetHostPolicyForTask(taskA, "*.wildclear.test", HostTrafficPolicy{
		RequiredHeaders: map[string]string{"X-Wild": "1"},
	})
	main.SetHostPolicy("api.taskzero.test", HostTrafficPolicy{
		RequiredHeaders: map[string]string{"X-Main": "1"},
	})

	// Clearing a task must not touch the task-0 (main) registration.
	main.ClearHostPoliciesForTask(taskA, []string{"api.taskzero.test"})
	if pol, ok := main.hostPolicyFor("api.taskzero.test"); !ok || pol.RequiredHeaders["X-Main"] != "1" {
		t.Fatalf("task-0 policy removed by clearing another task: %+v ok=%v", pol, ok)
	}

	// Bare domain clears the "*.domain" pattern registered for root domains.
	main.ClearHostPoliciesForTask(taskA, []string{"wildclear.test"})
	if pol, ok := main.hostPolicyFor("sub.wildclear.test"); ok {
		if _, present := pol.RequiredHeaders["X-Wild"]; present {
			t.Fatalf("wildcard policy survived bare-domain clear: %v", pol.RequiredHeaders)
		}
	}

	// Empty host list clears all of that task's hosts, nobody else's.
	main.SetHostPolicyForTask(taskB, "api.emptyclear.test", HostTrafficPolicy{
		RequiredHeaders: map[string]string{"X-B": "2"},
	})
	main.SetHostPolicyForTask(taskA, "api.emptyclear.test", HostTrafficPolicy{
		RequiredHeaders: map[string]string{"X-A": "1"},
	})
	main.ClearHostPoliciesForTask(taskB, nil)
	pol, ok := main.hostPolicyFor("api.emptyclear.test")
	if !ok || pol.RequiredHeaders["X-A"] != "1" {
		t.Fatalf("task A policy lost by task B empty clear: %+v ok=%v", pol, ok)
	}
	if _, present := pol.RequiredHeaders["X-B"]; present {
		t.Fatalf("task B policy survived empty clear: %v", pol.RequiredHeaders)
	}
}

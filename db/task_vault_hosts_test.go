package db

import (
	"context"
	"testing"
)

// TestTaskVaultHostsCollectsTaskHosts: TaskVaultHosts returns the hosts an
// unscoped (task_id 0) vault record may belong to: task_scope domains, in-scope
// asset domains, canonical route authorities (port stripped) and observed
// traffic hosts — and nothing else.
func TestTaskVaultHostsCollectsTaskHosts(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("vault-hosts", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'root_domain','example.test','manual')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO assets(type,domain,root_domain) VALUES('subdomain','sub.example.test','example.test')`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO canonical_routes(task_id,authority,method,path_template) VALUES($1,'api.example.test:443','GET','/x')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO observations(task_id,exploration_id,host,method,url_template) VALUES($1,$2,'obs.example.test','GET','/y')`, task.ID, task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	hosts, err := d.TaskVaultHosts(context.Background(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, h := range hosts {
		got[h] = true
	}
	for _, want := range []string{"example.test", "sub.example.test", "api.example.test", "obs.example.test"} {
		if !got[want] {
			t.Errorf("TaskVaultHosts missing %q: %v", want, hosts)
		}
	}
	for _, unwanted := range []string{"dashboard.metapwn.com", "api.example.test:443"} {
		if got[unwanted] {
			t.Errorf("TaskVaultHosts must not contain %q: %v", unwanted, hosts)
		}
	}
	// A task with no scope/traffic has no hosts — unscoped vault records then
	// match nothing (only task-linked records remain relevant).
	other, err := d.CreateTaskWithOptions("vault-hosts-empty", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	empty, err := d.TaskVaultHosts(context.Background(), other.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(empty) != 0 {
		t.Fatalf("empty task hosts = %v, want none", empty)
	}
}

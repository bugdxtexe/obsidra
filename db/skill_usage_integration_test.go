package db

import "testing"

// TestSkillUsageLedgerAggregates: the adoption instrument works end to end at the
// database layer — a load is written, then aggregated per skill with tasks and agents.
func TestSkillUsageLedgerAggregates(t *testing.T) {
	d := openIntegrationDB(t)
	const skill = "sql-injection"
	if _, err := d.Exec(`DELETE FROM skill_usage WHERE skill=$1`, skill); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM skill_usage WHERE skill=$1`, skill) })
	rows := []SkillUsage{
		{Skill: skill, AgentKey: "worker", TaskID: 1, ArgsLen: 120, Found: true},
		{Skill: skill, AgentKey: "worker", TaskID: 2, ArgsLen: 80, Found: true},
		{Skill: skill, AgentKey: "planner", TaskID: 0, ArgsLen: 40, Found: true},
	}
	for i := range rows {
		if err := d.InsertSkillUsage(&rows[i]); err != nil {
			t.Fatalf("insert usage %d: %v", i, err)
		}
	}
	// A miss must not count as a load.
	if err := d.InsertSkillUsage(&SkillUsage{Skill: skill, AgentKey: "worker", Found: false}); err != nil {
		t.Fatal(err)
	}
	stats, err := d.SkillStats()
	if err != nil {
		t.Fatal(err)
	}
	var got *SkillStat
	for i := range stats {
		if stats[i].Skill == skill {
			got = &stats[i]
			break
		}
	}
	if got == nil {
		t.Fatalf("%s missing from SkillStats", skill)
	}
	if got.Calls != 3 {
		t.Errorf("calls = %d, want 3 (the miss must not count)", got.Calls)
	}
	if got.Tasks != 2 {
		t.Errorf("tasks = %d, want 2", got.Tasks)
	}
	if len(got.Agents) != 2 {
		t.Errorf("agents = %v, want worker and planner", got.Agents)
	}
	if got.LastUsed == nil {
		t.Error("last_used is nil")
	}
}

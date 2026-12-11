package agent

import "testing"

// A zero-value Planner (e.g. from struct-literal factories) must not panic in
// todoFor: p.todos is nil until lazy-initialized. Regression: the server
// suite panicked with "assignment to entry in nil map" at planner.go todoFor
// when a restored task's planner loop ran on a zero-value Planner.
func TestPlannerTodoForZeroValue(t *testing.T) {
	p := &Planner{}
	s1 := p.todoFor(42)
	if s1 == nil {
		t.Fatal("todoFor returned nil store")
	}
	s2 := p.todoFor(42)
	if s1 != s2 {
		t.Fatal("todoFor must return the same store per exploration")
	}
	if s3 := p.todoFor(43); s3 == s1 {
		t.Fatal("todoFor must return distinct stores per exploration")
	}
}

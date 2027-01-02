package agent

import (
	"fmt"
	"sync"
)

// keyedMutationLocks serializes read-modify-write tool handlers that persist
// graph nodes without a database row lock (surface/threat ledgers, reviewer
// feedback seen markers). The scope prefix keeps independent ledgers from
// blocking each other; task ID keeps different tasks independent.
var keyedMutationLocks sync.Map

func lockTaskMutation(scope string, taskID int64) func() {
	if taskID <= 0 {
		return func() {}
	}
	key := fmt.Sprintf("%s:%d", scope, taskID)
	m, _ := keyedMutationLocks.LoadOrStore(key, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// noop.go — the stateless StateStore.
// Get always returns nil, Read finds no session, and Update is a no-op.
package state

// NoopStore keeps no state: every request is evaluated on its own.
type NoopStore struct{}

// Get always returns nil.
func (n *NoopStore) Get(_ string) *Session { return nil }

// Read never calls fn and reports false.
func (n *NoopStore) Read(_ string, _ func(*Session)) bool { return false }

// Update does nothing.
func (n *NoopStore) Update(_ string, _ func(*Session)) {}

// Create cannot register a session in a stateless store.
func (n *NoopStore) Create(_ string, _ string, _ func(*Session)) bool { return false }

// UpdateExisting cannot update a session in a stateless store.
func (n *NoopStore) UpdateExisting(_ string, _ string, _ func(*Session)) bool { return false }

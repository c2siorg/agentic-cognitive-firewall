// Package state defines the StateStore interface and its implementations.
// v1 used noop.go (stateless). v2 injects ttl_store.go at startup.
// The pipeline calls the interface only.
package state

// StateStore holds per-session state across hook calls.
type StateStore interface {
	// Get returns a copy of the session's state, or nil if the session is
	// unknown or has expired.
	Get(sessionID string) *Session
	// Read calls fn with the live session and reports whether it exists and
	// has not expired; fn is not called otherwise. Read copies nothing, so it
	// suits a caller that needs a few values from a large session. fn runs
	// under the store's lock: it must be quick, must not change the session,
	// and must not keep the session or anything it holds after it returns.
	// Read does not renew the expiry.
	Read(sessionID string, fn func(*Session)) bool
	// Update applies fn to the session's state, creating the session if it does
	// not exist, and renews its expiry. fn runs under the store's lock, so it
	// must be quick and must not call back into the store.
	Update(sessionID string, fn func(*Session))
	// Create registers a managed session only when the key has no live entry.
	Create(sessionID, handle string, fn func(*Session)) bool
	// UpdateExisting applies fn only to the matching live session generation.
	UpdateExisting(sessionID, handle string, fn func(*Session)) bool
}

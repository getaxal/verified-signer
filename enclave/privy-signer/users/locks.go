package users

import "sync"

// userLocks gives every user a lock of their own.
//
// Whoever holds a user's lock is the only one reading that user's record from Privy or
// changing it. A second request for the same user waits its turn, and then finds what the
// first one did: the record it fetched, the wallets it created. That is what makes a repeated
// or concurrent request safe. It gets the same answer, and never a second wallet.
//
// Requests for different users never wait on each other.
//
// This is the only lock in the user service. Everything that writes a user's record takes it,
// so nothing else has to guard against two writers.
type userLocks struct {
	mu      sync.Mutex
	entries map[string]*userLock
}

type userLock struct {
	mu sync.Mutex

	// How many callers hold this lock or are waiting for it. The entry is dropped when the
	// last one leaves, so the map only ever holds users with a request in progress.
	callers int
}

// Takes a user's lock, waiting for it if another request for that user holds it, and returns
// the function that gives it back.
func (l *userLocks) lock(privyID string) (unlock func()) {
	l.mu.Lock()

	if l.entries == nil {
		l.entries = make(map[string]*userLock)
	}

	entry := l.entries[privyID]
	if entry == nil {
		entry = &userLock{}
		l.entries[privyID] = entry
	}
	entry.callers++

	l.mu.Unlock()

	entry.mu.Lock()

	return func() {
		entry.mu.Unlock()

		l.mu.Lock()
		defer l.mu.Unlock()

		entry.callers--
		if entry.callers == 0 {
			delete(l.entries, privyID)
		}
	}
}

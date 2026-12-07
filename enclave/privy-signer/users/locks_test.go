package users

import (
	"sync"
	"testing"
	"time"
)

// However many requests arrive for one user, one holds the lock at a time.
func TestUserLocks_OneHolderPerUserAtATime(t *testing.T) {
	var locks userLocks

	const callers = 100

	// Not atomic on purpose: the race detector reports it if two callers are ever inside.
	inside, most, entered := 0, 0, 0

	var done sync.WaitGroup
	for i := 0; i < callers; i++ {
		done.Add(1)
		go func() {
			defer done.Done()

			unlock := locks.lock("user")
			defer unlock()

			inside++
			entered++
			if inside > most {
				most = inside
			}
			time.Sleep(100 * time.Microsecond)
			inside--
		}()
	}
	done.Wait()

	if most != 1 {
		t.Errorf("%d callers held one user's lock at the same time, want 1", most)
	}
	if entered != callers {
		t.Errorf("%d callers got the lock, want %d", entered, callers)
	}
}

// A request for one user does not wait on a request for another.
func TestUserLocks_DifferentUsersDoNotWait(t *testing.T) {
	var locks userLocks

	unlockA := locks.lock("user-a")
	defer unlockA()

	got := make(chan struct{})
	go func() {
		unlockB := locks.lock("user-b")
		unlockB()
		close(got)
	}()

	select {
	case <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("a request for one user waited on another user's lock")
	}
}

// A second caller for the same user waits until the first is done.
func TestUserLocks_ASecondCallerWaitsForTheFirst(t *testing.T) {
	var locks userLocks

	unlock := locks.lock("user")

	got := make(chan struct{})
	go func() {
		second := locks.lock("user")
		second()
		close(got)
	}()

	select {
	case <-got:
		t.Fatal("a second caller got the lock while the first still held it")
	case <-time.After(100 * time.Millisecond):
	}

	unlock()

	select {
	case <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("the second caller never got the lock after the first gave it back")
	}
}

// The lock for a user is kept only while a request for them is in progress, so the set of
// locks does not grow with the number of users the enclave has ever seen.
func TestUserLocks_ForgetsUsersWithNothingInProgress(t *testing.T) {
	var locks userLocks

	unlockA := locks.lock("user-a")
	unlockB := locks.lock("user-b")

	// A second caller waiting on a held lock keeps it alive until it has had its turn.
	waited := make(chan struct{})
	go func() {
		again := locks.lock("user-a")
		again()
		close(waited)
	}()

	unlockB()
	unlockA()
	<-waited

	locks.mu.Lock()
	defer locks.mu.Unlock()

	if len(locks.entries) != 0 {
		t.Errorf("%d locks are still held in memory with no request in progress", len(locks.entries))
	}
}

package users

import (
	"runtime/debug"
	"sync"

	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	log "github.com/sirupsen/logrus"
)

// A wallet every user is owed on a chain: the first one, which the enclave creates for them.
type firstWallet struct {
	chainType string

	// Reports whether the user is owed this wallet and a create could give it to them.
	owed func(*data.PrivyUser) bool

	// The wallet on the user's record once it exists and Axal can sign with it.
	delegated func(*data.PrivyUser) *data.LinkedAccount
}

var (
	ethereumWallet = firstWallet{
		chainType: data.ChainTypeEthereum,
		owed: func(user *data.PrivyUser) bool {
			return firstDelegatedWallet(user, data.ChainTypeEthereum) == nil
		},
		delegated: func(user *data.PrivyUser) *data.LinkedAccount {
			return firstDelegatedWallet(user, data.ChainTypeEthereum)
		},
	}

	solanaWallet = firstWallet{
		chainType: data.ChainTypeSolana,
		// Privy creates nothing for a chain the user already holds an embedded wallet on. So a
		// user whose solana wallet was made without our signer is not owed one here: there is
		// nothing a create could do for them, and attaching a signer to an existing wallet
		// takes its owner's authorization, which only the user's own client can supply.
		owed: func(user *data.PrivyUser) bool {
			return firstDelegatedWallet(user, data.ChainTypeSolana) == nil && !user.HasEmbeddedSolWallet()
		},
		delegated: func(user *data.PrivyUser) *data.LinkedAccount {
			return firstDelegatedWallet(user, data.ChainTypeSolana)
		},
	}

	// The first wallets a user read makes sure of. To add a chain, add its wallet here.
	firstWallets = []firstWallet{ethereumWallet, solanaWallet}
)

// The user's first delegated wallet on a chain, or nil when they have none.
//
// A purpose wallet is delegated and on the chain too, so it is told apart by its tag: the
// external id the enclave gave it. Without this, a user's wealth plan wallet would pass for
// their first wallet on that chain.
func firstDelegatedWallet(user *data.PrivyUser, chainType string) *data.LinkedAccount {
	for _, acc := range user.LinkedAccounts {
		if acc.Delegated && acc.ChainType == chainType && acc.ExternalID == "" {
			return &acc
		}
	}

	return nil
}

// Reports whether the user is owed any of a set of first wallets.
func owesAny(user *data.PrivyUser, wallets []firstWallet) bool {
	for _, wallet := range wallets {
		if wallet.owed(user) {
			return true
		}
	}

	return false
}

// Creates whichever of a set of first wallets the user is owed, and returns their record with
// the new wallets on it. The caller holds the user's lock.
//
// The creates are sent at the same time, one call to Privy each, and this waits for all of
// them. So a call that creates two wallets takes as long as the slower one, and by the time
// it returns nothing is still running.
//
// If any wallet could not be created the call fails. The ones that were created are kept, so
// the next call asks only for what is still missing.
func (s *service) ensureFirstWalletsLocked(privyID string, user *data.PrivyUser, wallets []firstWallet) (*data.PrivyUser, *data.HttpError) {
	var missing []firstWallet
	for _, wallet := range wallets {
		if wallet.owed(user) {
			missing = append(missing, wallet)
		}
	}

	if len(missing) == 0 {
		return user, nil
	}

	// One create per chain, never several in one request to Privy: sent together, a rejection
	// of one wallet would reject the others with it.
	created := inParallel(len(missing), func(i int) ([]*data.LinkedAccount, *data.HttpError) {
		wallet := missing[i]

		log.Infof("User %s has no %s wallet, creating one for them", privyID, wallet.chainType)

		accounts, httpErr := s.privy.CreateEmbeddedWallet(privyID, wallet.chainType, s.signerID)
		if httpErr != nil {
			log.Errorf("could not create a %s wallet for user %s: %d %s", wallet.chainType, privyID, httpErr.Code, httpErr.Message.Message)
		}

		return accounts, httpErr
	})

	// The results are folded into the record here, one after another, by the request itself.
	// The user's lock is held, so nothing else is changing this record meanwhile.
	var failure *data.HttpError

	for i, wallet := range missing {
		httpErr := created[i].httpErr

		if httpErr == nil {
			// Privy answers with the whole user. Only this chain's wallets are taken from it,
			// and all of them: a user may hold several and callers select between them by
			// address, so dropping one here would make it unsignable. The rest of the answer
			// is already on the record, or is another create's to add.
			user = withAccounts(user, walletsOn(created[i].value, wallet.chainType))

			// Delegation is asserted rather than trusted. A wallet created without our signer
			// attached would serve user-initiated signing and fail every Axal-initiated one,
			// silently, at a time nobody is watching. A 200 that carried no wallet at all
			// ends here too.
			if wallet.delegated(user) == nil {
				log.Errorf("the %s wallet created for user %s did not come back delegated", wallet.chainType, privyID)
				httpErr = data.InternalServerError()
			}
		}

		if httpErr != nil && failure == nil {
			failure = httpErr
		}
	}

	// Whatever was created is kept, even when the call is about to fail over another wallet.
	// It exists at Privy now, and the next call has to find it and not ask for it again.
	s.cache.put(privyID, user)

	if failure != nil {
		return nil, failure
	}

	return user, nil
}

// The wallets on one chain among a set of linked accounts.
func walletsOn(accounts []*data.LinkedAccount, chainType string) []*data.LinkedAccount {
	wallets := make([]*data.LinkedAccount, 0, 1)
	for _, acc := range accounts {
		if acc != nil && acc.Type == "wallet" && acc.ChainType == chainType {
			wallets = append(wallets, acc)
		}
	}

	return wallets
}

// What one piece of work in a parallel run came back with.
type outcome[T any] struct {
	value   T
	httpErr *data.HttpError
}

// Runs n pieces of work at the same time and waits for all of them. The outcomes come back in
// the order the work was numbered.
//
// These are the only goroutines the user service starts, and none outlives the call that
// started it. A panic in one would end the process, since nothing above a goroutine catches
// it, and with the process every signature in flight. So a panic is reported as that piece of
// work having failed.
func inParallel[T any](n int, work func(i int) (T, *data.HttpError)) []outcome[T] {
	outcomes := make([]outcome[T], n)

	var running sync.WaitGroup
	for i := 0; i < n; i++ {
		running.Add(1)

		go func() {
			defer running.Done()

			defer func() {
				if r := recover(); r != nil {
					log.Errorf("work panicked: %v\n%s", r, debug.Stack())
					outcomes[i] = outcome[T]{httpErr: data.InternalServerError()}
				}
			}()

			value, httpErr := work(i)
			outcomes[i] = outcome[T]{value: value, httpErr: httpErr}
		}()
	}
	running.Wait()

	return outcomes
}

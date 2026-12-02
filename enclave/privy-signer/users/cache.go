package users

import (
	"time"

	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	"github.com/jellydator/ttlcache/v3"
)

const (
	// How long a user record is served without asking Privy again. Wallets are resolved out of
	// this record, and a create writes the record back when it changes, so this is bounded by
	// how stale the rest of the record may safely get -- linked emails, accepted terms, MFA --
	// rather than by the wallet set.
	userCacheTTL = 2 * time.Hour

	cacheCapacity = 1000
)

// userCache holds the user records the enclave has read, and is the only place they are kept.
//
// Whatever is stored here is what the enclave believes a user's wallets to be until it
// expires. A record is handed out as the caller's own copy, and a change is made by writing a
// new record, never by altering one in place: a record a caller is holding does not change
// underneath them.
//
// Reading needs no lock. Writing a user's record is done only while holding that user's lock
// (see userLocks), which is what keeps two writers from each starting from the old record.
type userCache struct {
	items *ttlcache.Cache[string, data.PrivyUser]
}

func newUserCache() *userCache {
	return &userCache{
		items: ttlcache.New(
			ttlcache.WithTTL[string, data.PrivyUser](userCacheTTL),
			ttlcache.WithCapacity[string, data.PrivyUser](cacheCapacity),
			// ttlcache extends an item's life on every read unless told not to. Left on, a user
			// who keeps signing would never have their record re-read from Privy and the TTL
			// above would quietly mean forever, which is exactly the case where staleness costs
			// the most.
			ttlcache.WithDisableTouchOnHit[string, data.PrivyUser](),
		),
	}
}

// The cached record for a user, as the caller's own copy, or nil when there is none.
func (c *userCache) get(privyID string) *data.PrivyUser {
	item := c.items.Get(privyID)
	if item == nil {
		return nil
	}

	user := item.Value()

	return &user
}

func (c *userCache) put(privyID string, user *data.PrivyUser) {
	c.items.Set(privyID, *user, ttlcache.DefaultTTL)
}

// Drops a user's record, so that the next read comes from Privy.
func (c *userCache) drop(privyID string) {
	c.items.Delete(privyID)
}

// Returns a copy of the user with a set of linked accounts folded in.
//
// The copy is not optional. A record is handed out as a shallow copy whose LinkedAccounts
// slice still shares its backing array with the cached entry, so merging in place would reach
// through and change the record underneath other readers.
func withAccounts(user *data.PrivyUser, accounts []*data.LinkedAccount) *data.PrivyUser {
	updated := *user
	updated.LinkedAccounts = append([]data.LinkedAccount(nil), user.LinkedAccounts...)
	mergeLinkedAccounts(&updated, accounts)

	return &updated
}

// Folds linked accounts that Privy returned into the user.
//
// Privy may echo the user's full account set rather than only the wallet just created, so
// a plain append would duplicate what we already hold. The merge has to be safe to repeat.
//
// A wallet Privy holds carries an id. It is matched on that id: one already on the user is
// refreshed in place, and a new one is added.
//
// Every other account has no id: an email, a wallet linked from outside, a social login. Those
// are matched on what they are -- type, chain and address -- and added only as far as the user
// is short of them. An echoed account is therefore left alone, and one that is new is still
// added. Counting, and not just checking for presence, is what keeps two accounts that look
// alike here from being taken for one: several account types carry nothing this record
// decodes to tell them apart.
func mergeLinkedAccounts(user *data.PrivyUser, accounts []*data.LinkedAccount) {
	positions := make(map[string]int, len(user.LinkedAccounts))
	held := make(map[accountKind]int)

	for i, acc := range user.LinkedAccounts {
		if acc.WalletID != "" {
			positions[acc.WalletID] = i
		} else {
			held[kindOf(&acc)]++
		}
	}

	for _, acc := range accounts {
		if acc == nil {
			continue
		}

		if acc.WalletID == "" {
			// One the user already holds accounts for one in the response.
			if kind := kindOf(acc); held[kind] > 0 {
				held[kind]--
				continue
			}

			user.LinkedAccounts = append(user.LinkedAccounts, *acc)
			continue
		}

		if i, seen := positions[acc.WalletID]; seen {
			user.LinkedAccounts[i] = *acc
			continue
		}

		user.LinkedAccounts = append(user.LinkedAccounts, *acc)
		positions[acc.WalletID] = len(user.LinkedAccounts) - 1
	}
}

// What a linked account with no id is told apart by.
type accountKind struct {
	accountType string
	chainType   string
	address     string
}

func kindOf(acc *data.LinkedAccount) accountKind {
	return accountKind{accountType: acc.Type, chainType: acc.ChainType, address: acc.Address}
}

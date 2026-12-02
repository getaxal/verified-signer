package users

import (
	"sync/atomic"
	"testing"

	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
)

func ethWalletCount(user data.PrivyUser) int {
	n := 0
	for _, acc := range user.LinkedAccounts {
		if acc.Delegated && acc.ChainType == "ethereum" {
			n++
		}
	}
	return n
}

// The cache must already agree with Privy by the time the user read returns, so a caller
// that reads a user and immediately signs with a wallet it was given finds the wallet there.
func TestGetUser_CacheIsConsistentBeforeReturning(t *testing.T) {
	cli, _ := newWalletProvisioningClient(t, 0)

	wallet, httpErr := ethWealthPlanWallet(t, cli)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}

	item := cli.cache.items.Get(walletTestPrivyID)
	if item == nil {
		t.Fatal("user record is not cached after creating a wallet")
	}
	cached := item.Value()

	if cached.GetEthDelegatedWalletByAddress(wallet.Address) == nil {
		t.Error("the newly created wallet is missing from the cached user record")
	}
	if cached.GetEthDelegatedWalletByAddress(walletZeroAddr) == nil {
		t.Error("wallet 0 was lost from the cached user record")
	}
	if got := ethWalletCount(cached); got != 2 {
		t.Errorf("cached delegated eth wallets = %d, want 2", got)
	}
}

// Following the user read with a signature must not need another round trip: the record was
// written back rather than evicted, so there is nothing to refetch.
func TestGetUser_NewWealthPlanWalletResolvesWithoutARefetch(t *testing.T) {
	cli, state := newWalletProvisioningClient(t, 0)

	wallet, httpErr := ethWealthPlanWallet(t, cli)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}
	fetches := atomic.LoadInt64(&state.getCount)

	resolved, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, wallet.Address)
	if httpErr != nil {
		t.Fatalf("newly created wallet did not resolve: %+v", httpErr)
	}
	if resolved.WalletID != wallet.WalletID {
		t.Errorf("resolved wallet %s, want %s", resolved.WalletID, wallet.WalletID)
	}
	if got := atomic.LoadInt64(&state.getCount); got != fetches {
		t.Errorf("Privy GETs = %d, want %d (the user read should have left the cache usable)", got, fetches)
	}
}

// Tagging a wallet on a user's record must not reach through a copy of the record that was
// handed out earlier and change that copy in place. A record is handed out as a shallow copy,
// so its accounts share their backing array with the cached entry.
func TestGetUser_DoesNotMutateARecordAlreadyHandedOut(t *testing.T) {
	// A user whose wealth plan wallets already exist at Privy. Privy's record lists them without
	// their tags, so the user read finds each by its tag and writes the tag onto the account
	// that is already on the record.
	state := &resolveServer{
		accounts: []data.LinkedAccount{walletZeroAccount(), walletOneAccount("")},
		wallet:   walletOneObject(),
	}
	cli := newResolveClient(t, state)

	// A signature reads the user without tagging anything, and holds the record it was given.
	if _, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, walletZeroAddr); httpErr != nil {
		t.Fatalf("DelegatedWallet() error = %+v", httpErr)
	}

	held := cli.cache.get(walletTestPrivyID)
	if held == nil {
		t.Fatal("the lookup left no record in the cache")
	}

	if _, httpErr := cli.GetUser(walletTestPrivyID); httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}

	for _, acc := range held.LinkedAccounts {
		if acc.ExternalID != "" {
			t.Errorf("a record read before the user read now shows wallet %s tagged %q — the merge wrote through a shared backing array", acc.WalletID, acc.ExternalID)
		}
	}

	if after := cli.cache.get(walletTestPrivyID); after.GetDelegatedWalletByExternalID(data.ChainTypeEthereum, resolveExternalID) == nil {
		t.Error("the cached record does not show the eth wealth plan wallet under its tag after the user read")
	}
}

// The TTL has to be a ceiling measured from the last real read. Left to slide, the users
// who sign most would be the ones whose record is never refreshed.
func TestUserCache_TTLDoesNotSlideOnReads(t *testing.T) {
	cli, state := newWalletProvisioningClient(t, 0)

	if _, httpErr := cli.GetUser(walletTestPrivyID); httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}
	before := cli.cache.items.Get(walletTestPrivyID).ExpiresAt()
	fetches := atomic.LoadInt64(&state.getCount)

	for i := 0; i < 5; i++ {
		if _, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, walletZeroAddr); httpErr != nil {
			t.Fatalf("DelegatedWallet() error = %+v", httpErr)
		}
	}

	if after := cli.cache.items.Get(walletTestPrivyID).ExpiresAt(); !after.Equal(before) {
		t.Errorf("user TTL slid forward on reads: %v -> %v", before, after)
	}
	if got := atomic.LoadInt64(&state.getCount); got != fetches {
		t.Errorf("Privy GETs = %d, want %d: a lookup for a cached user reads nothing", got, fetches)
	}
}

package users

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
)

const testRacePrivyID = "did:privy:concurrencytest0001"

// walletlessUserJSON returns a Privy user with NO wallet on either chain, forcing both
// the create-wallet POST for each chain.
func walletlessUserJSON(id string) string {
	user := data.PrivyUser{
		PrivyID: id,
		LinkedAccounts: []data.LinkedAccount{
			{Type: "email", Address: "test@example.com"},
		},
	}
	b, _ := json.Marshal(user)
	return string(b)
}

// delegatedWalletResponseJSON returns a create-wallet response containing a
// delegated ethereum wallet, mirroring what Privy returns on success.
func delegatedWalletResponseJSON() string {
	resp := data.CreateWalletResponse{
		ID: "wallet_created_1",
		LinkedAccounts: []*data.LinkedAccount{
			{
				WalletID:  "wallet_created_1",
				Type:      "wallet",
				ChainType: "ethereum",
				Address:   "0xabc0000000000000000000000000000000000001",
				Delegated: true,
			},
		},
	}
	b, _ := json.Marshal(resp)
	return string(b)
}

// delegatedSolWalletResponseJSON is the same for the solana create: the embedded wallet,
// delegated, as Privy renders it on the user.
func delegatedSolWalletResponseJSON() string {
	account := solWalletAccount()
	resp := data.CreateWalletResponse{
		ID:             testRacePrivyID,
		LinkedAccounts: []*data.LinkedAccount{&account},
	}
	b, _ := json.Marshal(resp)
	return string(b)
}

// Reads which chain a create-wallet POST asked for. The two creates share a path, so the
// body is the only thing that tells them apart.
func createdChainType(t *testing.T, r *http.Request) string {
	t.Helper()

	var body data.CreateWalletRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		t.Errorf("create-wallet POST body did not decode: %v", err)
		return ""
	}
	if len(body.PrivyWalletCreateRequestWallets) != 1 {
		t.Errorf("create-wallet POST asked for %d wallets, want 1 per request", len(body.PrivyWalletCreateRequestWallets))
		return ""
	}

	return body.PrivyWalletCreateRequestWallets[0].ChainType
}

// newWalletlessUserService builds a user service wired to a mock Privy HTTP server that
// serves one user with no wallets.
// getCount / postCount / solPostCount let tests assert exactly how many times each Privy
// endpoint was hit; the two POST counts are the eth and the solana create. A configurable
// delay on the GET widens the race window so concurrent callers reliably overlap inside the
// (former) check-then-create gap.
func newWalletlessUserService(t *testing.T, getDelay time.Duration) (*service, *int64, *int64, *int64) {
	t.Helper()

	var getCount, postCount, solPostCount int64
	var wallets walletAPI

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The wealth plan wallets come from Privy's wallet API, which is not what these tests
		// are about. It gets first refusal, ahead of the routes that match on a path's ending.
		if wallets.handle(w, r) {
			return
		}

		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/users/") && !strings.HasSuffix(r.URL.Path, "/wallets"):
			atomic.AddInt64(&getCount, 1)
			if getDelay > 0 {
				time.Sleep(getDelay)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(walletlessUserJSON(testRacePrivyID)))

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/wallets"):
			if createdChainType(t, r) == data.ChainTypeSolana {
				atomic.AddInt64(&solPostCount, 1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(delegatedSolWalletResponseJSON()))
				return
			}

			atomic.AddInt64(&postCount, 1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(delegatedWalletResponseJSON()))

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	cli := newTestService(t, server)

	return cli, &getCount, &postCount, &solPostCount
}

// TestGetUser_ConcurrentFirstTime_CreatesAtMostOneWallet fires N concurrent
// first-time GetUser calls for the SAME privyId against a mocked Privy layer and
// asserts the create-wallet POST is invoked AT MOST ONCE per chain. If callers did not
// share one create per chain, every goroutine would read a wallet-less user, find the
// wallet owed, and POST -> N wallets.
func TestGetUser_ConcurrentFirstTime_CreatesAtMostOneWallet(t *testing.T) {
	const n = 50

	// Delay the GET so all N goroutines are guaranteed to overlap in the window.
	cli, getCount, postCount, solPostCount := newWalletlessUserService(t, 100*time.Millisecond)

	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make([]*data.PrivyUser, n)
	errs := make([]*data.HttpError, n)

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start // barrier: release all goroutines at once
			user, httpErr := cli.GetUser(testRacePrivyID)
			results[idx] = user
			errs[idx] = httpErr
		}(i)
	}

	close(start)
	wg.Wait()

	if got := atomic.LoadInt64(postCount); got != 1 {
		t.Fatalf("create-wallet POST count = %d, want exactly 1", got)
	}

	// The solana wallet has a critical section of its own, and collapses the same way: a
	// second create here is a second solana address for one user.
	if got := atomic.LoadInt64(solPostCount); got != 1 {
		t.Fatalf("create-solana-wallet POST count = %d, want exactly 1", got)
	}

	// Both creates write into one cached record. Each has to add to what the other left
	// there, or the later write drops the earlier wallet.
	cached := cli.cache.get(testRacePrivyID)
	if cached == nil || cached.GetUsersEthDelegatedWallet() == nil || cached.GetUsersSolDelegatedWallet() == nil {
		t.Errorf("cached record does not hold both wallets: %+v", cached)
	}

	// One read for all of them, and one more after the wealth plan wallets were made, to take
	// their place on the record from Privy.
	if got := atomic.LoadInt64(getCount); got != 2 {
		t.Errorf("GET user count = %d, want exactly 2 (calls should collapse)", got)
	}

	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Errorf("goroutine %d got error: %+v", i, errs[i])
			continue
		}
		if results[i] == nil {
			t.Errorf("goroutine %d got nil user", i)
			continue
		}
		if results[i].GetUsersEthDelegatedWallet() == nil {
			t.Errorf("goroutine %d: user is missing delegated eth wallet", i)
		}
		if results[i].GetUsersSolDelegatedWallet() == nil {
			t.Errorf("goroutine %d: user is missing delegated solana wallet", i)
		}
	}
}

// TestGetUser_RepeatedCallsAfterSuccess_HitCache verifies that once a wallet has
// been created and cached, subsequent sequential calls serve from cache and issue
// no further GET or POST to Privy.
func TestGetUser_RepeatedCallsAfterSuccess_HitCache(t *testing.T) {
	cli, getCount, postCount, solPostCount := newWalletlessUserService(t, 0)

	user, httpErr := cli.GetUser(testRacePrivyID)
	if httpErr != nil {
		t.Fatalf("first GetUser errored: %+v", httpErr)
	}
	if user == nil || user.GetUsersEthDelegatedWallet() == nil {
		t.Fatal("first GetUser returned no delegated wallet")
	}
	if user.GetUsersSolDelegatedWallet() == nil {
		t.Fatal("first GetUser returned no delegated solana wallet")
	}

	for i := 0; i < 10; i++ {
		if _, err := cli.GetUser(testRacePrivyID); err != nil {
			t.Fatalf("cached GetUser %d errored: %+v", i, err)
		}
	}

	if got := atomic.LoadInt64(getCount); got != 2 {
		t.Errorf("GET user count = %d, want 2, both from the first call (subsequent calls must hit cache)", got)
	}
	if got := atomic.LoadInt64(postCount); got != 1 {
		t.Errorf("create-wallet POST count = %d, want 1", got)
	}
	if got := atomic.LoadInt64(solPostCount); got != 1 {
		t.Errorf("create-solana-wallet POST count = %d, want 1", got)
	}
}

// TestGetUser_ErrorIsNotCached confirms that a failed create-wallet does NOT
// poison the cache: the next call must retry the create rather than returning a
// cached failure.
func TestGetUser_ErrorIsNotCached(t *testing.T) {
	var getCount, postCount, solPostCount int64
	var wallets walletAPI
	failPost := int64(1) // first eth POST fails, subsequent ones succeed

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wallets.handle(w, r) {
			return
		}

		switch {
		case r.Method == http.MethodGet && !strings.HasSuffix(r.URL.Path, "/wallets"):
			atomic.AddInt64(&getCount, 1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(walletlessUserJSON(testRacePrivyID)))

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/wallets"):
			if createdChainType(t, r) == data.ChainTypeSolana {
				atomic.AddInt64(&solPostCount, 1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(delegatedSolWalletResponseJSON()))
				return
			}

			atomic.AddInt64(&postCount, 1)
			if atomic.CompareAndSwapInt64(&failPost, 1, 0) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"privy boom"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(delegatedWalletResponseJSON()))

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)

	cli := newTestService(t, server)

	// First call fails at the create-wallet step.
	if _, httpErr := cli.GetUser(testRacePrivyID); httpErr == nil {
		t.Fatal("expected first GetUser to error from failing POST")
	}

	// The failure must NOT have been cached: a retry should create the wallet and succeed.
	user, httpErr := cli.GetUser(testRacePrivyID)
	if httpErr != nil {
		t.Fatalf("retry after failure errored (error was cached?): %+v", httpErr)
	}
	if user == nil || user.GetUsersEthDelegatedWallet() == nil {
		t.Fatal("retry did not return a delegated wallet")
	}

	// The record itself was read successfully and is not what failed, so the retry repeats
	// the create and not the read.
	// One read by the call that failed, and none by the retry until the wealth plan wallets
	// were made. The record was read fine, so only the create is retried.
	if got := atomic.LoadInt64(&getCount); got != 2 {
		t.Errorf("GET user count = %d, want 2", got)
	}
	if got := atomic.LoadInt64(&postCount); got != 2 {
		t.Errorf("create-wallet POST count = %d, want 2 (one failed + one successful retry)", got)
	}

	// The solana create is sent beside the eth one, so it went out with the read that failed.
	// Its wallet was kept, and the retry does not ask for it again.

	if got := atomic.LoadInt64(&solPostCount); got != 1 {
		t.Errorf("create-solana-wallet POST count = %d, want 1 (it does not depend on the eth create, and is not repeated)", got)
	}
}

// Delegation is asserted, not assumed. An eth wallet that comes back without our signer would
// serve the user and fail every Axal signature, so the read that created it fails instead of
// handing back a wallet the enclave cannot sign with. A 200 that carried no wallet at all is
// the same failure.
func TestGetUser_AnEthWalletThatDidNotComeBackDelegatedFailsTheRead(t *testing.T) {
	undelegated := walletZeroAccount()
	undelegated.Delegated = false

	solana := solWalletAccount()

	for name, answer := range map[string][]*data.LinkedAccount{
		"a wallet without our signer": {&undelegated},
		"no wallet at all":            {},
	} {
		t.Run(name, func(t *testing.T) {
			privy := &fakePrivy{
				user: data.PrivyUser{PrivyID: walletTestPrivyID, LinkedAccounts: []data.LinkedAccount{emailAccount()}},
				created: map[string][]*data.LinkedAccount{
					data.ChainTypeEthereum: answer,
					data.ChainTypeSolana:   {&solana},
				},
			}
			cli := newService(privy, testSignerID)

			user, httpErr := cli.GetUser(walletTestPrivyID)
			if httpErr == nil {
				t.Fatalf("GetUser() returned %+v, want a failure", user)
			}
			if httpErr.Code != 500 {
				t.Errorf("Code = %d, want 500", httpErr.Code)
			}

		})
	}
}

// A create takes its own chain's wallets from Privy's answer and nothing else. The answer is
// the whole user, and what it says of another chain's wallets must not replace what the enclave
// holds for them: a purpose wallet's external id is on the cached record and not in Privy's
// answer, and losing it would cost a lookup on every later request for that wallet.
func TestGetUser_ACreateLeavesOtherChainsWalletsAsTheyAre(t *testing.T) {
	const externalID = "cm00000000000000000001-wealth"

	// As Privy lists them: neither carries an external id.
	walletZero := walletZeroAccount()
	purpose := walletOneAccount("")
	solana := solWalletAccount()

	privy := &fakePrivy{
		user: data.PrivyUser{PrivyID: walletTestPrivyID, LinkedAccounts: []data.LinkedAccount{walletZero, purpose}},
		created: map[string][]*data.LinkedAccount{
			data.ChainTypeSolana: {&walletZero, &purpose, &solana},
		},
	}
	cli := newService(privy, testSignerID)

	// The record as the enclave holds it once the purpose wallet has been provisioned.
	cli.cache.put(walletTestPrivyID, &data.PrivyUser{
		PrivyID:        walletTestPrivyID,
		LinkedAccounts: []data.LinkedAccount{walletZero, walletOneAccount(externalID)},
	})

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}
	if user.GetUsersSolDelegatedWallet() == nil {
		t.Fatal("the solana wallet was not created")
	}
	if got := privy.createCount(data.ChainTypeSolana); got != 1 {
		t.Errorf("solana creates = %d, want 1", got)
	}

	for name, record := range map[string]*data.PrivyUser{"returned": user, "cached": cli.cache.get(walletTestPrivyID)} {
		if record.GetEthDelegatedWalletByExternalID(externalID) == nil {
			t.Errorf("%s record lost the purpose wallet's external id when the solana wallet was created", name)
		}
		// Wallet 0, the purpose wallet it already had, the solana wallet, and the two wealth
		// plan wallets the same read provisions.
		if got := len(record.LinkedAccounts); got != 5 {
			t.Errorf("%s record has %d linked accounts, want 5: %+v", name, got, record.LinkedAccounts)
		}
	}
}

// A user's first wallet on a chain is the one that carries no tag. A wealth plan wallet is
// delegated and on the same chain, and must not pass for it: a user with only a wealth plan
// wallet on a chain is still owed their first wallet there.
func TestFirstDelegatedWallet_IsNotAPurposeWallet(t *testing.T) {
	first := data.LinkedAccount{WalletID: "w0", Type: "wallet", ChainType: data.ChainTypeEthereum, Delegated: true}
	wealth := data.LinkedAccount{WalletID: "w1", Type: "wallet", ChainType: data.ChainTypeEthereum, Delegated: true, ExternalID: "u-wealth_plan"}

	both := &data.PrivyUser{LinkedAccounts: []data.LinkedAccount{wealth, first}}
	if got := firstDelegatedWallet(both, data.ChainTypeEthereum); got == nil || got.WalletID != "w0" {
		t.Errorf("first wallet = %+v, want w0 even though the wealth plan wallet is listed ahead of it", got)
	}

	onlyWealth := &data.PrivyUser{LinkedAccounts: []data.LinkedAccount{wealth}}
	if got := firstDelegatedWallet(onlyWealth, data.ChainTypeEthereum); got != nil {
		t.Errorf("first wallet = %+v, want none for a user who holds only a wealth plan wallet", got)
	}
	if !ethereumWallet.owed(onlyWealth) {
		t.Error("a user who holds only a wealth plan wallet on eth is not treated as owed their first eth wallet")
	}

	if got := firstDelegatedWallet(both, data.ChainTypeSolana); got != nil {
		t.Errorf("first solana wallet = %+v, want none", got)
	}
}

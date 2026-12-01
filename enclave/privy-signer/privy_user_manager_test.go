package privysigner

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getaxal/verified-signer/enclave"
	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	"github.com/jellydator/ttlcache/v3"
)

const testRacePrivyID = "did:privy:concurrencytest0001"

// walletlessUserJSON returns a Privy user with NO wallet on either chain, forcing both
// ensureEthWallet and ensureSolWallet down the create-wallet POST path.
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

// newTestPrivyClient builds a PrivyClient wired to a mock Privy HTTP server.
// getCount / postCount / solPostCount let tests assert exactly how many times each Privy
// endpoint was hit; the two POST counts are the eth and the solana create. A configurable
// delay on the GET widens the race window so concurrent callers reliably overlap inside the
// (former) check-then-create gap.
func newTestPrivyClient(t *testing.T, getDelay time.Duration) (*PrivyClient, *int64, *int64, *int64) {
	t.Helper()

	var getCount, postCount, solPostCount int64

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

	cache := ttlcache.New(
		ttlcache.WithTTL[string, data.PrivyUser](30*time.Minute),
		ttlcache.WithCapacity[string, data.PrivyUser](1000),
	)

	cli := &PrivyClient{
		Environment: "test",
		baseUrl:     server.URL,
		client:      server.Client(),
		teeConfig: &enclave.TEEConfig{
			Privy: enclave.PrivyConfig{
				AppID:                 "test-app",
				DelegatedActionsKeyId: "test-signer-id",
			},
		},
		userCache: cache,
	}
	t.Cleanup(cli.waitForBackground)

	return cli, &getCount, &postCount, &solPostCount
}

// TestGetUser_ConcurrentFirstTime_CreatesAtMostOneWallet fires N concurrent
// first-time GetUser calls for the SAME privyId against a mocked Privy layer and
// asserts the create-wallet POST is invoked AT MOST ONCE per chain. Without the
// singleflight guard on each chain's create, every goroutine would read a wallet-less
// user, pass the check in ensureEthWallet, and POST -> N wallets.
func TestGetUser_ConcurrentFirstTime_CreatesAtMostOneWallet(t *testing.T) {
	const n = 50

	// Delay the GET so all N goroutines are guaranteed to overlap in the window.
	cli, getCount, postCount, solPostCount := newTestPrivyClient(t, 100*time.Millisecond)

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
	cached := cli.cachedUser(testRacePrivyID)
	if cached == nil || cached.GetUsersEthDelegatedWallet() == nil || cached.GetUsersSolDelegatedWallet() == nil {
		t.Errorf("cached record does not hold both wallets: %+v", cached)
	}

	if got := atomic.LoadInt64(getCount); got != 1 {
		t.Errorf("GET user count = %d, want exactly 1 (calls should collapse)", got)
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
	cli, getCount, postCount, solPostCount := newTestPrivyClient(t, 0)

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

	if got := atomic.LoadInt64(getCount); got != 1 {
		t.Errorf("GET user count = %d, want 1 (subsequent calls must hit cache)", got)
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
	failPost := int64(1) // first eth POST fails, subsequent ones succeed

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

	cache := ttlcache.New(
		ttlcache.WithTTL[string, data.PrivyUser](30*time.Minute),
		ttlcache.WithCapacity[string, data.PrivyUser](1000),
	)
	cli := &PrivyClient{
		Environment: "test",
		baseUrl:     server.URL,
		client:      server.Client(),
		teeConfig: &enclave.TEEConfig{
			Privy: enclave.PrivyConfig{DelegatedActionsKeyId: "test-signer-id"},
		},
		userCache: cache,
	}
	t.Cleanup(cli.waitForBackground)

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
	if got := atomic.LoadInt64(&getCount); got != 1 {
		t.Errorf("GET user count = %d, want 1 (the record was read fine; only the create is retried)", got)
	}
	if got := atomic.LoadInt64(&postCount); got != 2 {
		t.Errorf("create-wallet POST count = %d, want 2 (one failed + one successful retry)", got)
	}

	// The solana create is sent beside the eth one, so it went out with the read that failed
	// and is not sent again by the retry.
	cli.waitForBackground()

	if got := atomic.LoadInt64(&solPostCount); got != 1 {
		t.Errorf("create-solana-wallet POST count = %d, want 1 (it does not depend on the eth create, and is not repeated)", got)
	}
}

// A caller can be holding a record it read before someone else created the wallet. Asking for
// the wallet with that older record must find the one already made, not make a second.
// This is the sequential case singleflight does not cover: it only collapses calls that overlap.
func TestEnsureWallet_AnOlderRecordDoesNotCauseASecondCreate(t *testing.T) {
	cli, _, postCount, solPostCount := newTestPrivyClient(t, 0)

	first, httpErr := cli.readUser(testRacePrivyID)
	if httpErr != nil {
		t.Fatalf("readUser() error = %+v", httpErr)
	}
	second, httpErr := cli.readUser(testRacePrivyID)
	if httpErr != nil {
		t.Fatalf("readUser() error = %+v", httpErr)
	}

	if _, httpErr := cli.ensureEthWallet(testRacePrivyID, first); httpErr != nil {
		t.Fatalf("ensureEthWallet() error = %+v", httpErr)
	}
	withEth, httpErr := cli.ensureEthWallet(testRacePrivyID, second)
	if httpErr != nil {
		t.Fatalf("ensureEthWallet() with an older record error = %+v", httpErr)
	}
	if withEth.GetUsersEthDelegatedWallet() == nil {
		t.Error("the caller holding the older record did not get the wallet")
	}
	if got := atomic.LoadInt64(postCount); got != 1 {
		t.Errorf("create-wallet POST count = %d, want 1", got)
	}

	cli.ensureSolWallet(testRacePrivyID, first)
	withSol := cli.ensureSolWallet(testRacePrivyID, second)
	if withSol.GetUsersSolDelegatedWallet() == nil {
		t.Error("the caller holding the older record did not get the solana wallet")
	}
	if got := atomic.LoadInt64(solPostCount); got != 1 {
		t.Errorf("create-solana-wallet POST count = %d, want 1", got)
	}
}

// A plain read creates nothing. A read for one chain waits for that chain's wallet and has it
// in hand when it returns; the other chain's wallet is provisioned behind it.
func TestUserWithWalletOn_WaitsForItsOwnChainAndProvisionsTheOtherInTheBackground(t *testing.T) {
	for _, chain := range []string{data.ChainTypeEthereum, data.ChainTypeSolana} {
		t.Run(chain, func(t *testing.T) {
			cli, getCount, postCount, solPostCount := newTestPrivyClient(t, 0)

			if _, httpErr := cli.readUser(testRacePrivyID); httpErr != nil {
				t.Fatalf("readUser() error = %+v", httpErr)
			}
			cli.waitForBackground()
			if eth, sol := atomic.LoadInt64(postCount), atomic.LoadInt64(solPostCount); eth != 0 || sol != 0 {
				t.Fatalf("a plain read created wallets: eth=%d solana=%d", eth, sol)
			}

			user, httpErr := cli.userWithWalletOn(testRacePrivyID, chain)
			if httpErr != nil {
				t.Fatalf("userWithWalletOn(%s) error = %+v", chain, httpErr)
			}

			// Its own chain's wallet is there on return, with nothing left to wait for.
			own := user.GetUsersEthDelegatedWallet()
			if chain == data.ChainTypeSolana {
				own = user.GetUsersSolDelegatedWallet()
			}
			if own == nil {
				t.Errorf("the %s read came back without the %s wallet", chain, chain)
			}

			cli.waitForBackground()

			if eth, sol, gets := atomic.LoadInt64(postCount), atomic.LoadInt64(solPostCount), atomic.LoadInt64(getCount); eth != 1 || sol != 1 || gets != 1 {
				t.Errorf("eth creates=%d solana creates=%d fetches=%d, want 1 of each", eth, sol, gets)
			}

			cached := cli.cachedUser(testRacePrivyID)
			if cached == nil || cached.GetUsersEthDelegatedWallet() == nil || cached.GetUsersSolDelegatedWallet() == nil {
				t.Errorf("cached record does not hold both wallets: %+v", cached)
			}
		})
	}
}

// The two chains provisioned at the same moment, by callers that each want only one of them.
// Each chain still gets exactly one create, and the cached record ends up holding both.
func TestUserWithWalletOn_ChainsProvisionedConcurrentlyBothLand(t *testing.T) {
	const n = 25

	cli, _, postCount, solPostCount := newTestPrivyClient(t, 50*time.Millisecond)

	var wg sync.WaitGroup
	start := make(chan struct{})

	for i := 0; i < n; i++ {
		for _, chain := range []string{data.ChainTypeEthereum, data.ChainTypeSolana} {
			wg.Add(1)
			go func(chain string) {
				defer wg.Done()
				<-start
				if _, httpErr := cli.userWithWalletOn(testRacePrivyID, chain); httpErr != nil {
					t.Errorf("userWithWalletOn(%s) error = %+v", chain, httpErr)
				}
			}(chain)
		}
	}

	close(start)
	wg.Wait()
	cli.waitForBackground()

	if eth, sol := atomic.LoadInt64(postCount), atomic.LoadInt64(solPostCount); eth != 1 || sol != 1 {
		t.Errorf("eth creates=%d solana creates=%d, want exactly 1 of each", eth, sol)
	}

	cached := cli.cachedUser(testRacePrivyID)
	if cached == nil || cached.GetUsersEthDelegatedWallet() == nil || cached.GetUsersSolDelegatedWallet() == nil {
		t.Errorf("cached record does not hold both wallets: %+v", cached)
	}
}

// Creating a user's eth wallet does not queue behind a solana create that is in flight for the
// same user. This is the other half of keeping the chains apart: eth signing for a brand-new
// user must not wait while Privy is slow to make their solana wallet.
func TestEnsureEthWallet_DoesNotQueueBehindASolanaCreateInFlight(t *testing.T) {
	gate := make(chan struct{})
	entered := make(chan struct{})

	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(gate) }) }

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && !strings.HasSuffix(r.URL.Path, "/wallets"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(walletlessUserJSON(testRacePrivyID)))

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/wallets"):
			if createdChainType(t, r) == data.ChainTypeSolana {
				close(entered)
				<-gate
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(delegatedSolWalletResponseJSON()))
				return
			}

			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(delegatedWalletResponseJSON()))

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)

	cli := &PrivyClient{
		Environment: "test",
		baseUrl:     server.URL,
		client:      server.Client(),
		teeConfig: &enclave.TEEConfig{
			Privy: enclave.PrivyConfig{DelegatedActionsKeyId: "test-signer-id"},
		},
		userCache: ttlcache.New(
			ttlcache.WithTTL[string, data.PrivyUser](30*time.Minute),
			ttlcache.WithCapacity[string, data.PrivyUser](1000),
		),
	}
	// Registered last so that it runs first: a test that fails early must not leave the
	// create open, or the goroutines waiting on it would never finish.
	t.Cleanup(cli.waitForBackground)
	t.Cleanup(release)

	solanaRead := make(chan struct{})
	go func() {
		defer close(solanaRead)
		_, _ = cli.userWithWalletOn(testRacePrivyID, data.ChainTypeSolana)
	}()

	// The solana create is now in flight and will not answer until released.
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("the solana read never started a solana create")
	}

	type result struct {
		user    *data.PrivyUser
		httpErr *data.HttpError
	}
	ethRead := make(chan result, 1)
	go func() {
		user, httpErr := cli.userWithWalletOn(testRacePrivyID, data.ChainTypeEthereum)
		ethRead <- result{user, httpErr}
	}()

	select {
	case got := <-ethRead:
		if got.httpErr != nil {
			t.Errorf("userWithWalletOn(ethereum) error = %+v", got.httpErr)
		} else if got.user.GetUsersEthDelegatedWallet() == nil {
			t.Error("the eth wallet was not created")
		}
	case <-time.After(3 * time.Second):
		t.Error("creating the eth wallet waited on a solana create that was still in flight")
	}

	release()
	<-solanaRead
	cli.waitForBackground()

	// The solana wallet lands after the eth one, and must be added to it rather than replace it.
	cached := cli.cachedUser(testRacePrivyID)
	if cached == nil || cached.GetUsersEthDelegatedWallet() == nil || cached.GetUsersSolDelegatedWallet() == nil {
		t.Errorf("cached record does not hold both wallets: %+v", cached)
	}
}

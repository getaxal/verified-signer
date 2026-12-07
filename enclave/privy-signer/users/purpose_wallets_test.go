package users

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
)

const (
	walletTestPrivyID = "did:privy:cm00000000000000000001"
	walletZeroAddr    = "0xaaaa000000000000000000000000000000000001"
	walletOneAddr     = "0xbbbb000000000000000000000000000000000002"
	wealthPurpose     = "wealth_plan"
)

// walletProvisioningServer mocks the Privy endpoints provisioning a purpose wallet touches.
//
// Its user already holds a first wallet on each chain, so the only wallets a user read has
// left to make are the two wealth plan wallets, one per chain.
//
// It is stateful, because the behaviour under test only exists across calls: a created
// wallet is visible to later GETs, and every POST to /wallets mints a NEW wallet. Privy
// does not suppress duplicates for us, so any suppression has to come from our side.
type walletProvisioningServer struct {
	mu           sync.Mutex
	created      []data.LinkedAccount
	getCount     int64
	postCount    int64
	lookupCount  int64
	idemKeys     []string
	externalIDs  []string
	seenIdemKeys map[string]bool

	// Mirrors a Privy that does not echo our external id back inside linked_accounts, and
	// that replays an earlier response when it sees an idempotency key again. Neither is
	// something the happy-path mock can express, and together they are what the enclave met
	// in production. Set before the first request.
	suppressExternalID bool
	replayIdempotency  bool

	// Non-zero to answer the create with this status after minting the wallet, standing for a
	// create that landed and then failed on the way back — or for the cached error Privy
	// replays against the same idempotency key for the next 24 hours.
	createStatus int

	// Set alongside createStatus to fail without minting, standing for a create that never
	// landed at all.
	suppressCreate bool
}

func (s *walletProvisioningServer) linkedAccounts() []data.LinkedAccount {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.linkedAccountsLocked()
}

// The account set as Privy would render it, which is not the same as the set the mock
// holds: `created` keeps every external id so a lookup by external id can still resolve,
// while the rendered copy hides it when the mock is standing in for a Privy that does not
// echo it.
func (s *walletProvisioningServer) linkedAccountsLocked() []data.LinkedAccount {
	accounts := []data.LinkedAccount{{
		WalletID: "w0", Type: "wallet", Address: walletZeroAddr,
		ChainType: "ethereum", Delegated: true, WalletIndex: 0,
	}, solWalletAccount()}

	for _, acc := range s.created {
		if s.suppressExternalID {
			acc.ExternalID = ""
		}
		accounts = append(accounts, acc)
	}

	return accounts
}

// Mints a wallet and returns it as the wallet API does, which is a wallet object rather than
// the user. A repeated idempotency key replays the wallet the first call made.
func (s *walletProvisioningServer) mint(externalID string, idemKey string, chainType string) *data.PrivyWallet {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.idemKeys = append(s.idemKeys, idemKey)
	s.externalIDs = append(s.externalIDs, externalID)

	if s.replayIdempotency && s.seenIdemKeys[idemKey] {
		for _, acc := range s.created {
			if acc.ExternalID == externalID {
				return walletObject(acc)
			}
		}
	}
	s.seenIdemKeys[idemKey] = true

	n := len(s.created) + 1

	address := fmt.Sprintf("0xbbbb00000000000000000000000000000000000%d", n)
	if chainType == data.ChainTypeSolana {
		address = fmt.Sprintf("WealthPlanSoLanaWaLLet%d1111111111111111111", n)
	}

	acc := data.LinkedAccount{
		WalletID:  fmt.Sprintf("w%d", n),
		Type:      "wallet",
		Address:   address,
		ChainType: chainType, Delegated: true, WalletIndex: n,
		ExternalID: externalID,
	}
	s.created = append(s.created, acc)

	return walletObject(acc)
}

// The same wallet as Privy's wallet endpoints render it: signers attached, and no
// wallet_index or delegated flag, because a wallet object carries neither.
func walletObject(acc data.LinkedAccount) *data.PrivyWallet {
	return &data.PrivyWallet{
		ID:         acc.WalletID,
		Address:    acc.Address,
		ChainType:  acc.ChainType,
		ExternalID: acc.ExternalID,
		AdditionalSigners: []*data.AdditionalSigner{
			{SignerID: "test-signer-id"},
		},
	}
}

// Resolves Privy's ext_wal_<external id> wallet reference, or nil when no wallet carries it.
func (s *walletProvisioningServer) walletByRef(ref string) *data.PrivyWallet {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, acc := range s.created {
		if acc.ExternalID == "" || data.ExternalWalletRef(acc.ExternalID) != ref {
			continue
		}

		return &data.PrivyWallet{
			ID:         acc.WalletID,
			Address:    acc.Address,
			ChainType:  acc.ChainType,
			ExternalID: acc.ExternalID,
			AdditionalSigners: []*data.AdditionalSigner{
				{SignerID: "test-signer-id"},
			},
		}
	}

	return nil
}

func newWalletProvisioningClient(t *testing.T, getDelay time.Duration) (*service, *walletProvisioningServer) {
	t.Helper()

	state := &walletProvisioningServer{seenIdemKeys: map[string]bool{}}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/users/"):
			atomic.AddInt64(&state.getCount, 1)
			if getDelay > 0 {
				time.Sleep(getDelay)
			}
			b, _ := json.Marshal(data.PrivyUser{
				PrivyID:        walletTestPrivyID,
				LinkedAccounts: state.linkedAccounts(),
			})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/wallets/"):
			atomic.AddInt64(&state.lookupCount, 1)

			wallet := state.walletByRef(strings.TrimPrefix(r.URL.Path, "/v1/wallets/"))
			if wallet == nil {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"wallet not found"}`))
				return
			}

			b, _ := json.Marshal(wallet)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)

		case r.Method == http.MethodPost && r.URL.Path == "/v1/wallets":
			atomic.AddInt64(&state.postCount, 1)

			var body data.CreateWalletForOwnerRequest
			_ = json.NewDecoder(r.Body).Decode(&body)

			// Owner and additional signer are what make the wallet the user's and signable by
			// Axal. A create missing either is not the call the enclave means to make, whatever
			// it returns.
			if body.Owner == nil || body.Owner.UserID != walletTestPrivyID {
				t.Errorf("create wallet owner = %+v, want user %s", body.Owner, walletTestPrivyID)
			}
			if len(body.AdditionalSigners) != 1 || body.AdditionalSigners[0].SignerID != "test-signer-id" {
				t.Errorf("create wallet additional_signers = %+v, want the delegated actions quorum", body.AdditionalSigners)
			}
			if body.ChainType != data.ChainTypeEthereum && body.ChainType != data.ChainTypeSolana {
				t.Errorf("create wallet chain_type = %q, want ethereum or solana", body.ChainType)
			}

			var wallet *data.PrivyWallet
			if !state.suppressCreate {
				wallet = state.mint(body.ExternalID, r.Header.Get("privy-idempotency-key"), body.ChainType)
			}

			if status := state.createStatus; status != 0 {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":"create failed"}`))
				return
			}

			b, _ := json.Marshal(wallet)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)

		// The user-scoped create only provisions the wallet at HD index 0. Every user in
		// these tests already has one, so reaching it means the enclave asked the wrong
		// endpoint for an additional wallet.
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/wallets"):
			t.Errorf("additional wallet requested from the user-scoped create endpoint: %s", r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	cli := newTestService(t, server)

	return cli, state
}

// Reads the user, which is what provisions their wealth plan wallets, and returns the eth one.
func ethWealthPlanWallet(t *testing.T, cli *service) (*data.LinkedAccount, *data.HttpError) {
	t.Helper()

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr != nil {
		return nil, httpErr
	}

	wallet := user.GetDelegatedWalletByExternalID(data.ChainTypeEthereum, wealthPlanExternalID(t, data.ChainTypeEthereum))
	if wallet == nil {
		t.Fatalf("GetUser() returned a user with no eth wealth plan wallet: %+v", user.LinkedAccounts)
	}

	return wallet, nil
}

// The wallet must come back delegated and on ethereum. A wallet created without our
// signer attached would serve user-initiated signing and fail every Axal-initiated one.
func TestGetUser_ReturnsADelegatedEthWealthPlanWallet(t *testing.T) {
	cli, _ := newWalletProvisioningClient(t, 0)

	wallet, httpErr := ethWealthPlanWallet(t, cli)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}
	if !wallet.Delegated {
		t.Error("created wallet is not delegated")
	}
	if wallet.ChainType != "ethereum" {
		t.Errorf("ChainType = %v, want ethereum", wallet.ChainType)
	}
	if wallet.Address == walletZeroAddr {
		t.Error("returned wallet 0 instead of the newly created wallet")
	}
	if wallet.WalletID == "" {
		t.Error("returned wallet has no Privy wallet id, so nothing could be signed with it")
	}
	if wallet.ExternalID != "cm00000000000000000001-"+wealthPurpose {
		t.Errorf("ExternalID = %q, want the id derived from the user and purpose", wallet.ExternalID)
	}
}

// Reading the user twice must return the same address and leave exactly one wealth plan wallet
// per chain behind. A duplicate here is an address that may already have received money.
func TestGetUser_ASecondReadReturnsTheSameWealthPlanWallet(t *testing.T) {
	cli, state := newWalletProvisioningClient(t, 0)

	first, httpErr := ethWealthPlanWallet(t, cli)
	if httpErr != nil {
		t.Fatalf("first GetUser() error = %+v", httpErr)
	}

	second, httpErr := ethWealthPlanWallet(t, cli)
	if httpErr != nil {
		t.Fatalf("second GetUser() error = %+v", httpErr)
	}

	if first.Address != second.Address {
		t.Errorf("addresses differ across calls: %s then %s", first.Address, second.Address)
	}
	if got := atomic.LoadInt64(&state.postCount); got != 2 {
		t.Errorf("create-wallet POSTs = %d, want 2: one wealth plan wallet per chain", got)
	}
}

// Concurrent reads of the same user must collapse into one create per wealth plan wallet.
func TestGetUser_ConcurrentReadsCreateEachWealthPlanWalletOnce(t *testing.T) {
	const n = 25

	cli, state := newWalletProvisioningClient(t, 50*time.Millisecond)

	tag := wealthPlanExternalID(t, data.ChainTypeEthereum)

	var wg sync.WaitGroup
	addrs := make([]string, n)
	errs := make([]*data.HttpError, n)

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			user, httpErr := cli.GetUser(walletTestPrivyID)
			errs[i] = httpErr
			if user == nil {
				return
			}
			if wallet := user.GetDelegatedWalletByExternalID(data.ChainTypeEthereum, tag); wallet != nil {
				addrs[i] = wallet.Address
			}
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d: GetUser() error = %+v", i, err)
		}
	}
	if addrs[0] == "" {
		t.Fatal("the user came back without an eth wealth plan wallet")
	}
	for i, addr := range addrs {
		if addr != addrs[0] {
			t.Errorf("goroutine %d got address %q, want %s", i, addr, addrs[0])
		}
	}
	if got := atomic.LoadInt64(&state.postCount); got != 2 {
		t.Errorf("create-wallet POSTs = %d, want 2: one wealth plan wallet per chain", got)
	}
}

// The guards that survive outside this process: a stable external id and a deterministic
// idempotency key. These are what cover a second enclave instance or a caller that
// redialled, neither of which this process's own turn-taking can see.
func TestGetUser_SendsStableIdempotencyGuards(t *testing.T) {
	cli, state := newWalletProvisioningClient(t, 0)

	if _, httpErr := cli.GetUser(walletTestPrivyID); httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}

	state.mu.Lock()
	defer state.mu.Unlock()

	// The two creates are sent at the same time, so they arrive in either order.
	externalIDs := append([]string(nil), state.externalIDs...)
	idemKeys := append([]string(nil), state.idemKeys...)
	sort.Strings(externalIDs)
	sort.Strings(idemKeys)

	wantExternal := []string{
		"cm00000000000000000001-" + wealthPurpose,
		"cm00000000000000000001-" + wealthPurpose + "-solana",
	}
	if !slices.Equal(externalIDs, wantExternal) {
		t.Errorf("external ids = %v, want %v", externalIDs, wantExternal)
	}

	wantKeys := []string{"wallet-create:" + wantExternal[0], "wallet-create:" + wantExternal[1]}
	if !slices.Equal(idemKeys, wantKeys) {
		t.Errorf("idempotency keys = %v, want %v", idemKeys, wantKeys)
	}
}

// The signing path resolves addresses against the cached user. A record that a signature
// cached before the wealth plan wallets existed must not stand between a wallet the user read
// has just made and the very next signature with it.
func TestGetUser_NewWealthPlanWalletIsImmediatelyResolvable(t *testing.T) {
	cli, _ := newWalletProvisioningClient(t, 0)

	// Warm the cache with the user as they were before the wallets, as a signature would.
	if _, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, walletZeroAddr); httpErr != nil {
		t.Fatalf("DelegatedWallet() error = %+v", httpErr)
	}

	wallet, httpErr := ethWealthPlanWallet(t, cli)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}

	if _, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, wallet.Address); httpErr != nil {
		t.Errorf("newly created wallet is not resolvable for signing: %+v", httpErr)
	}
}

// Privy does not list a wallet's external id among a user's linked accounts, so a record read
// from Privy cannot show that a wealth plan wallet exists. Once the cached record is gone --
// expired, or never held because another instance made the wallet -- the wallet has to be
// found again by its external id, and not asked for a second time.
//
// This is the production failure. With external ids absent from linked_accounts, the first
// create succeeded but every later call read a user it could not recognise the wallet on, then
// got back an idempotent replay carrying only wallets it already knew — so the wallet existed,
// was funded, and was unreachable, for as long as the idempotency record lived.
func TestGetUser_FindsTheWealthPlanWalletsAgainWhenExternalIDIsNotEchoed(t *testing.T) {
	cli, state := newWalletProvisioningClient(t, 0)
	state.suppressExternalID = true
	state.replayIdempotency = true

	first, httpErr := ethWealthPlanWallet(t, cli)
	if httpErr != nil {
		t.Fatalf("first GetUser() error = %+v", httpErr)
	}

	// The cached record is what carried the tags. Without it, Privy's record is all there is.
	cli.cache.drop(walletTestPrivyID)

	second, httpErr := ethWealthPlanWallet(t, cli)
	if httpErr != nil {
		t.Fatalf("second GetUser() error = %+v, want the wallets the first call created", httpErr)
	}

	if first.Address != second.Address {
		t.Errorf("addresses differ across calls: %s then %s", first.Address, second.Address)
	}

	state.mu.Lock()
	createdWallets := len(state.created)
	state.mu.Unlock()

	if createdWallets != 2 {
		t.Errorf("wallets minted = %d, want 2: one wealth plan wallet per chain", createdWallets)
	}
	if got := atomic.LoadInt64(&state.postCount); got != 2 {
		t.Errorf("create-wallet POSTs = %d, want 2: a wallet that exists is found, not asked for again", got)
	}

	// The wallet a lookup by external id resolves to still has to be usable for signing, which
	// is resolved out of the user record by address.
	if !second.Delegated {
		t.Error("wallet resolved by external id is not delegated, so Axal cannot sign with it")
	}
	if second.WalletID == "" {
		t.Error("wallet resolved by external id has no Privy wallet id")
	}
	if _, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, second.Address); httpErr != nil {
		t.Errorf("wallet resolved by external id is not signable: %+v", httpErr)
	}
}

// A create that fails may still have created the wallet, and Privy caches 4xx and 5xx
// responses against the idempotency key and replays them for 24 hours. Reporting the failure
// without looking would strand a wallet that exists and leave every retry answered by the
// same cached error — so the wallet is looked up before the error is believed.
func TestGetUser_RecoversWhenACreateErrorHidesASuccess(t *testing.T) {
	cli, state := newWalletProvisioningClient(t, 0)
	state.createStatus = http.StatusInternalServerError

	wallet, httpErr := ethWealthPlanWallet(t, cli)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v, want the wallets the failed creates had already made", httpErr)
	}

	if wallet.Address == walletZeroAddr {
		t.Errorf("Address = %s, want the newly created wallet rather than wallet 0", wallet.Address)
	}
	if !wallet.Delegated {
		t.Error("recovered wallet is not delegated, so Axal could not sign with it")
	}
}

// The same failure with nothing behind it stays a failure. Recovering from an error must mean
// finding the wallet, never assuming one.
func TestGetUser_ReportsACreateFailureWithNothingBehindIt(t *testing.T) {
	cli, state := newWalletProvisioningClient(t, 0)
	state.createStatus = http.StatusInternalServerError
	state.suppressCreate = true

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr == nil {
		t.Fatalf("GetUser() returned %+v, want the create failure", user)
	}
	if httpErr.Code != http.StatusInternalServerError {
		t.Errorf("Code = %d, want the create's own 500", httpErr.Code)
	}
}

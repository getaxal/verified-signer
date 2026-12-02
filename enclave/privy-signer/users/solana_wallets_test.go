package users

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
)

const (
	// The test user's embedded solana wallet, and an address that is nobody's in these tests.
	solWalletAddr = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"
	solOtherAddr  = "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T"
)

// The user's embedded solana wallet as the user record carries it once it is delegated.
func solWalletAccount() data.LinkedAccount {
	return data.LinkedAccount{
		WalletID: "wsol0", Type: "wallet", Address: solWalletAddr,
		ChainType: "solana", Delegated: true, WalletIndex: 0,
		WalletClientType: "privy", ConnectorType: "embedded",
	}
}

// The same wallet as the wallet endpoint returns it: signers attached, no delegated flag.
func solWalletObject() *data.PrivyWallet {
	return &data.PrivyWallet{
		ID:        "wsol0",
		Address:   solWalletAddr,
		ChainType: "solana",
		AdditionalSigners: []*data.AdditionalSigner{
			{SignerID: "test-signer-id"},
		},
	}
}

func emailAccount() data.LinkedAccount {
	return data.LinkedAccount{Type: "email", Address: "user@example.com"}
}

// solServer mocks the Privy endpoints the user service touches for a user's first wallets: the
// user record, the embedded wallet create, and the wallet list a lookup by address falls back
// to. It has no signing endpoint, because the user service never signs.
type solServer struct {
	mu sync.Mutex

	// The user record Privy serves. A successful create appends to it, so later reads see
	// the wallet the way they would at Privy.
	accounts []data.LinkedAccount

	// Non-zero to fail the solana create with this status, minting nothing.
	createStatus int

	// Mints the wallet without the delegated flag, standing for a create that ignored the
	// signer it was asked to attach.
	createUndelegated bool

	// When set, the solana create signals createEntered and then does not answer until
	// createGate is closed, standing for a create that is slow or stuck at Privy.
	createGate    chan struct{}
	createEntered chan struct{}

	// Most users here hold an eth wallet, so an eth create is a mistake and fails the test.
	// Set this for a user who does not, and the mock mints wallet 0 for them. The status and
	// the gate work as they do for the solana create.
	allowEthCreate   bool
	ethCreateStatus  int
	ethCreateGate    chan struct{}
	ethCreateEntered chan struct{}
	ethCreateCount   int64

	releaseSolOnce sync.Once
	releaseEthOnce sync.Once

	// A create signals that it has reached the mock once, however many arrive: a second create
	// is a failure for a test to count, not a reason for the mock to fall over.
	enteredSolOnce sync.Once
	enteredEthOnce sync.Once

	// The wallet the list endpoint resolves, and the user Privy attributes it to (the test
	// user when empty).
	wallet      *data.PrivyWallet
	walletOwner string

	// Privy's wallets by external id: where the wealth plan wallets a user read provisions are
	// found and made.
	wallets walletAPI

	getCount    int64
	createCount int64
	listCount   int64

	// What the enclave actually sent: the solana create, and the eth one.
	createPath    string
	createBody    data.CreateWalletRequest
	ethCreateBody data.CreateWalletRequest
}

// Lets every held-open create answer. It is safe to call more than once, and every test client
// calls it on cleanup: a test that fails early must not leave a create open, or the goroutine
// waiting on it would never finish and the test would hang instead of failing.
func (s *solServer) releaseCreates() {
	s.releaseSolCreate()
	s.releaseEthCreate()
}

// Lets a held-open solana create answer, leaving an eth one as it is.
func (s *solServer) releaseSolCreate() {
	s.releaseSolOnce.Do(func() {
		if s.createGate != nil {
			close(s.createGate)
		}
	})
}

// Lets a held-open eth create answer, leaving a solana one as it is.
func (s *solServer) releaseEthCreate() {
	s.releaseEthOnce.Do(func() {
		if s.ethCreateGate != nil {
			close(s.ethCreateGate)
		}
	})
}

// Fails the test if fn has not returned within a few seconds. Anything that could end up
// waiting on a held-open create is called through this, so that a regression shows up as a
// failed test and not as one that never ends.
func returnsPromptly(t *testing.T, what string, fn func()) {
	t.Helper()

	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Errorf("%s did not return while a wallet create was held open", what)
	}
}

// Waits for a create to reach the mock, and stops the test if none does.
func awaitCreate(t *testing.T, entered chan struct{}, what string) {
	t.Helper()

	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatalf("%s was never started", what)
	}
}

func (s *solServer) set(mutate func(*solServer)) {
	s.mu.Lock()
	defer s.mu.Unlock()

	mutate(s)
}

type solTestClient struct {
	*service
	state *solServer
}

func newSolClient(t *testing.T, state *solServer) *solTestClient {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()

		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/users/"):
			atomic.AddInt64(&state.getCount, 1)

			b, _ := json.Marshal(data.PrivyUser{PrivyID: walletTestPrivyID, LinkedAccounts: state.accounts})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)

		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/users/") && strings.HasSuffix(r.URL.Path, "/wallets"):
			var body data.CreateWalletRequest
			_ = json.NewDecoder(r.Body).Decode(&body)

			if len(body.PrivyWalletCreateRequestWallets) != 1 {
				t.Errorf("unexpected embedded wallet create: %+v", body)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}

			if chain := body.PrivyWalletCreateRequestWallets[0].ChainType; chain == "ethereum" && state.allowEthCreate {
				atomic.AddInt64(&state.ethCreateCount, 1)
				state.ethCreateBody = body

				if gate := state.ethCreateGate; gate != nil {
					entered := state.ethCreateEntered
					state.mu.Unlock()
					state.enteredEthOnce.Do(func() { close(entered) })
					<-gate
					state.mu.Lock()
				}

				if state.ethCreateStatus != 0 {
					w.WriteHeader(state.ethCreateStatus)
					_, _ = w.Write([]byte(`{"error":"create failed"}`))
					return
				}

				state.accounts = append(state.accounts, walletZeroAccount())

				b, _ := json.Marshal(data.PrivyUser{PrivyID: walletTestPrivyID, LinkedAccounts: state.accounts})
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(b)
				return
			} else if chain != "solana" {
				// Every other user here already holds an eth wallet, so the only create they
				// can legitimately cause is the solana one.
				t.Errorf("unexpected embedded wallet create: %+v", body)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}

			atomic.AddInt64(&state.createCount, 1)
			state.createPath = r.URL.Path
			state.createBody = body

			// Held open without the lock, so every other endpoint keeps answering meanwhile.
			if gate := state.createGate; gate != nil {
				entered := state.createEntered
				state.mu.Unlock()
				state.enteredSolOnce.Do(func() { close(entered) })
				<-gate
				state.mu.Lock()
			}

			if state.createStatus != 0 {
				w.WriteHeader(state.createStatus)
				_, _ = w.Write([]byte(`{"error":"create failed"}`))
				return
			}

			minted := solWalletAccount()
			minted.Delegated = !state.createUndelegated
			state.accounts = append(state.accounts, minted)

			// The whole user, as Privy answers this endpoint — every account, not only the
			// wallet just made.
			b, _ := json.Marshal(data.PrivyUser{PrivyID: walletTestPrivyID, LinkedAccounts: state.accounts})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)

		case r.Method == http.MethodGet && r.URL.Path == "/v1/wallets":
			atomic.AddInt64(&state.listCount, 1)

			owner := state.walletOwner
			if owner == "" {
				owner = walletTestPrivyID
			}

			// The address filter is looser than Privy's on purpose: it ignores case. That lets
			// a test hand the enclave a wallet at a different-case address and check that the
			// enclave's own comparison, not the filter, is what refuses it.
			listed := []*data.PrivyWallet{}
			if state.wallet != nil && r.URL.Query().Get("user_id") == owner &&
				strings.EqualFold(r.URL.Query().Get("address"), state.wallet.Address) {
				listed = append(listed, state.wallet)
			}

			b, _ := json.Marshal(data.WalletListResponse{Data: listed})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)

		default:
			if state.wallets.handle(w, r) {
				return
			}

			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	cli := newTestService(t, server)
	// Registered last so that it runs first: a test that fails early must not leave a create
	// held open, or the request waiting on it would never finish. The creates are released,
	// and then the server is closed.
	t.Cleanup(state.releaseCreates)

	return &solTestClient{service: cli, state: state}
}

func emailCount(user *data.PrivyUser) int {
	n := 0
	for _, acc := range user.LinkedAccounts {
		if acc.Type == "email" {
			n++
		}
	}
	return n
}

// The reason the read looks for a solana wallet at all: a user who has never had one gets it
// here, delegated, so the address is there to be signed with by the time anyone asks.
func TestGetUser_ProvisionsASolanaWalletForAUserWithoutOne(t *testing.T) {
	state := &solServer{accounts: []data.LinkedAccount{emailAccount(), walletZeroAccount()}}
	cli := newSolClient(t, state)

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}

	wallet := user.GetUsersSolDelegatedWallet()
	if wallet == nil {
		t.Fatal("user came back without a delegated solana wallet")
	}
	if wallet.Address != solWalletAddr || wallet.WalletID != "wsol0" {
		t.Errorf("solana wallet = %s at %s, want wsol0 at %s", wallet.WalletID, wallet.Address, solWalletAddr)
	}
	if user.GetUsersEthDelegatedWallet() == nil {
		t.Error("the user's eth wallet was lost while provisioning the solana one")
	}

	// The create has to go to this user's own wallets collection and carry our signer. Without
	// the signer the wallet exists and the enclave can never sign with it.
	if want := "/v1/users/" + walletTestPrivyID + "/wallets"; state.createPath != want {
		t.Errorf("create path = %q, want %q", state.createPath, want)
	}
	signers := state.createBody.PrivyWalletCreateRequestWallets[0].AdditionalSigners
	if len(signers) != 1 || signers[0].SignerID != "test-signer-id" {
		t.Errorf("create additional_signers = %+v, want the delegated actions quorum", signers)
	}

	// The create answers with the whole user. Folding all of it back in would leave the record
	// with two of every account that has no id to be matched on.
	if got := emailCount(user); got != 1 {
		t.Errorf("email accounts = %d, want 1 — the create response was merged wholesale", got)
	}

	if _, httpErr := cli.GetUser(walletTestPrivyID); httpErr != nil {
		t.Fatalf("second GetUser() error = %+v", httpErr)
	}
	if got := atomic.LoadInt64(&state.createCount); got != 1 {
		t.Errorf("solana creates = %d, want 1", got)
	}
	// Both by the first read: once for the user, and once more after the wealth plan wallets
	// were made.
	if got := atomic.LoadInt64(&state.getCount); got != 2 {
		t.Errorf("user fetches = %d, want 2 (the second read must hit the cache)", got)
	}
	if got := cli.cache.items.Get(walletTestPrivyID).TTL(); got != userCacheTTL {
		t.Errorf("record TTL = %v, want the full %v once the wallet exists", got, userCacheTTL)
	}
}

type userResult struct {
	user    *data.PrivyUser
	httpErr *data.HttpError
}

// Starts a user read on a goroutine of its own, and returns where its answer will arrive.
func getUserAsync(cli *solTestClient) chan userResult {
	done := make(chan userResult, 1)
	go func() {
		user, httpErr := cli.GetUser(walletTestPrivyID)
		done <- userResult{user, httpErr}
	}()

	return done
}

// Waits for a user read started with getUserAsync, and stops the test if it never answers.
func awaitUser(t *testing.T, done chan userResult) userResult {
	t.Helper()

	select {
	case got := <-done:
		return got
	case <-time.After(3 * time.Second):
		t.Fatal("the user read did not return")
		return userResult{}
	}
}

// Fails the test if a user read answers while it should still be waiting on a create.
func stillWaiting(t *testing.T, done chan userResult, why string) {
	t.Helper()

	select {
	case <-done:
		t.Fatalf("the user read returned %s", why)
	case <-time.After(100 * time.Millisecond):
	}
}

// Privy as a brand-new user finds it: no wallet on either chain, and both creates held open
// until the test lets them answer.
func newUserWithBothCreatesHeld() *solServer {
	return &solServer{
		accounts:         []data.LinkedAccount{emailAccount()},
		allowEthCreate:   true,
		ethCreateGate:    make(chan struct{}),
		ethCreateEntered: make(chan struct{}),
		createGate:       make(chan struct{}),
		createEntered:    make(chan struct{}),
	}
}

// A new user is owed two wallets, and the read that creates them asks for both at once. Here
// neither create answers until the test lets it, so the solana create can only have reached
// Privy if it was sent while the eth one was still open. One after the other, it never would.
func TestGetUser_CreatesBothWalletsAtTheSameTime(t *testing.T) {
	state := newUserWithBothCreatesHeld()
	cli := newSolClient(t, state)

	done := getUserAsync(cli)

	awaitCreate(t, state.ethCreateEntered, "the eth create")
	awaitCreate(t, state.createEntered, "the solana create, while the eth create was still open")

	stillWaiting(t, done, "before either wallet was created")

	state.releaseCreates()

	got := awaitUser(t, done)
	if got.httpErr != nil {
		t.Fatalf("GetUser() error = %+v", got.httpErr)
	}
	if got.user.GetUsersEthDelegatedWallet() == nil {
		t.Error("the user came back without an eth wallet")
	}
	if got.user.GetUsersSolDelegatedWallet() == nil {
		t.Error("the user came back without a solana wallet")
	}

	if eth, sol := atomic.LoadInt64(&state.ethCreateCount), atomic.LoadInt64(&state.createCount); eth != 1 || sol != 1 {
		t.Errorf("eth creates=%d solana creates=%d, want 1 of each", eth, sol)
	}

	cached := cli.cache.get(walletTestPrivyID)
	if cached == nil || cached.GetUsersEthDelegatedWallet() == nil || cached.GetUsersSolDelegatedWallet() == nil {
		t.Fatalf("cached record does not hold both wallets: %+v", cached)
	}

	// Each create answers with the whole user. The email is on the record before either of
	// them, and must be on it once afterwards: this is what GET /api/v1/user hands back.
	for name, user := range map[string]*data.PrivyUser{"returned": got.user, "cached": cached} {
		if emails := emailCount(user); emails != 1 {
			t.Errorf("%s record has %d email accounts, want 1: a create response was folded in on top of what was there", name, emails)
		}
		if n := len(user.LinkedAccounts); n != 5 {
			t.Errorf("%s record has %d linked accounts, want 5 (email, eth wallet, solana wallet, and the two wealth plan wallets): %+v", name, n, user.LinkedAccounts)
		}
	}
}

// A user read that is already waiting on the solana create must not hold up an eth signature
// for the same user either. Before the split the signature joined that read and waited with it.
func TestDelegatedEthWallet_DoesNotWaitForAUserReadThatIsCreatingASolanaWallet(t *testing.T) {
	state := &solServer{
		accounts:      []data.LinkedAccount{walletZeroAccount()},
		createGate:    make(chan struct{}),
		createEntered: make(chan struct{}),
	}
	cli := newSolClient(t, state)

	userRead := make(chan struct{})
	go func() {
		defer close(userRead)
		_, _ = cli.GetUser(walletTestPrivyID)
	}()

	// The user read is now inside the solana create, which will not answer until released.
	awaitCreate(t, state.createEntered, "the user read's solana create")

	returnsPromptly(t, "eth signing during a user read", func() {
		if _, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, walletZeroAddr); httpErr != nil {
			t.Errorf("eth wallet did not resolve while a solana create was in flight: %+v", httpErr)
		}
	})

	state.releaseCreates()
	<-userRead

	if got := atomic.LoadInt64(&state.createCount); got != 1 {
		t.Errorf("solana creates = %d, want 1: the signature started a second create beside the one in flight", got)
	}
}

// A user whose embedded solana wallet was made without our signer cannot be helped from here:
// the create endpoint is a no-op for a chain type they already hold. Asking anyway would be a
// wasted call on every read, for as long as the user stays that way.
func TestGetUser_DoesNotCreateOverAnUndelegatedSolanaWallet(t *testing.T) {
	undelegated := solWalletAccount()
	undelegated.Delegated = false

	state := &solServer{accounts: []data.LinkedAccount{walletZeroAccount(), undelegated}}
	cli := newSolClient(t, state)

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}
	if user.GetDelegatedWalletByAddress(data.ChainTypeSolana, solWalletAddr) != nil {
		t.Error("an undelegated solana wallet was reported as delegated")
	}
	if got := atomic.LoadInt64(&state.createCount); got != 0 {
		t.Errorf("solana creates = %d, want 0 for a user who already holds an embedded solana wallet", got)
	}

	// Their wealth plan wallets are another matter. Those are new wallets made with our signer,
	// so the user is owed them like anyone else.
	requireWealthPlanWallets(t, "returned", user)

	// Nothing is owed, so there is nothing to retry and no reason to expire the record early.
	if got := cli.cache.items.Get(walletTestPrivyID).TTL(); got != userCacheTTL {
		t.Errorf("record TTL = %v, want the full %v", got, userCacheTTL)
	}
}

// A wallet the user linked from outside — Phantom, say — is also a solana `wallet` on their
// record, but Privy does not hold its key. It must not be mistaken for the embedded wallet, or
// these users would never be given one the enclave can sign with.
func TestGetUser_CreatesAnEmbeddedSolanaWalletBesideALinkedExternalOne(t *testing.T) {
	external := data.LinkedAccount{
		Type: "wallet", Address: solOtherAddr, ChainType: "solana",
		WalletClientType: "phantom", ConnectorType: "solana_adapter",
	}

	state := &solServer{accounts: []data.LinkedAccount{walletZeroAccount(), external}}
	cli := newSolClient(t, state)

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}
	if got := atomic.LoadInt64(&state.createCount); got != 1 {
		t.Errorf("solana creates = %d, want 1", got)
	}

	wallet := user.GetUsersSolDelegatedWallet()
	if wallet == nil || wallet.Address != solWalletAddr {
		t.Errorf("delegated solana wallet = %+v, want the embedded one at %s", wallet, solWalletAddr)
	}

	// The create answers with the whole user, the linked wallet included. It has no id to be
	// matched on, and must not end up on the record twice for that.
	linked := 0
	for _, acc := range user.LinkedAccounts {
		if acc.Address == solOtherAddr {
			linked++
		}
	}
	if linked != 1 {
		t.Errorf("the linked external wallet is on the record %d times, want 1", linked)
	}
}

// Privy attributing the wallet to someone else is the ownership check failing, and it has to
// hold even though the wallet exists and carries our signer.
func TestDelegatedSolWallet_RefusesAWalletPrivyDoesNotAttributeToTheUser(t *testing.T) {
	state := &solServer{
		accounts:    []data.LinkedAccount{walletZeroAccount()},
		wallet:      solWalletObject(),
		walletOwner: "did:privy:cm00000000000000000002",
	}
	// Give the user a solana wallet of their own at another address, so the read provisions
	// nothing and the only question left is whose wallet solWalletAddr is.
	own := solWalletAccount()
	own.WalletID, own.Address = "wsol-own", solOtherAddr
	state.accounts = append(state.accounts, own)

	cli := newSolClient(t, state)

	account, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeSolana, solWalletAddr)
	if httpErr == nil {
		t.Fatalf("DelegatedWallet() returned another user's wallet %+v, want a refusal", account)
	}
	if httpErr.Code != http.StatusBadRequest {
		t.Errorf("Code = %d, want 400", httpErr.Code)
	}
}

// Base58 is case sensitive: an address that differs only in case names a different key. The
// mock's list filter ignores case, so what refuses the wallet here is the enclave's own
// comparison — which is the one that must not fold case the way the eth one does.
func TestDelegatedSolWallet_AddressesAreCaseSensitive(t *testing.T) {
	undelegated := solWalletAccount()
	undelegated.Delegated = false

	for name, accounts := range map[string][]data.LinkedAccount{
		"wallet on the record":     {walletZeroAccount(), solWalletAccount()},
		"wallet resolved at Privy": {walletZeroAccount(), undelegated},
	} {
		t.Run(name, func(t *testing.T) {
			state := &solServer{accounts: accounts, wallet: solWalletObject()}
			cli := newSolClient(t, state)

			account, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeSolana, strings.ToLower(solWalletAddr))
			if httpErr == nil {
				t.Fatalf("DelegatedWallet() resolved %+v for an address that differs in case", account)
			}

			// The exact address still resolves, so the refusal above is about case and nothing else.
			if _, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeSolana, solWalletAddr); httpErr != nil {
				t.Errorf("the exact address did not resolve: %+v", httpErr)
			}
		})
	}
}

// Each signing route speaks one chain, fixed by the route. Our quorum is attached to the
// user's wallets on both, so without the chain check a solana transaction could be sent to an
// eth key and an eth hash to a solana one.
func TestDelegatedWallet_TheRouteFixesTheChain(t *testing.T) {
	ethObject := &data.PrivyWallet{
		ID: "w0", Address: walletZeroAddr, ChainType: "ethereum",
		AdditionalSigners: []*data.AdditionalSigner{{SignerID: "test-signer-id"}},
	}

	t.Run("an eth wallet is refused on the solana route", func(t *testing.T) {
		state := &solServer{accounts: []data.LinkedAccount{walletZeroAccount(), solWalletAccount()}, wallet: ethObject}
		cli := newSolClient(t, state)

		account, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeSolana, walletZeroAddr)
		if httpErr == nil {
			t.Fatalf("DelegatedWallet() returned eth wallet %+v", account)
		}
		if httpErr.Code != http.StatusBadRequest {
			t.Errorf("Code = %d, want 400", httpErr.Code)
		}
	})

	t.Run("a solana wallet is refused on the eth route", func(t *testing.T) {
		state := &solServer{accounts: []data.LinkedAccount{walletZeroAccount(), solWalletAccount()}, wallet: solWalletObject()}
		cli := newSolClient(t, state)

		account, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, solWalletAddr)
		if httpErr == nil {
			t.Fatalf("DelegatedWallet() returned solana wallet %+v", account)
		}

		// The eth wording is part of the documented API and must not have changed.
		if want := "requested wallet is not a delegated eth wallet for this user"; httpErr.Message.Message != want {
			t.Errorf("Message = %q, want %q", httpErr.Message.Message, want)
		}
	})
}

// A user who delegates their solana wallet from their own client becomes signable at once,
// even while the cached record still calls the wallet undelegated. The wallet object is where
// the attached signer shows, so that is what is asked.
func TestDelegatedSolWallet_SeesADelegationTheRecordPredates(t *testing.T) {
	undelegated := solWalletAccount()
	undelegated.Delegated = false

	state := &solServer{
		accounts: []data.LinkedAccount{walletZeroAccount(), undelegated},
		wallet:   solWalletObject(),
	}
	cli := newSolClient(t, state)

	account, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeSolana, solWalletAddr)
	if httpErr != nil {
		t.Fatalf("DelegatedWallet() error = %+v", httpErr)
	}
	if account.WalletID != "wsol0" {
		t.Errorf("WalletID = %q, want wsol0", account.WalletID)
	}

	// Signing is the hot path: the answer is folded into the cached record, so the next
	// signature does not ask again.
	lookups := atomic.LoadInt64(&state.listCount)
	if _, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeSolana, solWalletAddr); httpErr != nil {
		t.Fatalf("second DelegatedWallet() error = %+v", httpErr)
	}
	if got := atomic.LoadInt64(&state.listCount); got != lookups {
		t.Errorf("wallet lookups = %d, want %d: the resolved wallet was not cached", got, lookups)
	}
}

// The other half of that: a wallet the record calls undelegated and whose signers do not
// include our quorum stays unsignable.
func TestDelegatedSolWallet_RefusesAWalletWithoutAxalsSigner(t *testing.T) {
	undelegated := solWalletAccount()
	undelegated.Delegated = false

	unsignable := solWalletObject()
	unsignable.AdditionalSigners = nil

	state := &solServer{
		accounts: []data.LinkedAccount{walletZeroAccount(), undelegated},
		wallet:   unsignable,
	}
	cli := newSolClient(t, state)

	account, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeSolana, solWalletAddr)
	if httpErr == nil {
		t.Fatalf("DelegatedWallet() returned unsignable wallet %+v, want a refusal", account)
	}
}

// The two creates answer in whatever order Privy gets to them. Either way the read waits for
// the one still open, returns a user holding both wallets, and sends each create once.
func TestGetUser_ReturnsBothWalletsWhicheverCreateAnswersFirst(t *testing.T) {
	orders := map[string]struct {
		releaseFirst  func(*solServer)
		releaseSecond func(*solServer)
	}{
		"eth first":    {(*solServer).releaseEthCreate, (*solServer).releaseSolCreate},
		"solana first": {(*solServer).releaseSolCreate, (*solServer).releaseEthCreate},
	}

	for name, order := range orders {
		t.Run(name, func(t *testing.T) {
			state := newUserWithBothCreatesHeld()
			cli := newSolClient(t, state)

			done := getUserAsync(cli)

			awaitCreate(t, state.ethCreateEntered, "the eth create")
			awaitCreate(t, state.createEntered, "the solana create")

			order.releaseFirst(state)
			stillWaiting(t, done, "with one wallet still being created")

			order.releaseSecond(state)

			got := awaitUser(t, done)
			if got.httpErr != nil {
				t.Fatalf("GetUser() error = %+v", got.httpErr)
			}
			if got.user.GetUsersEthDelegatedWallet() == nil {
				t.Error("the user came back without an eth wallet")
			}
			if got.user.GetUsersSolDelegatedWallet() == nil {
				t.Error("the user came back without a solana wallet")
			}

			if eth, sol := atomic.LoadInt64(&state.ethCreateCount), atomic.LoadInt64(&state.createCount); eth != 1 || sol != 1 {
				t.Errorf("eth creates=%d solana creates=%d, want exactly 1 of each", eth, sol)
			}
		})
	}
}

// An eth create that fails still fails the read. The solana wallet created beside it is kept
// all the same: it exists at Privy now, so the next read has only the eth wallet left to make.
func TestGetUser_AFailedEthCreateKeepsTheSolanaWalletForTheNextCall(t *testing.T) {
	state := &solServer{
		accounts:        []data.LinkedAccount{emailAccount()},
		allowEthCreate:  true,
		ethCreateStatus: http.StatusInternalServerError,
	}
	cli := newSolClient(t, state)

	if user, httpErr := cli.GetUser(walletTestPrivyID); httpErr == nil {
		t.Fatalf("GetUser() returned %+v although the eth wallet could not be created", user)
	}

	if cached := cli.cache.get(walletTestPrivyID); cached == nil || cached.GetUsersSolDelegatedWallet() == nil {
		t.Fatalf("the solana wallet was not kept after the eth create failed: %+v", cached)
	}

	// Privy recovers, and the next read makes the eth wallet. The solana one is not asked for again.
	state.set(func(s *solServer) { s.ethCreateStatus = 0 })

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr != nil {
		t.Fatalf("GetUser() after Privy recovered error = %+v", httpErr)
	}
	if user.GetUsersEthDelegatedWallet() == nil || user.GetUsersSolDelegatedWallet() == nil {
		t.Errorf("the user does not hold both wallets after the retry: %+v", user)
	}
	if eth, sol := atomic.LoadInt64(&state.ethCreateCount), atomic.LoadInt64(&state.createCount); eth != 2 || sol != 1 {
		t.Errorf("eth creates=%d solana creates=%d, want 2 (one failed, one retried) and 1", eth, sol)
	}
}

// Looking up a wallet to sign with creates nothing, on either chain. Wallets are made by the
// user read, which is also the only place a caller learns their addresses.
func TestDelegatedWallet_CreatesNoWallet(t *testing.T) {
	t.Run("an eth lookup for a user with no solana wallet", func(t *testing.T) {
		state := &solServer{accounts: []data.LinkedAccount{walletZeroAccount()}}
		cli := newSolClient(t, state)

		if _, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, walletZeroAddr); httpErr != nil {
			t.Fatalf("eth wallet did not resolve: %+v", httpErr)
		}
		if got := atomic.LoadInt64(&state.createCount); got != 0 {
			t.Errorf("solana creates = %d, want 0", got)
		}
	})

	t.Run("a solana lookup for a user with no eth wallet", func(t *testing.T) {
		state := &solServer{accounts: []data.LinkedAccount{solWalletAccount()}, allowEthCreate: true}
		cli := newSolClient(t, state)

		if _, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeSolana, solWalletAddr); httpErr != nil {
			t.Fatalf("solana wallet did not resolve: %+v", httpErr)
		}
		if got := atomic.LoadInt64(&state.ethCreateCount); got != 0 {
			t.Errorf("eth creates = %d, want 0", got)
		}
	})

	t.Run("a lookup for a user with no wallet at all is refused", func(t *testing.T) {
		state := &solServer{accounts: []data.LinkedAccount{emailAccount()}, allowEthCreate: true}
		cli := newSolClient(t, state)

		wallet, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, walletZeroAddr)
		if httpErr == nil {
			t.Fatalf("DelegatedWallet() returned %+v for a user with no wallets", wallet)
		}
		if httpErr.Code != http.StatusBadRequest {
			t.Errorf("Code = %d, want 400", httpErr.Code)
		}
		if eth, sol := atomic.LoadInt64(&state.ethCreateCount), atomic.LoadInt64(&state.createCount); eth != 0 || sol != 0 {
			t.Errorf("eth creates=%d solana creates=%d, want none", eth, sol)
		}
	})
}

// A second request for a user waits for the first, and then finds what it did. Both come back
// with the same wallets, and each wallet was asked for once.
func TestGetUser_ASecondRequestWaitsForTheFirstAndCreatesNothingMore(t *testing.T) {
	state := newUserWithBothCreatesHeld()
	cli := newSolClient(t, state)

	first := getUserAsync(cli)

	awaitCreate(t, state.ethCreateEntered, "the eth create")
	awaitCreate(t, state.createEntered, "the solana create")

	second := getUserAsync(cli)
	stillWaiting(t, second, "while the first request for the same user was still creating wallets")

	state.releaseCreates()

	for name, done := range map[string]chan userResult{"first": first, "second": second} {
		got := awaitUser(t, done)
		if got.httpErr != nil {
			t.Fatalf("%s GetUser() error = %+v", name, got.httpErr)
		}
		if got.user.GetUsersEthDelegatedWallet() == nil || got.user.GetUsersSolDelegatedWallet() == nil {
			t.Errorf("the %s request did not come back with both wallets: %+v", name, got.user)
		}
	}

	if eth, sol := atomic.LoadInt64(&state.ethCreateCount), atomic.LoadInt64(&state.createCount); eth != 1 || sol != 1 {
		t.Errorf("eth creates=%d solana creates=%d, want 1 of each", eth, sol)
	}
	if wealthEth, wealthSol := state.wallets.created(data.ChainTypeEthereum), state.wallets.created(data.ChainTypeSolana); wealthEth != 1 || wealthSol != 1 {
		t.Errorf("wealth plan creates: eth=%d solana=%d, want 1 of each", wealthEth, wealthSol)
	}
}

// A read that has to go to Privy waits for a create in progress for that user. Fetching
// beside it would write the record as it was before the create over the one the create is
// about to write.
func TestRead_WaitsForACreateInProgressInsteadOfFetchingOverIt(t *testing.T) {
	state := &solServer{
		accounts:      []data.LinkedAccount{walletZeroAccount()},
		createGate:    make(chan struct{}),
		createEntered: make(chan struct{}),
	}
	cli := newSolClient(t, state)

	userRead := getUserAsync(cli)
	awaitCreate(t, state.createEntered, "the solana create")

	// The record falls out of the cache while the create is still open.
	cli.cache.drop(walletTestPrivyID)

	lookup := make(chan *data.HttpError, 1)
	go func() {
		_, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, walletZeroAddr)
		lookup <- httpErr
	}()

	select {
	case <-lookup:
		t.Fatal("the lookup fetched the user beside a create that was still in progress")
	case <-time.After(100 * time.Millisecond):
	}

	state.releaseCreates()

	if got := awaitUser(t, userRead); got.httpErr != nil {
		t.Fatalf("GetUser() error = %+v", got.httpErr)
	}

	select {
	case httpErr := <-lookup:
		if httpErr != nil {
			t.Errorf("the lookup failed: %+v", httpErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the lookup never returned")
	}

	// Two by the user read: one for the user, and one more after the wealth plan wallets were
	// made. None by the lookup, which found the record that read wrote.
	if got := atomic.LoadInt64(&state.getCount); got != 2 {
		t.Errorf("user fetches = %d, want 2: the lookup should have found the record the create wrote", got)
	}
	if cached := cli.cache.get(walletTestPrivyID); cached == nil || cached.GetUsersSolDelegatedWallet() == nil {
		t.Errorf("the cached record lost the solana wallet: %+v", cached)
	}
}

// Privy as the service sees it when a create blows up instead of answering.
type panickingPrivy struct {
	fakePrivy

	// The chain whose create panics. The other chain's create answers with a solana wallet.
	panicOn string
}

func (p *panickingPrivy) CreateEmbeddedWallet(userID string, chainType string, signerID string) ([]*data.LinkedAccount, *data.HttpError) {
	if chainType == p.panicOn {
		panic("the create blew up")
	}

	wallet := solWalletAccount()

	return []*data.LinkedAccount{&wallet}, nil
}

// A wallet is added to the record the cache holds now. A caller that read the record before
// another wallet was created still holds the older copy, and writing that back would drop
// the wallet.
func TestRemember_StartsFromTheCachedRecordNotTheCallersCopy(t *testing.T) {
	cli := newSolClient(t, &solServer{})

	stale := &data.PrivyUser{PrivyID: walletTestPrivyID, LinkedAccounts: []data.LinkedAccount{walletZeroAccount()}}

	// Meanwhile the solana wallet was created and written to the cache.
	cli.cache.put(walletTestPrivyID, &data.PrivyUser{
		PrivyID:        walletTestPrivyID,
		LinkedAccounts: []data.LinkedAccount{walletZeroAccount(), solWalletAccount()},
	})

	resolved := walletOneAccount("")
	cli.remember(walletTestPrivyID, stale, &resolved)

	cached := cli.cache.get(walletTestPrivyID)
	if cached.GetUsersSolDelegatedWallet() == nil {
		t.Error("the cached record lost the solana wallet: the wallet was added to the caller's older copy")
	}
	if cached.GetEthDelegatedWalletByAddress(walletOneAddr) == nil {
		t.Error("the cached record is missing the wallet that was added")
	}
	if cached.GetEthDelegatedWalletByAddress(walletZeroAddr) == nil {
		t.Error("the cached record lost wallet 0")
	}

	// With nothing cached, the caller's copy is all there is to start from.
	cli.cache.drop(walletTestPrivyID)
	cli.remember(walletTestPrivyID, stale, &resolved)

	cached = cli.cache.get(walletTestPrivyID)
	if cached == nil || cached.GetEthDelegatedWalletByAddress(walletZeroAddr) == nil || cached.GetEthDelegatedWalletByAddress(walletOneAddr) == nil {
		t.Error("adding to an empty cache did not start from the caller's record")
	}
}

// A new user comes back from one read with all four wallets: a first wallet on each chain,
// and a wealth plan wallet on each chain. Each wealth plan wallet is tagged with its own
// external id, which is how a caller tells it from the user's first wallet.
func TestGetUser_ProvisionsAllFourWallets(t *testing.T) {
	state := &solServer{accounts: []data.LinkedAccount{emailAccount()}, allowEthCreate: true}
	cli := newSolClient(t, state)

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}

	first := map[string]*data.LinkedAccount{
		data.ChainTypeEthereum: firstDelegatedWallet(user, data.ChainTypeEthereum),
		data.ChainTypeSolana:   firstDelegatedWallet(user, data.ChainTypeSolana),
	}
	wantTags := map[string]string{
		data.ChainTypeEthereum: "cm00000000000000000001-wealth_plan",
		data.ChainTypeSolana:   "cm00000000000000000001-wealth_plan-solana",
	}

	for chainType, wantTag := range wantTags {
		if first[chainType] == nil {
			t.Errorf("the user has no first %s wallet", chainType)
			continue
		}

		wealth := user.GetDelegatedWalletByExternalID(chainType, wantTag)
		if wealth == nil {
			t.Errorf("the user has no %s wealth plan wallet tagged %q: %+v", chainType, wantTag, user.LinkedAccounts)
			continue
		}
		if wealth.Address == first[chainType].Address || wealth.WalletID == first[chainType].WalletID {
			t.Errorf("the %s wealth plan wallet is the user's first wallet", chainType)
		}

		// The first wallet carries no tag. That is the difference a caller relies on.
		if first[chainType].ExternalID != "" {
			t.Errorf("the user's first %s wallet carries the tag %q", chainType, first[chainType].ExternalID)
		}
	}

	if eth, sol := atomic.LoadInt64(&state.ethCreateCount), atomic.LoadInt64(&state.createCount); eth != 1 || sol != 1 {
		t.Errorf("first wallet creates: eth=%d solana=%d, want 1 of each", eth, sol)
	}
	if eth, sol := state.wallets.created(data.ChainTypeEthereum), state.wallets.created(data.ChainTypeSolana); eth != 1 || sol != 1 {
		t.Errorf("wealth plan creates: eth=%d solana=%d, want 1 of each", eth, sol)
	}

	// Each wealth plan create carries the user as owner, and the idempotency key derived from
	// its own external id.
	state.wallets.mu.Lock()
	keys, owners := append([]string(nil), state.wallets.idemKeys...), append([]string(nil), state.wallets.owners...)
	state.wallets.mu.Unlock()

	for _, wantTag := range wantTags {
		if want := "wallet-create:" + wantTag; !slices.Contains(keys, want) {
			t.Errorf("idempotency keys = %q, want %q among them", keys, want)
		}
	}
	for _, owner := range owners {
		if owner != walletTestPrivyID {
			t.Errorf("a wealth plan wallet was created for owner %q, want %q", owner, walletTestPrivyID)
		}
	}
}

// Calling again creates nothing and asks Privy nothing: the record already shows all four.
func TestGetUser_ASecondCallCreatesNothingAndAsksNothing(t *testing.T) {
	state := &solServer{accounts: []data.LinkedAccount{emailAccount()}, allowEthCreate: true}
	cli := newSolClient(t, state)

	if _, httpErr := cli.GetUser(walletTestPrivyID); httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}

	fetches, lookups := atomic.LoadInt64(&state.getCount), state.wallets.lookedUp()

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr != nil {
		t.Fatalf("second GetUser() error = %+v", httpErr)
	}
	requireWealthPlanWallets(t, "second", user)

	if eth, sol := atomic.LoadInt64(&state.ethCreateCount), atomic.LoadInt64(&state.createCount); eth != 1 || sol != 1 {
		t.Errorf("first wallet creates: eth=%d solana=%d, want 1 of each", eth, sol)
	}
	if eth, sol := state.wallets.created(data.ChainTypeEthereum), state.wallets.created(data.ChainTypeSolana); eth != 1 || sol != 1 {
		t.Errorf("wealth plan creates: eth=%d solana=%d, want 1 of each", eth, sol)
	}
	if got := atomic.LoadInt64(&state.getCount); got != fetches {
		t.Errorf("user fetches = %d, want %d: the second call must be answered from the cache", got, fetches)
	}
	if got := state.wallets.lookedUp(); got != lookups {
		t.Errorf("wallet lookups = %d, want %d: the record already shows the wealth plan wallets", got, lookups)
	}
}

// A wallet that could not be created fails the call, whichever of the four it is. The wallets
// that were created are kept, so the next call asks only for the one still missing.
func TestGetUser_AnyWalletThatCannotBeCreatedFailsTheCallAndOnlyItIsRetried(t *testing.T) {
	type counts struct{ firstEth, firstSol, wealthEth, wealthSol int }

	cases := map[string]struct {
		// Makes one of the four creates fail, and returns what makes it work again.
		breakIt func(*solServer) (fix func())

		// The creates sent across the failed call and the retry together: one of everything,
		// and two of the wallet that failed the first time.
		want counts
	}{
		"the first eth wallet": {
			breakIt: func(s *solServer) func() {
				s.ethCreateStatus = http.StatusInternalServerError
				return func() { s.set(func(s *solServer) { s.ethCreateStatus = 0 }) }
			},
			want: counts{firstEth: 2, firstSol: 1, wealthEth: 1, wealthSol: 1},
		},
		"the first solana wallet": {
			breakIt: func(s *solServer) func() {
				s.createStatus = http.StatusInternalServerError
				return func() { s.set(func(s *solServer) { s.createStatus = 0 }) }
			},
			want: counts{firstEth: 1, firstSol: 2, wealthEth: 1, wealthSol: 1},
		},
		"the eth wealth plan wallet": {
			breakIt: func(s *solServer) func() {
				s.wallets.failCreatesOn(data.ChainTypeEthereum, http.StatusInternalServerError)
				return func() { s.wallets.failCreatesOn(data.ChainTypeEthereum, 0) }
			},
			want: counts{firstEth: 1, firstSol: 1, wealthEth: 2, wealthSol: 1},
		},
		"the solana wealth plan wallet": {
			breakIt: func(s *solServer) func() {
				s.wallets.failCreatesOn(data.ChainTypeSolana, http.StatusInternalServerError)
				return func() { s.wallets.failCreatesOn(data.ChainTypeSolana, 0) }
			},
			want: counts{firstEth: 1, firstSol: 1, wealthEth: 1, wealthSol: 2},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			state := &solServer{accounts: []data.LinkedAccount{emailAccount()}, allowEthCreate: true}
			fix := tc.breakIt(state)
			cli := newSolClient(t, state)

			user, httpErr := cli.GetUser(walletTestPrivyID)
			if httpErr == nil {
				t.Fatalf("GetUser() returned %+v although a wallet could not be created", user)
			}
			if httpErr.Code != http.StatusInternalServerError || httpErr.Message.Message != "create failed" {
				t.Errorf("error = %d %q, want Privy's own status and message", httpErr.Code, httpErr.Message.Message)
			}

			// What was created beside the failure is on the record already, so the retry
			// finds it there and asks Privy nothing about it.
			lookups := state.wallets.lookedUp()

			fix()

			user, httpErr = cli.GetUser(walletTestPrivyID)
			if httpErr != nil {
				t.Fatalf("GetUser() after Privy recovered error = %+v", httpErr)
			}
			if firstDelegatedWallet(user, data.ChainTypeEthereum) == nil || firstDelegatedWallet(user, data.ChainTypeSolana) == nil {
				t.Errorf("the user does not hold both first wallets after the retry: %+v", user.LinkedAccounts)
			}
			requireWealthPlanWallets(t, "retried", user)

			got := counts{
				firstEth:  int(atomic.LoadInt64(&state.ethCreateCount)),
				firstSol:  int(atomic.LoadInt64(&state.createCount)),
				wealthEth: state.wallets.created(data.ChainTypeEthereum),
				wealthSol: state.wallets.created(data.ChainTypeSolana),
			}

			// A first wallet that failed stops the call before the wealth plan wallets are
			// tried at all, so those are created once, by the retry.
			if got != tc.want {
				t.Errorf("creates across both calls = %+v, want %+v: only the wallet that failed is asked for again", got, tc.want)
			}

			// The retry looks up only wealth plan wallets the record does not show yet: both
			// of them after a first wallet failed, and just the one that failed otherwise.
			wantLookups := 2
			if tc.want.wealthEth == 2 || tc.want.wealthSol == 2 {
				wantLookups = 1
			}
			if looked := state.wallets.lookedUp() - lookups; looked != wantLookups {
				t.Errorf("the retry looked up %d wealth plan wallet(s), want %d", looked, wantLookups)
			}
		})
	}
}

// A user who already has a wealth plan wallet keeps it. It is found at Privy by its tag and
// nothing is created in its place.
func TestGetUser_FindsAWealthPlanWalletThatAlreadyExists(t *testing.T) {
	state := &solServer{accounts: []data.LinkedAccount{walletZeroAccount(), solWalletAccount()}}

	existingTag := "cm00000000000000000001-wealth_plan"
	existing := mintPurposeWallet(7, data.ChainTypeEthereum, existingTag, []*data.AdditionalSigner{{SignerID: testSignerID}})
	state.wallets.wallets = map[string]*data.PrivyWallet{existingTag: existing}
	state.wallets.creates = map[string]int{}

	cli := newSolClient(t, state)

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}

	wealth := user.GetDelegatedWalletByExternalID(data.ChainTypeEthereum, existingTag)
	if wealth == nil || wealth.WalletID != existing.ID || wealth.Address != existing.Address {
		t.Errorf("eth wealth plan wallet = %+v, want the one that already existed (%s)", wealth, existing.ID)
	}
	if got := state.wallets.created(data.ChainTypeEthereum); got != 0 {
		t.Errorf("eth wealth plan creates = %d, want 0: the user already had one", got)
	}

	// The solana one did not exist, and is made.
	if got := state.wallets.created(data.ChainTypeSolana); got != 1 {
		t.Errorf("solana wealth plan creates = %d, want 1", got)
	}
}

// A wealth plan wallet made by the user read can be signed with straight away, on its own
// chain, without asking Privy whose it is.
func TestDelegatedWallet_ResolvesTheWealthPlanWalletsFromTheRecord(t *testing.T) {
	state := &solServer{accounts: []data.LinkedAccount{walletZeroAccount(), solWalletAccount()}}
	cli := newSolClient(t, state)

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}

	for _, chainType := range []string{data.ChainTypeEthereum, data.ChainTypeSolana} {
		wealth := user.GetDelegatedWalletByExternalID(chainType, wealthPlanExternalID(t, chainType))
		if wealth == nil {
			t.Fatalf("no %s wealth plan wallet", chainType)
		}

		resolved, httpErr := cli.DelegatedWallet(walletTestPrivyID, chainType, wealth.Address)
		if httpErr != nil {
			t.Errorf("the %s wealth plan wallet did not resolve: %+v", chainType, httpErr)
			continue
		}
		if resolved.WalletID != wealth.WalletID {
			t.Errorf("resolved wallet %s, want %s", resolved.WalletID, wealth.WalletID)
		}

		// Not through the other chain's route.
		other := data.ChainTypeSolana
		if chainType == data.ChainTypeSolana {
			other = data.ChainTypeEthereum
		}
		if wrong, httpErr := cli.DelegatedWallet(walletTestPrivyID, other, wealth.Address); httpErr == nil {
			t.Errorf("the %s wealth plan wallet resolved on the %s route: %+v", chainType, other, wrong)
		}
	}

	// The two lookups on the wrong chain are the only ones: the right chain was answered from
	// the record.
	if got := atomic.LoadInt64(&state.listCount); got != 2 {
		t.Errorf("wallet list lookups = %d, want 2 (one per wrong-chain attempt)", got)
	}
}

// Delegation is asserted for the solana wallet as it is for the eth one. A wallet that comes
// back without our signer fails the read that created it, and cannot be signed with.
func TestGetUser_ASolanaWalletThatComesBackUndelegatedFailsTheRead(t *testing.T) {
	state := &solServer{
		accounts:          []data.LinkedAccount{walletZeroAccount()},
		createUndelegated: true,
	}
	cli := newSolClient(t, state)

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr == nil {
		t.Fatalf("GetUser() returned %+v, want a failure", user)
	}
	if httpErr.Code != http.StatusInternalServerError {
		t.Errorf("Code = %d, want 500", httpErr.Code)
	}

	// And it is not signable: the address exists, but not as a wallet Axal may sign with.
	if _, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeSolana, solWalletAddr); httpErr == nil {
		t.Error("an undelegated solana wallet resolved for signing")
	}

	// The wallet is on the record now, undelegated. There is nothing more a create could do,
	// so the next read does not ask for it again and goes on to the wealth plan wallets.
	user, httpErr = cli.GetUser(walletTestPrivyID)
	if httpErr != nil {
		t.Fatalf("second GetUser() error = %+v", httpErr)
	}
	if got := atomic.LoadInt64(&state.createCount); got != 1 {
		t.Errorf("solana creates = %d, want 1", got)
	}
	requireWealthPlanWallets(t, "second", user)
}

// Each create runs on a goroutine of its own, where nothing would catch a panic: it would end
// the enclave process and every signature in flight with it. It has to be contained, and
// reported as a create that failed.
func TestGetUser_APanicInACreateIsContained(t *testing.T) {
	for name, tc := range map[string]struct {
		accounts []data.LinkedAccount
		panicOn  string
	}{
		"in the solana create": {[]data.LinkedAccount{walletZeroAccount()}, data.ChainTypeSolana},
		"in the eth create":    {[]data.LinkedAccount{emailAccount()}, data.ChainTypeEthereum},
	} {
		t.Run(name, func(t *testing.T) {
			cli := newService(&panickingPrivy{
				fakePrivy: fakePrivy{user: data.PrivyUser{PrivyID: walletTestPrivyID, LinkedAccounts: tc.accounts}},
				panicOn:   tc.panicOn,
			}, testSignerID)

			user, httpErr := cli.GetUser(walletTestPrivyID)
			if httpErr == nil {
				t.Fatalf("GetUser() returned %+v, want a failure", user)
			}
			if httpErr.Code != http.StatusInternalServerError {
				t.Errorf("Code = %d, want 500", httpErr.Code)
			}
		})
	}
}

// Every wallet the enclave creates for a user is asked for with the same signer: Axal's key
// quorum, and nothing else. It is that one signer on all four wallets that lets the enclave
// sign with any of them using its one authorization key.
func TestGetUser_AllFourWalletsAreCreatedWithTheSameSigner(t *testing.T) {
	state := &solServer{accounts: []data.LinkedAccount{emailAccount()}, allowEthCreate: true}
	cli := newSolClient(t, state)

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}

	signersOf := func(body data.CreateWalletRequest) []string {
		asked := []string{}
		for _, wallet := range body.PrivyWalletCreateRequestWallets {
			for _, signer := range wallet.AdditionalSigners {
				asked = append(asked, signer.SignerID)
			}
		}
		return asked
	}

	state.mu.Lock()
	creates := map[string][]string{
		"the eth wallet":    signersOf(state.ethCreateBody),
		"the solana wallet": signersOf(state.createBody),
	}
	state.mu.Unlock()

	state.wallets.mu.Lock()
	if len(state.wallets.signers) != 2 {
		t.Fatalf("wealth plan creates = %d, want 2", len(state.wallets.signers))
	}
	for i, asked := range state.wallets.signers {
		creates[fmt.Sprintf("wealth plan wallet %d", i+1)] = asked
	}
	state.wallets.mu.Unlock()

	for wallet, asked := range creates {
		if len(asked) != 1 || asked[0] != testSignerID {
			t.Errorf("%s was created with signers %q, want exactly %q", wallet, asked, testSignerID)
		}
	}

	// And what came back is recorded as signable: all four are delegated.
	delegated := 0
	for _, acc := range user.LinkedAccounts {
		if acc.Type == "wallet" && acc.Delegated {
			delegated++
		}
	}
	if delegated != 4 {
		t.Errorf("%d delegated wallets on the returned user, want 4", delegated)
	}
}

// A wealth plan wallet that exists at Privy without Axal's signer is not accepted. It could be
// seen but never signed with, so the read fails and nothing is recorded as signable.
func TestGetUser_AWealthPlanWalletWithoutAxalsSignerIsRefused(t *testing.T) {
	for name, signers := range map[string][]*data.AdditionalSigner{
		"no signer":      nil,
		"another signer": {{SignerID: "someone-elses-quorum"}},
	} {
		t.Run(name, func(t *testing.T) {
			state := &solServer{accounts: []data.LinkedAccount{walletZeroAccount(), solWalletAccount()}}

			tag := "cm00000000000000000001-wealth_plan-solana"
			state.wallets.wallets = map[string]*data.PrivyWallet{
				tag: mintPurposeWallet(9, data.ChainTypeSolana, tag, signers),
			}
			state.wallets.creates = map[string]int{}

			cli := newSolClient(t, state)

			user, httpErr := cli.GetUser(walletTestPrivyID)
			if httpErr == nil {
				t.Fatalf("GetUser() returned %+v, want a failure", user)
			}
			if httpErr.Code != http.StatusInternalServerError {
				t.Errorf("Code = %d, want 500", httpErr.Code)
			}

			if cached := cli.cache.get(walletTestPrivyID); cached != nil && cached.GetDelegatedWalletByExternalID(data.ChainTypeSolana, tag) != nil {
				t.Error("a wallet without Axal's signer was recorded as one Axal can sign with")
			}

			// Nothing is created in its place: the tag is taken, and a second wallet under
			// another tag would be a wallet nobody asked for.
			if got := state.wallets.created(data.ChainTypeSolana); got != 0 {
				t.Errorf("solana wealth plan creates = %d, want 0", got)
			}
		})
	}
}

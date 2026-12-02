package users

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
)

// The external id a wealth_plan wallet for the test user carries.
const resolveExternalID = "cm00000000000000000001-" + wealthPurpose

// resolveServer mocks the reads that identifying a wallet depends on: the user record, the
// wallet-by-external-id lookup, and the list of a user's wallets at an address.
//
// It is deliberately not walletProvisioningServer. That one derives its answers from a
// create it performed, and every case worth testing here is one where the create has
// already happened and only identification is left — so what each read returns has to be
// dictated per test rather than earned.
type resolveServer struct {
	mu sync.Mutex

	// The user record Privy serves. Swapped mid-test to stand for a create that landed
	// between two reads.
	accounts []data.LinkedAccount

	// The wallet the external-id lookup resolves, or nil for Privy's 404.
	wallet *data.PrivyWallet

	// The user Privy attributes `wallet` to. Defaults to the test user; set it to someone else
	// to stand for an address that is not this caller's to sign with.
	walletOwner string

	// Non-zero to fail that read with this status instead of answering it.
	userStatus   int
	lookupStatus int

	getCount    int64
	lookupCount int64
	postCount   int64
}

func (s *resolveServer) setAccounts(accounts []data.LinkedAccount) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.accounts = accounts
}

// The user record a caller would be holding: what the mock's GET would return.
func recordOf(state *resolveServer) *data.PrivyUser {
	accounts, _, _, _ := state.snapshot()

	return &data.PrivyUser{PrivyID: walletTestPrivyID, LinkedAccounts: accounts}
}

// The user the mock attributes its wallet to, defaulting to the test user.
func (s *resolveServer) owner() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.walletOwner == "" {
		return walletTestPrivyID
	}

	return s.walletOwner
}

func (s *resolveServer) setWallet(wallet *data.PrivyWallet) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.wallet = wallet
}

func (s *resolveServer) snapshot() ([]data.LinkedAccount, *data.PrivyWallet, int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.accounts, s.wallet, s.userStatus, s.lookupStatus
}

// A delegated eth wallet at HD index 0, which every test user holds: without one, GetUser
// provisions it and the mock would be answering a create it is not the subject of.
func walletZeroAccount() data.LinkedAccount {
	return data.LinkedAccount{
		WalletID: "w0", Type: "wallet", Address: walletZeroAddr,
		ChainType: "ethereum", Delegated: true, WalletIndex: 0,
	}
}

// The wallet a create has just minted, as the user record carries it.
func walletOneAccount(externalID string) data.LinkedAccount {
	return data.LinkedAccount{
		WalletID: "w1", Type: "wallet", Address: walletOneAddr,
		ChainType: "ethereum", Delegated: true, WalletIndex: 1,
		ExternalID: externalID,
	}
}

// The solana wealth plan wallet every user of resolveServer already holds, as their record
// carries it and as the wallet endpoint returns it. None of these tests is about it. It is
// there so that a user read has nothing to create on solana: the mock answers no create.
const solWealthPlanAddr = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU"

func solWealthPlanAccount() data.LinkedAccount {
	return data.LinkedAccount{
		WalletID: "wsol1", Type: "wallet", Address: solWealthPlanAddr,
		ChainType: "solana", Delegated: true, WalletIndex: 1,
	}
}

func solWealthPlanObject() *data.PrivyWallet {
	return &data.PrivyWallet{
		ID:         "wsol1",
		Address:    solWealthPlanAddr,
		ChainType:  "solana",
		ExternalID: resolveExternalID + "-solana",
		AdditionalSigners: []*data.AdditionalSigner{
			{SignerID: "test-signer-id"},
		},
	}
}

// The same wallet as the wallet endpoint returns it: signers attached, no index and no
// delegated flag, because the wallet object carries neither.
func walletOneObject() *data.PrivyWallet {
	return &data.PrivyWallet{
		ID:         "w1",
		Address:    walletOneAddr,
		ChainType:  "ethereum",
		ExternalID: resolveExternalID,
		AdditionalSigners: []*data.AdditionalSigner{
			{SignerID: "test-signer-id"},
		},
	}
}

func newResolveClient(t *testing.T, state *resolveServer) *service {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accounts, wallet, userStatus, lookupStatus := state.snapshot()

		owner := state.owner()

		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/users/"):
			atomic.AddInt64(&state.getCount, 1)

			if userStatus != 0 {
				w.WriteHeader(userStatus)
				_, _ = w.Write([]byte(`{"error":"user read failed"}`))
				return
			}

			// Every user here also holds both of their solana wallets, for the reason they hold
			// wallet 0: without them, GetUser provisions them and the mock would be answering a
			// create it is not the subject of. They are added here rather than in each test's
			// accounts because none of these tests is about them.
			b, _ := json.Marshal(data.PrivyUser{
				PrivyID:        walletTestPrivyID,
				LinkedAccounts: append(append([]data.LinkedAccount(nil), accounts...), solWalletAccount(), solWealthPlanAccount()),
			})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)

		case r.Method == http.MethodGet && r.URL.Path == "/v1/wallets":
			atomic.AddInt64(&state.lookupCount, 1)

			if lookupStatus != 0 {
				w.WriteHeader(lookupStatus)
				_, _ = w.Write([]byte(`{"error":"wallet list failed"}`))
				return
			}

			// Honours user_id the way Privy does: a wallet is listed only under the user whose
			// ownership quorum holds it. That is the ownership answer the signing path relies on,
			// so the mock has to be able to withhold it.
			listed := []*data.PrivyWallet{}
			if wallet != nil && r.URL.Query().Get("user_id") == owner {
				if addr := r.URL.Query().Get("address"); addr == "" || strings.EqualFold(addr, wallet.Address) {
					listed = append(listed, wallet)
				}
			}

			b, _ := json.Marshal(data.WalletListResponse{Data: listed})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/wallets/"):
			atomic.AddInt64(&state.lookupCount, 1)

			if lookupStatus != 0 {
				w.WriteHeader(lookupStatus)
				_, _ = w.Write([]byte(`{"error":"wallet lookup failed"}`))
				return
			}

			ref := strings.TrimPrefix(r.URL.Path, "/v1/wallets/")

			// The solana wealth plan wallet is always there to be found.
			if solWealth := solWealthPlanObject(); ref == data.ExternalWalletRef(solWealth.ExternalID) {
				b, _ := json.Marshal(solWealth)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(b)
				return
			}

			if wallet == nil || ref != data.ExternalWalletRef(wallet.ExternalID) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"wallet not found"}`))
				return
			}

			b, _ := json.Marshal(wallet)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)

		// Identification must never create anything. A create reaching this handler means
		// the wallet the test set up was not found, so the test is no longer measuring what
		// it claims to.
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/wallets"):
			atomic.AddInt64(&state.postCount, 1)
			t.Errorf("unexpected create-wallet POST while identifying an existing wallet")
			w.WriteHeader(http.StatusInternalServerError)

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	cli := newTestService(t, server)

	return cli
}

// A purpose wallet is a real embedded wallet and lands on the user's record at the next HD
// index, so that is where its index and delegated flag must come from — the wallet object
// carries neither.
func TestGetUser_TakesAWealthPlanWalletsIndexFromTheUserRecord(t *testing.T) {
	state := &resolveServer{
		accounts: []data.LinkedAccount{walletZeroAccount(), walletOneAccount("")},
		wallet:   walletOneObject(),
	}
	cli := newResolveClient(t, state)

	wallet, httpErr := ethWealthPlanWallet(t, cli)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}

	if wallet.WalletID != "w1" {
		t.Errorf("WalletID = %q, want w1 — the id is what signing addresses", wallet.WalletID)
	}
	if wallet.WalletIndex != 1 {
		t.Errorf("WalletIndex = %d, want 1 from the user record", wallet.WalletIndex)
	}
	if !wallet.Delegated {
		t.Error("resolved wallet is not delegated, so the signing path would refuse it")
	}

	// Privy does not echo external ids inside linked_accounts, so it has to be carried over
	// from the wallet object — without it the cached record cannot recognise this wallet on a
	// repeat call.
	if wallet.ExternalID != resolveExternalID {
		t.Errorf("ExternalID = %q, want %q carried over from the wallet object", wallet.ExternalID, resolveExternalID)
	}

	// The record already carried the wallet, which is the case whenever the wallet is older
	// than the cached record. Reading it a second time would be a GET for something already in
	// hand.
	if got := atomic.LoadInt64(&state.getCount); got != 1 {
		t.Errorf("user fetches = %d, want 1: the record was read once and already carried the wallet", got)
	}
}

// The user record is eventually consistent: a wallet has been seen to be missing from it for
// longer than the request that created it. The user read must not fail in that window — the
// wallet exists, may be funded, and is signable — so the wallet object stands in.
func TestGetUser_ReturnsAWealthPlanWalletBeforeTheRecordCatchesUp(t *testing.T) {
	state := &resolveServer{
		accounts: []data.LinkedAccount{walletZeroAccount()},
		wallet:   walletOneObject(),
	}
	cli := newResolveClient(t, state)

	wallet, httpErr := ethWealthPlanWallet(t, cli)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v, want the wallet despite the lagging record", httpErr)
	}

	if wallet.WalletID != "w1" || wallet.Address != walletOneAddr {
		t.Errorf("resolved %q at %s, want w1 at %s", wallet.WalletID, wallet.Address, walletOneAddr)
	}

	// Asserted against the literal rather than against unknownWalletIndex, which would compare
	// the constant with itself and hold for any value it was given — including the one value it
	// must never be. Zero names the user's primary wallet, so reporting it here would point a
	// caller at the wrong wallet.
	if wallet.WalletIndex == 0 {
		t.Error("WalletIndex = 0, which names the user's primary wallet rather than this one")
	}
	if wallet.WalletIndex != -1 {
		t.Errorf("WalletIndex = %d, want -1 for an index the record has not supplied yet", wallet.WalletIndex)
	}
	if !wallet.Delegated {
		t.Error("wallet is not marked delegated, so the signing path would refuse it")
	}

	// The other side of that optimisation: a record that cannot answer must still be reread,
	// because only a reread can see a wallet created after the record was taken. And it is
	// reread once, not once per wallet.
	if got := atomic.LoadInt64(&state.getCount); got != 2 {
		t.Errorf("user fetches = %d, want 2: the first read, and one reread when the record lacks the wallet", got)
	}
}

// A lookup that fails is not a lookup that found nothing. Treating the two alike would read
// a Privy outage as "no wallet exists" and create a second one.
func TestGetUser_PropagatesAWalletLookupFailure(t *testing.T) {
	state := &resolveServer{
		accounts:     []data.LinkedAccount{walletZeroAccount(), walletOneAccount("")},
		lookupStatus: http.StatusInternalServerError,
	}
	cli := newResolveClient(t, state)

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr == nil {
		t.Fatalf("GetUser() returned %+v, want the lookup failure", user)
	}
	if httpErr.Code != http.StatusInternalServerError {
		t.Errorf("Code = %d, want the lookup's own 500", httpErr.Code)
	}
	if got := atomic.LoadInt64(&state.postCount); got != 0 {
		t.Errorf("creates = %d, want 0: a failed lookup must not be read as no wallet existing", got)
	}
}

// Axal's key quorum has to be attached, or the wallet serves user-initiated signing and fails
// every Axal-initiated one — rebalancing and reward claiming — silently. A wallet without it
// is rejected before the user record is even consulted.
func TestAccountForPurposeWallet_RejectsAWalletWithoutAxalsSigner(t *testing.T) {
	state := &resolveServer{
		accounts: []data.LinkedAccount{walletZeroAccount(), walletOneAccount(resolveExternalID)},
	}
	cli := newResolveClient(t, state)

	for name, signers := range map[string][]*data.AdditionalSigner{
		"no signers":      nil,
		"another quorum":  {{SignerID: "someone-elses-quorum"}},
		"an empty signer": {{SignerID: ""}},
	} {
		t.Run(name, func(t *testing.T) {
			wallet := walletOneObject()
			wallet.AdditionalSigners = signers

			account, httpErr := cli.accountForPurposeWallet(walletTestPrivyID, recordOf(state), data.ChainTypeEthereum, resolveExternalID, wallet)
			if httpErr == nil {
				t.Fatalf("accountForPurposeWallet() returned %+v, want a wallet Axal cannot sign for to be rejected", account)
			}
			if httpErr.Code != http.StatusInternalServerError {
				t.Errorf("Code = %d, want 500", httpErr.Code)
			}
		})
	}
}

// The signer check is not enough on its own: a quorum attached to a wallet on another chain
// would pass it, and the enclave only signs EVM transactions.
func TestAccountForPurposeWallet_RejectsAWalletOnAnotherChain(t *testing.T) {
	state := &resolveServer{
		accounts: []data.LinkedAccount{walletZeroAccount(), walletOneAccount(resolveExternalID)},
	}
	cli := newResolveClient(t, state)

	wallet := walletOneObject()
	wallet.ChainType = "solana"

	account, httpErr := cli.accountForPurposeWallet(walletTestPrivyID, recordOf(state), data.ChainTypeEthereum, resolveExternalID, wallet)
	if httpErr == nil {
		t.Fatalf("accountForPurposeWallet() returned %+v, want a non-ethereum wallet to be rejected", account)
	}
}

// A purpose wallet has to be signable, which means the signing path must resolve an address
// that is nowhere on the user's record. Provisioning one and then being unable to sign with it
// would make the whole feature inert.
func TestDelegatedWallet_ResolvesAPurposeWalletByAddress(t *testing.T) {
	state := &resolveServer{
		accounts: []data.LinkedAccount{walletZeroAccount()},
		wallet:   walletOneObject(),
	}
	cli := newResolveClient(t, state)

	account, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, walletOneAddr)
	if httpErr != nil {
		t.Fatalf("DelegatedWallet() error = %+v", httpErr)
	}

	// The wallet id is what the signing request is actually addressed to.
	if account.WalletID != "w1" {
		t.Errorf("WalletID = %q, want w1", account.WalletID)
	}
}

// The ownership check. Resolving by address means an authenticated user can name any address in
// the app, so the question "is this wallet theirs" is put to Privy, scoped to this user. A wallet
// Privy does not attribute to them must be refused even though it exists and our own quorum is
// attached to it.
func TestDelegatedWallet_RefusesAWalletPrivyDoesNotAttributeToTheUser(t *testing.T) {
	state := &resolveServer{
		accounts:    []data.LinkedAccount{walletZeroAccount()},
		wallet:      walletOneObject(),
		walletOwner: "did:privy:cm00000000000000000002",
	}
	cli := newResolveClient(t, state)

	account, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, walletOneAddr)
	if httpErr == nil {
		t.Fatalf("DelegatedWallet() returned another user's wallet %+v, want a refusal", account)
	}
	if httpErr.Code != http.StatusBadRequest {
		t.Errorf("Code = %d, want 400", httpErr.Code)
	}
}

// Defence in depth behind that check, and independent of Privy's filter behaving: a wallet
// carrying an external id must carry one of this user's. If the filter ever widened, this still
// refuses another user's purpose wallet.
func TestDelegatedWallet_RefusesAWalletCarryingAnotherUsersExternalID(t *testing.T) {
	someoneElses := walletOneObject()
	someoneElses.ExternalID = "cm00000000000000000002-" + wealthPurpose

	state := &resolveServer{
		accounts: []data.LinkedAccount{walletZeroAccount()},
		wallet:   someoneElses,
	}
	cli := newResolveClient(t, state)

	account, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, walletOneAddr)
	if httpErr == nil {
		t.Fatalf("DelegatedWallet() returned a wallet with another user's external id %+v, want a refusal", account)
	}
}

// A wallet with no external id is not thereby unusable. The user's own wallet 0 carries none, so
// requiring one would refuse it whenever it had to be resolved this way — which is what an
// earlier version of this check did.
func TestDelegatedWallet_AcceptsAWalletWithNoExternalID(t *testing.T) {
	embedded := walletOneObject()
	embedded.ExternalID = ""

	state := &resolveServer{
		accounts: []data.LinkedAccount{walletZeroAccount()},
		wallet:   embedded,
	}
	cli := newResolveClient(t, state)

	account, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, walletOneAddr)
	if httpErr != nil {
		t.Fatalf("DelegatedWallet() error = %+v, want the user's own wallet to resolve", httpErr)
	}
	if account.WalletID != "w1" {
		t.Errorf("WalletID = %q, want w1", account.WalletID)
	}
}

// Axal's quorum has to be attached, or the signature Privy is asked for would be refused there
// instead — after the enclave had already committed to the wallet.
func TestDelegatedWallet_RefusesAWalletWithoutAxalsSigner(t *testing.T) {
	unsignable := walletOneObject()
	unsignable.AdditionalSigners = nil

	state := &resolveServer{
		accounts: []data.LinkedAccount{walletZeroAccount()},
		wallet:   unsignable,
	}
	cli := newResolveClient(t, state)

	account, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, walletOneAddr)
	if httpErr == nil {
		t.Fatalf("DelegatedWallet() returned unsignable wallet %+v, want a refusal", account)
	}
}

// An address Privy does not know is refused rather than guessed at.
func TestDelegatedWallet_RefusesAnUnknownAddress(t *testing.T) {
	state := &resolveServer{accounts: []data.LinkedAccount{walletZeroAccount()}}
	cli := newResolveClient(t, state)

	account, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, walletOneAddr)
	if httpErr == nil {
		t.Fatalf("DelegatedWallet() returned %+v for an address Privy does not hold, want a refusal", account)
	}
	if httpErr.Code != http.StatusBadRequest {
		t.Errorf("Code = %d, want 400", httpErr.Code)
	}
}

// Signing is the hot path, so a resolved wallet is folded into the cached record: the second
// signature for the same wallet must not pay another lookup.
func TestDelegatedWallet_CachesTheResolvedWallet(t *testing.T) {
	state := &resolveServer{
		accounts: []data.LinkedAccount{walletZeroAccount()},
		wallet:   walletOneObject(),
	}
	cli := newResolveClient(t, state)

	if _, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, walletOneAddr); httpErr != nil {
		t.Fatalf("first DelegatedWallet() error = %+v", httpErr)
	}
	lookups := atomic.LoadInt64(&state.lookupCount)

	if _, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, walletOneAddr); httpErr != nil {
		t.Fatalf("second DelegatedWallet() error = %+v", httpErr)
	}

	if got := atomic.LoadInt64(&state.lookupCount); got != lookups {
		t.Errorf("wallet lookups = %d, want %d: the resolved wallet was not cached", got, lookups)
	}
}

// The user's own embedded wallet is still resolved straight from the record. It is the common
// case and must not start costing a wallet lookup.
func TestDelegatedWallet_ResolvesWalletZeroWithoutALookup(t *testing.T) {
	state := &resolveServer{accounts: []data.LinkedAccount{walletZeroAccount()}}
	cli := newResolveClient(t, state)

	account, httpErr := cli.DelegatedWallet(walletTestPrivyID, data.ChainTypeEthereum, walletZeroAddr)
	if httpErr != nil {
		t.Fatalf("DelegatedWallet() error = %+v", httpErr)
	}
	if account.WalletID != "w0" {
		t.Errorf("WalletID = %q, want w0", account.WalletID)
	}

	if got := atomic.LoadInt64(&state.lookupCount); got != 0 {
		t.Errorf("wallet lookups = %d, want 0 for a wallet already on the record", got)
	}
}

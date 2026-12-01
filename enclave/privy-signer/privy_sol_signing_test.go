package privysigner

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getaxal/verified-signer/enclave"
	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jellydator/ttlcache/v3"
)

const (
	// The test user's embedded solana wallet, and an address that is nobody's in these tests.
	solWalletAddr = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"
	solOtherAddr  = "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T"

	solTestSecret = "test-axal-request-secret"

	// What the mock answers a signing request with.
	solSignedTx = "c2lnbmVkLXRyYW5zYWN0aW9u"
)

// A transaction as a caller sends it. The enclave does not parse it, so its content only has
// to be base64.
var solTestTx = base64.StdEncoding.EncodeToString([]byte("a serialized solana transaction"))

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

// solServer mocks the Privy endpoints the solana paths touch: the user record, the embedded
// wallet create, the wallet list the resolver falls back to, and the signing RPC.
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

	// Overrides for the signing RPC's answer.
	rpcStatus   int
	rpcResponse string

	getCount    int64
	createCount int64
	listCount   int64
	rpcCount    int64

	// What the enclave actually sent.
	createPath string
	createBody data.CreateWalletRequest
	rpcPath    string
	rpcBody    string
	rpcAuthSig string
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
	*PrivyClient
	state  *solServer
	jwtKey *ecdsa.PrivateKey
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

		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/wallets/") && strings.HasSuffix(r.URL.Path, "/rpc"):
			atomic.AddInt64(&state.rpcCount, 1)

			body, _ := io.ReadAll(r.Body)
			state.rpcPath = r.URL.Path
			state.rpcBody = string(body)
			state.rpcAuthSig = r.Header.Get("privy-authorization-signature")

			if state.rpcStatus != 0 {
				w.WriteHeader(state.rpcStatus)
				_, _ = w.Write([]byte(`{"error":"privy refused to sign"}`))
				return
			}

			response := state.rpcResponse
			if response == "" {
				response = `{"method":"signTransaction","data":{"signed_transaction":"` + solSignedTx + `","encoding":"base64"}}`
			}

			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(response))

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	// The key the enclave signs Privy RPC requests with, in the form the config carries it.
	authorizationKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("could not generate an authorization key: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(authorizationKey)
	if err != nil {
		t.Fatalf("could not marshal the authorization key: %v", err)
	}

	// The key user JWTs are verified against.
	jwtKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("could not generate a jwt key: %v", err)
	}
	jwtPublicKey, err := x509.MarshalPKIXPublicKey(&jwtKey.PublicKey)
	if err != nil {
		t.Fatalf("could not marshal the jwt public key: %v", err)
	}

	cache := ttlcache.New(
		ttlcache.WithTTL[string, data.PrivyUser](userCacheTTL),
		ttlcache.WithCapacity[string, data.PrivyUser](cacheCapacity),
		ttlcache.WithDisableTouchOnHit[string, data.PrivyUser](),
	)

	cli := &PrivyClient{
		Environment: "test",
		baseUrl:     server.URL,
		client:      server.Client(),
		teeConfig: &enclave.TEEConfig{
			Environment: "local",
			Axal:        enclave.AxalConfig{AxalRequestSecretKey: solTestSecret},
			Privy: enclave.PrivyConfig{
				AppID:                 "test-app",
				DelegatedActionsKeyId: "test-signer-id",
				DelegatedActionsKey:   "wallet-auth:" + base64.StdEncoding.EncodeToString(pkcs8),
				JWTVerificationKey:    string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: jwtPublicKey})),
			},
		},
		userCache: cache,
	}
	// Registered last so that it runs first: the creates are released, then the goroutines
	// that were waiting on them are waited for, then the server is closed.
	t.Cleanup(cli.waitForBackground)
	t.Cleanup(state.releaseCreates)

	return &solTestClient{PrivyClient: cli, state: state, jwtKey: jwtKey}
}

// A Privy access token for a user, signed with the key the client verifies against.
func (c *solTestClient) jwtFor(t *testing.T, privyID string) string {
	t.Helper()

	token, err := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"aud": "test-app",
		"iss": "privy.io",
		"sub": privyID,
		"iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString(c.jwtKey)
	if err != nil {
		t.Fatalf("could not sign a test jwt: %v", err)
	}

	return token
}

// The HMAC a caller of the Axal route computes, written out from the documented preimage
// rather than through AuthPayload — so the test fails if the two ever drift apart.
func solHMAC(secret string, transaction string, walletAddress string, privyID string) string {
	preimage := transaction + ":" + privyID + ":" + walletAddress

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(preimage))

	return hex.EncodeToString(mac.Sum(nil))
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
	if got := atomic.LoadInt64(&state.getCount); got != 1 {
		t.Errorf("user fetches = %d, want 1 (the second read must hit the cache)", got)
	}
	if got := cli.userCache.Get(walletTestPrivyID).TTL(); got != userCacheTTL {
		t.Errorf("record TTL = %v, want the full %v once the wallet exists", got, userCacheTTL)
	}
}

// A solana create that fails must not cost the caller anything else: the read still succeeds,
// the eth wallet still resolves, and the record keeps its full lifetime. That last part is what
// keeps eth signing out of it -- the record is shared, so shortening it to retry the solana
// create would send every eth signature back to Privy once a minute.
func TestGetUser_SurvivesAFailedSolanaCreate(t *testing.T) {
	state := &solServer{
		accounts:     []data.LinkedAccount{walletZeroAccount()},
		createStatus: http.StatusInternalServerError,
	}
	cli := newSolClient(t, state)

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v, want the user despite the failed solana create", httpErr)
	}
	if user.GetUsersEthDelegatedWallet() == nil {
		t.Error("user came back without their eth wallet")
	}
	if user.GetUsersSolDelegatedWallet() != nil {
		t.Error("user reports a solana wallet that was never created")
	}

	// The eth path is unaffected in fact, not only in the absence of an error.
	if _, httpErr := cli.resolveDelegatedWallet(walletTestPrivyID, walletZeroAddr); httpErr != nil {
		t.Errorf("eth wallet did not resolve after a failed solana create: %+v", httpErr)
	}

	item := cli.userCache.Get(walletTestPrivyID)
	if item == nil {
		t.Fatal("the record was not cached")
	}
	if got := item.TTL(); got != userCacheTTL {
		t.Errorf("record TTL = %v, want the full %v: a solana failure must not shorten a record eth signing shares", got, userCacheTTL)
	}

	// Swallowing the failure is only acceptable if it is retried -- but not on every read.
	// While the pause lasts, reading the user again asks Privy for nothing, even once Privy
	// would have answered.
	state.set(func(s *solServer) { s.createStatus = 0 })

	for i := 0; i < 3; i++ {
		if _, httpErr := cli.GetUser(walletTestPrivyID); httpErr != nil {
			t.Fatalf("GetUser() during the pause error = %+v", httpErr)
		}
	}
	if got := atomic.LoadInt64(&state.createCount); got != 1 {
		t.Errorf("solana creates = %d, want 1: the failed create was repeated before its pause was over", got)
	}

	// The pause runs out.
	cli.createRetryAt.Store(provisionKey(walletTestPrivyID, data.ChainTypeSolana), time.Now().Add(-time.Second))

	user, httpErr = cli.GetUser(walletTestPrivyID)
	if httpErr != nil {
		t.Fatalf("GetUser() after the pause error = %+v", httpErr)
	}
	if user.GetUsersSolDelegatedWallet() == nil {
		t.Error("the solana create was not retried once the pause was over")
	}
	if got := atomic.LoadInt64(&state.createCount); got != 2 {
		t.Errorf("solana creates = %d, want 2 (one failed, one retried)", got)
	}
	if got := atomic.LoadInt64(&state.getCount); got != 1 {
		t.Errorf("user fetches = %d, want 1: retrying the create does not need the record read again", got)
	}
	if _, waiting := cli.createRetryAt.Load(provisionKey(walletTestPrivyID, data.ChainTypeSolana)); waiting {
		t.Error("the pause was left in place after the create succeeded")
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

	cli.waitForBackground()

	if eth, sol, gets := atomic.LoadInt64(&state.ethCreateCount), atomic.LoadInt64(&state.createCount), atomic.LoadInt64(&state.getCount); eth != 1 || sol != 1 || gets != 1 {
		t.Errorf("eth creates=%d solana creates=%d fetches=%d, want 1 of each", eth, sol, gets)
	}

	cached := cli.cachedUser(walletTestPrivyID)
	if cached == nil || cached.GetUsersEthDelegatedWallet() == nil || cached.GetUsersSolDelegatedWallet() == nil {
		t.Fatalf("cached record does not hold both wallets: %+v", cached)
	}

	// Each create answers with the whole user. The email is on the record before either of
	// them, and must be on it once afterwards: this is what GET /api/v1/user hands back.
	for name, user := range map[string]*data.PrivyUser{"returned": got.user, "cached": cached} {
		if emails := emailCount(user); emails != 1 {
			t.Errorf("%s record has %d email accounts, want 1: a create response was folded in on top of what was there", name, emails)
		}
		if n := len(user.LinkedAccounts); n != 3 {
			t.Errorf("%s record has %d linked accounts, want 3 (email, eth wallet, solana wallet): %+v", name, n, user.LinkedAccounts)
		}
	}
}

// The two creates answer in whatever order Privy gets to them. Either way the read waits for
// the one still open, returns a user holding both wallets, and sends each create once.
//
// This is the part that is easy to get wrong. Each create hands back the record as it stood
// when that create landed, so the one that lands first knows nothing of the other.
func TestGetUser_ReturnsBothWalletsWhicheverCreateAnswersFirst(t *testing.T) {
	landed := func(cli *solTestClient, has func(*data.PrivyUser) bool) bool {
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if cached := cli.cachedUser(walletTestPrivyID); cached != nil && has(cached) {
				return true
			}
		}
		return false
	}

	orders := map[string]struct {
		releaseFirst  func(*solServer)
		firstLanded   func(*data.PrivyUser) bool
		releaseSecond func(*solServer)
	}{
		"eth first": {
			releaseFirst:  (*solServer).releaseEthCreate,
			firstLanded:   func(u *data.PrivyUser) bool { return u.GetUsersEthDelegatedWallet() != nil },
			releaseSecond: (*solServer).releaseSolCreate,
		},
		"solana first": {
			releaseFirst:  (*solServer).releaseSolCreate,
			firstLanded:   func(u *data.PrivyUser) bool { return u.GetUsersSolDelegatedWallet() != nil },
			releaseSecond: (*solServer).releaseEthCreate,
		},
	}

	for name, order := range orders {
		t.Run(name, func(t *testing.T) {
			state := newUserWithBothCreatesHeld()
			cli := newSolClient(t, state)

			done := getUserAsync(cli)

			awaitCreate(t, state.ethCreateEntered, "the eth create")
			awaitCreate(t, state.createEntered, "the solana create")

			order.releaseFirst(state)
			if !landed(cli, order.firstLanded) {
				t.Fatal("the first create never landed in the cached record")
			}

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

			cli.waitForBackground()

			if eth, sol := atomic.LoadInt64(&state.ethCreateCount), atomic.LoadInt64(&state.createCount); eth != 1 || sol != 1 {
				t.Errorf("eth creates=%d solana creates=%d, want exactly 1 of each", eth, sol)
			}
		})
	}
}

// A solana create that fails beside the eth one costs the read nothing: the user comes back
// with their eth wallet, and the failed create is not sent a second time when the read gets
// to the point of waiting for it.
func TestGetUser_AFailedSolanaCreateBesideTheEthOneIsNotRepeated(t *testing.T) {
	state := newUserWithBothCreatesHeld()
	state.createStatus = http.StatusInternalServerError
	cli := newSolClient(t, state)

	done := getUserAsync(cli)

	awaitCreate(t, state.ethCreateEntered, "the eth create")
	awaitCreate(t, state.createEntered, "the solana create")

	// The solana create fails first, while the eth one is still open.
	state.releaseSolCreate()
	cli.waitForBackground()
	state.releaseEthCreate()

	got := awaitUser(t, done)
	if got.httpErr != nil {
		t.Fatalf("GetUser() error = %+v, want the user despite the failed solana create", got.httpErr)
	}
	if got.user.GetUsersEthDelegatedWallet() == nil {
		t.Error("the user came back without an eth wallet")
	}
	if got.user.GetUsersSolDelegatedWallet() != nil {
		t.Error("the user reports a solana wallet that was never created")
	}
	if got := atomic.LoadInt64(&state.createCount); got != 1 {
		t.Errorf("solana creates = %d, want 1: the read repeated a create that had just failed", got)
	}
}

// An eth create that fails still fails the read, and the read says so at once: it does not sit
// waiting for the solana create that was started beside it. That create runs to its end all
// the same, so the next read has only the eth wallet left to make.
func TestGetUser_AFailedEthCreateDoesNotWaitForTheSolanaOne(t *testing.T) {
	state := &solServer{
		accounts:        []data.LinkedAccount{emailAccount()},
		allowEthCreate:  true,
		ethCreateStatus: http.StatusInternalServerError,
		createGate:      make(chan struct{}),
		createEntered:   make(chan struct{}),
	}
	cli := newSolClient(t, state)

	returnsPromptly(t, "a user read whose eth create failed", func() {
		if _, httpErr := cli.GetUser(walletTestPrivyID); httpErr == nil {
			t.Error("GetUser() succeeded although the eth wallet could not be created")
		}
	})

	awaitCreate(t, state.createEntered, "the solana create")

	state.releaseCreates()
	cli.waitForBackground()

	if cached := cli.cachedUser(walletTestPrivyID); cached == nil || cached.GetUsersSolDelegatedWallet() == nil {
		t.Fatalf("the solana wallet did not land after the eth create failed: %+v", cached)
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

	cli.waitForBackground()

	if eth, sol := atomic.LoadInt64(&state.ethCreateCount), atomic.LoadInt64(&state.createCount); eth != 2 || sol != 1 {
		t.Errorf("eth creates=%d solana creates=%d, want 2 (one failed, one retried) and 1", eth, sol)
	}
}

// Any read of a user still gets them the wallets they are owed, so an eth signature provisions
// a solana wallet for a user without one. What changed is that it no longer waits: the create
// runs in the background, and the signature is answered without it.
func TestEthSigning_ProvisionsASolanaWalletInTheBackground(t *testing.T) {
	state := &solServer{accounts: []data.LinkedAccount{walletZeroAccount()}}
	cli := newSolClient(t, state)

	if _, httpErr := cli.resolveDelegatedWallet(walletTestPrivyID, walletZeroAddr); httpErr != nil {
		t.Fatalf("eth wallet did not resolve: %+v", httpErr)
	}

	cli.waitForBackground()

	if got := atomic.LoadInt64(&state.createCount); got != 1 {
		t.Fatalf("solana creates = %d, want 1: the eth read did not provision the solana wallet", got)
	}

	// The wallet lands in the cached record beside the eth one, so the next reader finds it
	// without asking Privy for anything.
	cached := cli.cachedUser(walletTestPrivyID)
	if cached == nil || cached.GetUsersSolDelegatedWallet() == nil {
		t.Fatalf("cached record has no solana wallet after background provisioning: %+v", cached)
	}
	if cached.GetEthDelegatedWalletByAddress(walletZeroAddr) == nil {
		t.Error("the eth wallet was lost when the solana one was merged in")
	}

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}
	if user.GetUsersSolDelegatedWallet() == nil {
		t.Error("the user read did not return the wallet provisioned in the background")
	}
	if creates, gets := atomic.LoadInt64(&state.createCount), atomic.LoadInt64(&state.getCount); creates != 1 || gets != 1 {
		t.Errorf("solana creates=%d user fetches=%d, want 1 of each", creates, gets)
	}
}

// The concern itself: an eth signature must not wait on the solana create it sets off. Here
// that create is held open at Privy and never answers until the test lets it. Before, the
// signature would have sat behind it.
func TestEthSigning_DoesNotWaitForTheSolanaCreate(t *testing.T) {
	state := &solServer{
		accounts:      []data.LinkedAccount{walletZeroAccount()},
		createGate:    make(chan struct{}),
		createEntered: make(chan struct{}),
	}
	cli := newSolClient(t, state)

	resolve := func() {
		if _, httpErr := cli.resolveDelegatedWallet(walletTestPrivyID, walletZeroAddr); httpErr != nil {
			t.Errorf("eth wallet did not resolve: %+v", httpErr)
		}
	}

	returnsPromptly(t, "eth signing", resolve)

	// The create really was started, and is still open: the signature came back without it.
	awaitCreate(t, state.createEntered, "a solana create")

	// More signatures while it is still open neither wait nor start a second create.
	for i := 0; i < 5; i++ {
		returnsPromptly(t, "eth signing while the create was open", resolve)
	}

	state.releaseCreates()
	cli.waitForBackground()

	if got := atomic.LoadInt64(&state.createCount); got != 1 {
		t.Errorf("solana creates = %d, want 1", got)
	}
	if cached := cli.cachedUser(walletTestPrivyID); cached == nil || cached.GetUsersSolDelegatedWallet() == nil {
		t.Errorf("the solana wallet did not land once the create answered: %+v", cached)
	}
}

// A user read that is already waiting on the solana create must not hold up an eth signature
// for the same user either. Before the split the signature joined that read and waited with it.
func TestEthSigning_DoesNotWaitForAUserReadThatIsCreatingASolanaWallet(t *testing.T) {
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
		if _, httpErr := cli.resolveDelegatedWallet(walletTestPrivyID, walletZeroAddr); httpErr != nil {
			t.Errorf("eth wallet did not resolve while a solana create was in flight: %+v", httpErr)
		}
	})

	state.releaseCreates()
	<-userRead
	cli.waitForBackground()

	if got := atomic.LoadInt64(&state.createCount); got != 1 {
		t.Errorf("solana creates = %d, want 1: the signature started a second create beside the one in flight", got)
	}
}

// And the other way round. A solana signature provisions an eth wallet for a user without one,
// in the background, and does not wait for it.
func TestSolSigning_ProvisionsAnEthWalletInTheBackgroundWithoutWaiting(t *testing.T) {
	state := &solServer{
		accounts:         []data.LinkedAccount{solWalletAccount()},
		allowEthCreate:   true,
		ethCreateGate:    make(chan struct{}),
		ethCreateEntered: make(chan struct{}),
	}
	cli := newSolClient(t, state)

	returnsPromptly(t, "solana signing", func() {
		wallet, httpErr := cli.resolveDelegatedSolWallet(walletTestPrivyID, solWalletAddr)
		if httpErr != nil {
			t.Errorf("solana wallet did not resolve for a user with no eth wallet: %+v", httpErr)
		} else if wallet.WalletID != "wsol0" {
			t.Errorf("resolved wallet %s, want wsol0", wallet.WalletID)
		}
	})

	awaitCreate(t, state.ethCreateEntered, "an eth create")

	state.releaseCreates()
	cli.waitForBackground()

	if got := atomic.LoadInt64(&state.ethCreateCount); got != 1 {
		t.Errorf("eth creates = %d, want 1", got)
	}

	cached := cli.cachedUser(walletTestPrivyID)
	if cached == nil || cached.GetUsersEthDelegatedWallet() == nil || cached.GetUsersSolDelegatedWallet() == nil {
		t.Errorf("cached record does not hold both wallets: %+v", cached)
	}
}

// While a background create is open, the requests that keep arriving for that user must not
// each leave a goroutine waiting on it. A create can take as long as Privy's timeout, and a
// busy user would otherwise pile up one goroutine per signature for all of that time.
func TestBackgroundProvisioning_RequestsDuringACreateDoNotEachStartAGoroutine(t *testing.T) {
	state := &solServer{
		accounts:      []data.LinkedAccount{walletZeroAccount()},
		createGate:    make(chan struct{}),
		createEntered: make(chan struct{}),
	}
	cli := newSolClient(t, state)

	resolve := func() {
		if _, httpErr := cli.resolveDelegatedWallet(walletTestPrivyID, walletZeroAddr); httpErr != nil {
			t.Errorf("eth wallet did not resolve: %+v", httpErr)
		}
	}

	returnsPromptly(t, "eth signing", resolve)
	awaitCreate(t, state.createEntered, "a solana create")

	before := runtime.NumGoroutine()

	const requests = 200
	returnsPromptly(t, "eth signing while the create was open", func() {
		for i := 0; i < requests; i++ {
			resolve()
		}
	})

	// These requests are answered from the cache and make no calls, so with the guard in place
	// the count does not move. Without it, it grows by one per request.
	if grew := runtime.NumGoroutine() - before; grew > requests/10 {
		t.Errorf("goroutines grew by %d over %d requests while one create was open", grew, requests)
	}
}

// A create that keeps failing in the background must not be repeated on every request. With no
// pause, each signature for the user would send Privy another create that fails.
func TestBackgroundProvisioning_AFailedCreateIsNotRepeatedOnEveryRequest(t *testing.T) {
	sign := map[string]func(cli *solTestClient) *data.HttpError{
		"solana": func(cli *solTestClient) *data.HttpError {
			_, httpErr := cli.resolveDelegatedWallet(walletTestPrivyID, walletZeroAddr)
			return httpErr
		},
		"ethereum": func(cli *solTestClient) *data.HttpError {
			_, httpErr := cli.resolveDelegatedSolWallet(walletTestPrivyID, solWalletAddr)
			return httpErr
		},
	}

	// Named for the chain whose wallet is being created in the background.
	for chain, signOnTheOtherChain := range sign {
		t.Run(chain, func(t *testing.T) {
			state := &solServer{
				accounts:        []data.LinkedAccount{walletZeroAccount()},
				createStatus:    http.StatusInternalServerError,
				allowEthCreate:  true,
				ethCreateStatus: http.StatusInternalServerError,
			}
			creates := &state.createCount
			if chain == data.ChainTypeEthereum {
				state.accounts = []data.LinkedAccount{solWalletAccount()}
				creates = &state.ethCreateCount
			}
			cli := newSolClient(t, state)

			for i := 0; i < 5; i++ {
				if httpErr := signOnTheOtherChain(cli); httpErr != nil {
					t.Fatalf("signing failed because the other chain's create did: %+v", httpErr)
				}
				cli.waitForBackground()
			}
			if got := atomic.LoadInt64(creates); got != 1 {
				t.Fatalf("%s creates = %d, want 1: a failing create was repeated before its pause was over", chain, got)
			}

			// The pause runs out, and Privy has recovered.
			state.set(func(s *solServer) { s.createStatus, s.ethCreateStatus = 0, 0 })
			cli.createRetryAt.Store(provisionKey(walletTestPrivyID, chain), time.Now().Add(-time.Second))

			if httpErr := signOnTheOtherChain(cli); httpErr != nil {
				t.Fatalf("signing after the pause failed: %+v", httpErr)
			}
			cli.waitForBackground()

			if got := atomic.LoadInt64(creates); got != 2 {
				t.Errorf("%s creates = %d, want 2 (one failed, one retried)", chain, got)
			}

			cached := cli.cachedUser(walletTestPrivyID)
			if cached == nil || cached.GetUsersEthDelegatedWallet() == nil || cached.GetUsersSolDelegatedWallet() == nil {
				t.Errorf("cached record does not hold both wallets after the retry: %+v", cached)
			}
		})
	}
}

// Nothing waits on a background goroutine, so nothing would catch a panic in one: it would end
// the enclave process and every signature in flight with it. It has to be contained, and the
// wallet has to be free to be tried again afterwards.
func TestBackgroundProvisioning_APanicIsContained(t *testing.T) {
	// A client with no configuration panics as soon as provisioning reaches for the signer id.
	cli := &PrivyClient{
		userCache: ttlcache.New(ttlcache.WithTTL[string, data.PrivyUser](userCacheTTL)),
	}

	user := &data.PrivyUser{PrivyID: walletTestPrivyID, LinkedAccounts: []data.LinkedAccount{walletZeroAccount()}}

	cli.provisionInBackground(walletTestPrivyID, data.ChainTypeSolana, user)
	cli.waitForBackground()

	if _, running := cli.backgroundProvisions.Load(provisionKey(walletTestPrivyID, data.ChainTypeSolana)); running {
		t.Error("the wallet is still marked as being provisioned after its goroutine panicked, so it would never be tried again")
	}
}

// A merge into the cached record has to start from what the cache holds now. A caller that read
// the record before the other chain's wallet was created still holds the older copy, and
// writing that back would drop the wallet.
func TestMergeIntoCachedUser_StartsFromTheCachedRecordNotTheCallersCopy(t *testing.T) {
	cli := newSolClient(t, &solServer{})

	stale := &data.PrivyUser{PrivyID: walletTestPrivyID, LinkedAccounts: []data.LinkedAccount{walletZeroAccount()}}

	// Meanwhile the solana wallet was created and written to the cache.
	cli.cacheUser(walletTestPrivyID, &data.PrivyUser{
		PrivyID:        walletTestPrivyID,
		LinkedAccounts: []data.LinkedAccount{walletZeroAccount(), solWalletAccount()},
	})

	resolved := walletOneAccount("")
	merged := cli.mergeIntoCachedUser(walletTestPrivyID, stale, []*data.LinkedAccount{&resolved})

	for name, user := range map[string]*data.PrivyUser{"returned": merged, "cached": cli.cachedUser(walletTestPrivyID)} {
		if user.GetUsersSolDelegatedWallet() == nil {
			t.Errorf("%s record lost the solana wallet: the merge started from the caller's older copy", name)
		}
		if user.GetEthDelegatedWalletByAddress(walletOneAddr) == nil {
			t.Errorf("%s record is missing the wallet that was merged in", name)
		}
		if user.GetEthDelegatedWalletByAddress(walletZeroAddr) == nil {
			t.Errorf("%s record lost wallet 0", name)
		}
	}

	// With nothing cached, the caller's copy is all there is to start from.
	cli.InvalidateUser(walletTestPrivyID)

	merged = cli.mergeIntoCachedUser(walletTestPrivyID, stale, []*data.LinkedAccount{&resolved})
	if merged.GetEthDelegatedWalletByAddress(walletZeroAddr) == nil || merged.GetEthDelegatedWalletByAddress(walletOneAddr) == nil {
		t.Error("merge into an empty cache did not start from the caller's record")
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
	if user.GetUsersSolDelegatedWallet() != nil {
		t.Error("an undelegated solana wallet was reported as delegated")
	}
	if got := atomic.LoadInt64(&state.createCount); got != 0 {
		t.Errorf("solana creates = %d, want 0 for a user who already holds an embedded solana wallet", got)
	}

	// Nothing is owed, so there is nothing to retry and no reason to expire the record early.
	if got := cli.userCache.Get(walletTestPrivyID).TTL(); got != userCacheTTL {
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

// Delegation is asserted rather than assumed, as it is for the eth wallet — but a wallet that
// comes back without it is still not allowed to fail the read.
func TestGetUser_ASolanaWalletThatComesBackUndelegatedDoesNotFailTheRead(t *testing.T) {
	state := &solServer{
		accounts:          []data.LinkedAccount{walletZeroAccount()},
		createUndelegated: true,
	}
	cli := newSolClient(t, state)

	user, httpErr := cli.GetUser(walletTestPrivyID)
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}
	if user.GetUsersSolDelegatedWallet() != nil {
		t.Error("a wallet created without our signer was reported as delegated")
	}

	// And it is not signable: the address exists, but not as a wallet Axal may sign with.
	if _, httpErr := cli.resolveDelegatedSolWallet(walletTestPrivyID, solWalletAddr); httpErr == nil {
		t.Error("an undelegated solana wallet resolved for signing")
	}
}

// The whole Axal route, end to end against Privy's wire format: the wallet is resolved to its
// Privy id, and the body that reaches the RPC is exactly the one Privy documents.
func TestAxalSolSignTransaction_SignsWithTheNamedWallet(t *testing.T) {
	state := &solServer{accounts: []data.LinkedAccount{walletZeroAccount(), solWalletAccount()}}
	cli := newSolClient(t, state)

	req := data.NewAxalSolSignTransactionRequest(solTestTx, walletTestPrivyID, solWalletAddr)

	resp, httpErr := cli.AxalSolSignTransaction(req, solHMAC(solTestSecret, solTestTx, solWalletAddr, walletTestPrivyID))
	if httpErr != nil {
		t.Fatalf("AxalSolSignTransaction() error = %+v", httpErr)
	}

	if resp.Method != "signTransaction" || resp.Data.SignedTransaction != solSignedTx || resp.Data.Encoding != "base64" {
		t.Errorf("response = %+v, want the signed transaction Privy returned", resp)
	}

	// The request is addressed to the solana wallet's Privy id, not the user's eth wallet.
	if want := "/v1/wallets/wsol0/rpc"; state.rpcPath != want {
		t.Errorf("rpc path = %q, want %q", state.rpcPath, want)
	}

	// Exactly Privy's body. The wallet address and the Privy id are the enclave's own routing
	// and must not leak into it: the authorization signature covers this body, so a stray
	// field is a signature Privy cannot reproduce.
	wantBody := `{"method":"signTransaction","params":{"transaction":"` + solTestTx + `","encoding":"base64"}}`
	if state.rpcBody != wantBody {
		t.Errorf("rpc body = %s, want %s", state.rpcBody, wantBody)
	}
	if state.rpcAuthSig == "" {
		t.Error("the rpc request carried no privy-authorization-signature, so Privy would refuse it")
	}

	// Wallet on the record, so nothing but the signature itself is asked of Privy.
	if got := atomic.LoadInt64(&state.listCount); got != 0 {
		t.Errorf("wallet lookups = %d, want 0 for a wallet already on the record", got)
	}
}

// The HMAC has to cover everything that decides what is signed and by whom. Each case changes
// one of those under a signature computed for the original and must be refused before Privy
// is asked anything at all.
func TestAxalSolSignTransaction_RejectsARequestTheHMACDoesNotCover(t *testing.T) {
	otherTx := base64.StdEncoding.EncodeToString([]byte("a different transaction"))

	for name, signature := range map[string]string{
		"wrong secret":            solHMAC("another-secret", solTestTx, solWalletAddr, walletTestPrivyID),
		"a different transaction": solHMAC(solTestSecret, otherTx, solWalletAddr, walletTestPrivyID),
		"a different wallet":      solHMAC(solTestSecret, solTestTx, solOtherAddr, walletTestPrivyID),
		"a different user":        solHMAC(solTestSecret, solTestTx, solWalletAddr, "did:privy:cm00000000000000000002"),
		// What a helper written for the eth route produces if it lower cases the wallet itself.
		"a lower cased wallet":      solHMAC(solTestSecret, solTestTx, strings.ToLower(solWalletAddr), walletTestPrivyID),
		"not a signature":           "deadbeef",
		"an empty signature":        "",
		"the preimage, not its mac": solTestTx + ":" + walletTestPrivyID + ":" + solWalletAddr,
	} {
		t.Run(name, func(t *testing.T) {
			state := &solServer{accounts: []data.LinkedAccount{walletZeroAccount(), solWalletAccount()}}
			cli := newSolClient(t, state)

			req := data.NewAxalSolSignTransactionRequest(solTestTx, walletTestPrivyID, solWalletAddr)

			resp, httpErr := cli.AxalSolSignTransaction(req, signature)
			if httpErr == nil {
				t.Fatalf("AxalSolSignTransaction() returned %+v, want a refusal", resp)
			}
			if httpErr.Code != http.StatusUnauthorized {
				t.Errorf("Code = %d, want 401", httpErr.Code)
			}
			if got := atomic.LoadInt64(&state.rpcCount); got != 0 {
				t.Errorf("signing requests = %d, want 0", got)
			}
			if got := atomic.LoadInt64(&state.getCount); got != 0 {
				t.Errorf("user fetches = %d, want 0: an unauthenticated request must not reach Privy", got)
			}
		})
	}
}

// The user route: the wallet is resolved against the JWT's user, with no user named in the body.
func TestUserSolSignTransaction_SignsForTheJWTsUser(t *testing.T) {
	state := &solServer{accounts: []data.LinkedAccount{walletZeroAccount(), solWalletAccount()}}
	cli := newSolClient(t, state)

	req := data.NewUserSolSignTransactionRequest(solTestTx, solWalletAddr)

	resp, httpErr := cli.UserSolSignTransaction(req, cli.jwtFor(t, walletTestPrivyID))
	if httpErr != nil {
		t.Fatalf("UserSolSignTransaction() error = %+v", httpErr)
	}
	if resp.Data.SignedTransaction != solSignedTx {
		t.Errorf("signed transaction = %q, want %q", resp.Data.SignedTransaction, solSignedTx)
	}
	if want := "/v1/wallets/wsol0/rpc"; state.rpcPath != want {
		t.Errorf("rpc path = %q, want %q", state.rpcPath, want)
	}
}

func TestUserSolSignTransaction_RejectsAnInvalidJWT(t *testing.T) {
	state := &solServer{accounts: []data.LinkedAccount{walletZeroAccount(), solWalletAccount()}}
	cli := newSolClient(t, state)

	// A well-formed token signed by a key the enclave does not trust.
	stranger := newSolClient(t, &solServer{})

	for name, token := range map[string]string{
		"not a jwt":             "not-a-jwt",
		"signed by another key": stranger.jwtFor(t, walletTestPrivyID),
	} {
		t.Run(name, func(t *testing.T) {
			req := data.NewUserSolSignTransactionRequest(solTestTx, solWalletAddr)

			resp, httpErr := cli.UserSolSignTransaction(req, token)
			if httpErr == nil {
				t.Fatalf("UserSolSignTransaction() returned %+v, want a refusal", resp)
			}
			if httpErr.Code != http.StatusUnauthorized {
				t.Errorf("Code = %d, want 401", httpErr.Code)
			}
			if got := atomic.LoadInt64(&state.rpcCount); got != 0 {
				t.Errorf("signing requests = %d, want 0", got)
			}
		})
	}
}

// An authenticated user can put any address in the body. One that is not theirs is refused,
// with the solana wording rather than the eth route's.
func TestSolSignTransaction_RefusesAWalletTheUserDoesNotHold(t *testing.T) {
	state := &solServer{accounts: []data.LinkedAccount{walletZeroAccount(), solWalletAccount()}}
	cli := newSolClient(t, state)

	req := data.NewUserSolSignTransactionRequest(solTestTx, solOtherAddr)

	resp, httpErr := cli.UserSolSignTransaction(req, cli.jwtFor(t, walletTestPrivyID))
	if httpErr == nil {
		t.Fatalf("UserSolSignTransaction() returned %+v for an address the user does not hold", resp)
	}
	if httpErr.Code != http.StatusBadRequest {
		t.Errorf("Code = %d, want 400", httpErr.Code)
	}
	if want := "requested wallet is not a delegated solana wallet for this user"; httpErr.Message.Message != want {
		t.Errorf("Message = %q, want %q", httpErr.Message.Message, want)
	}
	if got := atomic.LoadInt64(&state.rpcCount); got != 0 {
		t.Errorf("signing requests = %d, want 0", got)
	}
}

// Privy attributing the wallet to someone else is the ownership check failing, and it has to
// hold even though the wallet exists and carries our signer.
func TestResolveDelegatedSolWallet_RefusesAWalletPrivyDoesNotAttributeToTheUser(t *testing.T) {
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

	account, httpErr := cli.resolveDelegatedSolWallet(walletTestPrivyID, solWalletAddr)
	if httpErr == nil {
		t.Fatalf("resolveDelegatedSolWallet() returned another user's wallet %+v, want a refusal", account)
	}
	if httpErr.Code != http.StatusBadRequest {
		t.Errorf("Code = %d, want 400", httpErr.Code)
	}
}

// Base58 is case sensitive: an address that differs only in case names a different key. The
// mock's list filter ignores case, so what refuses the wallet here is the enclave's own
// comparison — which is the one that must not fold case the way the eth one does.
func TestResolveDelegatedSolWallet_AddressesAreCaseSensitive(t *testing.T) {
	undelegated := solWalletAccount()
	undelegated.Delegated = false

	for name, accounts := range map[string][]data.LinkedAccount{
		"wallet on the record":     {walletZeroAccount(), solWalletAccount()},
		"wallet resolved at Privy": {walletZeroAccount(), undelegated},
	} {
		t.Run(name, func(t *testing.T) {
			state := &solServer{accounts: accounts, wallet: solWalletObject()}
			cli := newSolClient(t, state)

			account, httpErr := cli.resolveDelegatedSolWallet(walletTestPrivyID, strings.ToLower(solWalletAddr))
			if httpErr == nil {
				t.Fatalf("resolveDelegatedSolWallet() resolved %+v for an address that differs in case", account)
			}

			// The exact address still resolves, so the refusal above is about case and nothing else.
			if _, httpErr := cli.resolveDelegatedSolWallet(walletTestPrivyID, solWalletAddr); httpErr != nil {
				t.Errorf("the exact address did not resolve: %+v", httpErr)
			}
		})
	}
}

// Each signing route speaks one chain, fixed by the route. Our quorum is attached to the
// user's wallets on both, so without the chain check a solana transaction could be sent to an
// eth key and an eth hash to a solana one.
func TestResolveDelegatedWallet_TheRouteFixesTheChain(t *testing.T) {
	ethObject := &data.PrivyWallet{
		ID: "w0", Address: walletZeroAddr, ChainType: "ethereum",
		AdditionalSigners: []*data.AdditionalSigner{{SignerID: "test-signer-id"}},
	}

	t.Run("an eth wallet is refused on the solana route", func(t *testing.T) {
		state := &solServer{accounts: []data.LinkedAccount{walletZeroAccount(), solWalletAccount()}, wallet: ethObject}
		cli := newSolClient(t, state)

		account, httpErr := cli.resolveDelegatedSolWallet(walletTestPrivyID, walletZeroAddr)
		if httpErr == nil {
			t.Fatalf("resolveDelegatedSolWallet() returned eth wallet %+v", account)
		}
		if httpErr.Code != http.StatusBadRequest {
			t.Errorf("Code = %d, want 400", httpErr.Code)
		}
	})

	t.Run("a solana wallet is refused on the eth route", func(t *testing.T) {
		state := &solServer{accounts: []data.LinkedAccount{walletZeroAccount(), solWalletAccount()}, wallet: solWalletObject()}
		cli := newSolClient(t, state)

		account, httpErr := cli.resolveDelegatedWallet(walletTestPrivyID, solWalletAddr)
		if httpErr == nil {
			t.Fatalf("resolveDelegatedWallet() returned solana wallet %+v", account)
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
func TestResolveDelegatedSolWallet_SeesADelegationTheRecordPredates(t *testing.T) {
	undelegated := solWalletAccount()
	undelegated.Delegated = false

	state := &solServer{
		accounts: []data.LinkedAccount{walletZeroAccount(), undelegated},
		wallet:   solWalletObject(),
	}
	cli := newSolClient(t, state)

	account, httpErr := cli.resolveDelegatedSolWallet(walletTestPrivyID, solWalletAddr)
	if httpErr != nil {
		t.Fatalf("resolveDelegatedSolWallet() error = %+v", httpErr)
	}
	if account.WalletID != "wsol0" {
		t.Errorf("WalletID = %q, want wsol0", account.WalletID)
	}

	// Signing is the hot path: the answer is folded into the cached record, so the next
	// signature does not ask again.
	lookups := atomic.LoadInt64(&state.listCount)
	if _, httpErr := cli.resolveDelegatedSolWallet(walletTestPrivyID, solWalletAddr); httpErr != nil {
		t.Fatalf("second resolveDelegatedSolWallet() error = %+v", httpErr)
	}
	if got := atomic.LoadInt64(&state.listCount); got != lookups {
		t.Errorf("wallet lookups = %d, want %d: the resolved wallet was not cached", got, lookups)
	}
}

// The other half of that: a wallet the record calls undelegated and whose signers do not
// include our quorum stays unsignable.
func TestResolveDelegatedSolWallet_RefusesAWalletWithoutAxalsSigner(t *testing.T) {
	undelegated := solWalletAccount()
	undelegated.Delegated = false

	unsignable := solWalletObject()
	unsignable.AdditionalSigners = nil

	state := &solServer{
		accounts: []data.LinkedAccount{walletZeroAccount(), undelegated},
		wallet:   unsignable,
	}
	cli := newSolClient(t, state)

	account, httpErr := cli.resolveDelegatedSolWallet(walletTestPrivyID, solWalletAddr)
	if httpErr == nil {
		t.Fatalf("resolveDelegatedSolWallet() returned unsignable wallet %+v, want a refusal", account)
	}
}

// A 200 from Privy that carries no transaction is not a signature, and must not be handed to
// a caller as one.
func TestSolSignTransaction_RejectsAResponseWithoutASignedTransaction(t *testing.T) {
	state := &solServer{
		accounts:    []data.LinkedAccount{walletZeroAccount(), solWalletAccount()},
		rpcResponse: `{"method":"signTransaction","data":{"encoding":"base64"}}`,
	}
	cli := newSolClient(t, state)

	req := data.NewAxalSolSignTransactionRequest(solTestTx, walletTestPrivyID, solWalletAddr)

	resp, httpErr := cli.AxalSolSignTransaction(req, solHMAC(solTestSecret, solTestTx, solWalletAddr, walletTestPrivyID))
	if httpErr == nil {
		t.Fatalf("AxalSolSignTransaction() returned %+v for a response with no signed transaction", resp)
	}
	if httpErr.Code != http.StatusInternalServerError {
		t.Errorf("Code = %d, want 500", httpErr.Code)
	}
}

// Privy refusing to sign — a policy violation, a wallet that is not a signer of the
// transaction — is passed through with Privy's status and message, as on the eth routes.
func TestSolSignTransaction_PassesAPrivyRefusalThrough(t *testing.T) {
	state := &solServer{
		accounts:  []data.LinkedAccount{walletZeroAccount(), solWalletAccount()},
		rpcStatus: http.StatusBadRequest,
	}
	cli := newSolClient(t, state)

	req := data.NewAxalSolSignTransactionRequest(solTestTx, walletTestPrivyID, solWalletAddr)

	_, httpErr := cli.AxalSolSignTransaction(req, solHMAC(solTestSecret, solTestTx, solWalletAddr, walletTestPrivyID))
	if httpErr == nil {
		t.Fatal("AxalSolSignTransaction() succeeded although Privy refused to sign")
	}
	if httpErr.Code != http.StatusBadRequest || httpErr.Message.Message != "privy refused to sign" {
		t.Errorf("error = %d %q, want Privy's own 400 and message", httpErr.Code, httpErr.Message.Message)
	}
}

// The worked example in SOLANA_BACKEND.md. The backend team checks their HMAC against these
// values, so if the preimage ever changes this fails and says the document has to change too.
func TestAxalSolSignTransaction_DocumentedTestVector(t *testing.T) {
	const (
		secret      = "test-secret"
		privyID     = "did:privy:cm00000000000000000001"
		wallet      = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"
		transaction = "YSBzZXJpYWxpemVkIHNvbGFuYSB0cmFuc2FjdGlvbg=="
		documented  = "31af3b4ea851e0769b545f2dcd2180299dad86b57edf1cb98bf4be5bc8d0b5c5"
	)

	req := data.NewAxalSolSignTransactionRequest(transaction, privyID, wallet)

	wantPreimage := "YSBzZXJpYWxpemVkIHNvbGFuYSB0cmFuc2FjdGlvbg==:did:privy:cm00000000000000000001:9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"
	if got := req.AuthPayload(); got != wantPreimage {
		t.Fatalf("preimage = %q, want %q", got, wantPreimage)
	}

	cli := &PrivyClient{teeConfig: &enclave.TEEConfig{Axal: enclave.AxalConfig{AxalRequestSecretKey: secret}}}

	if httpErr := cli.ValidateAxalSolSignTransactionAuth(documented, req); httpErr != nil {
		t.Errorf("the documented HMAC does not validate: %+v", httpErr)
	}
}

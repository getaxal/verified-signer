package signing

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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getaxal/verified-signer/enclave"
	"github.com/getaxal/verified-signer/enclave/privy-signer/auth"
	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	"github.com/getaxal/verified-signer/enclave/privy-signer/privy"
	"github.com/getaxal/verified-signer/enclave/privy-signer/users"
	"github.com/golang-jwt/jwt/v5"
)

const (
	testPrivyID = "did:privy:cm00000000000000000001"

	// The test user's wallets, and addresses that are not theirs.
	ethWalletAddr = "0xaaaa000000000000000000000000000000000001"
	solWalletAddr = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"
	solOtherAddr  = "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T"

	testSecret = "test-axal-request-secret"

	// What the stand-in answers a signing request with.
	solSignedTx  = "c2lnbmVkLXRyYW5zYWN0aW9u"
	ethSignature = "0x5d5d5d"
	ethTestHash  = "0x9c22ff5f21f0b81b113e63f7db6da94fedef11b2119b4088b89664fb9a3cb658"
)

// A transaction as a caller sends it. The enclave does not parse it, so its content only has
// to be base64.
var solTestTx = base64.StdEncoding.EncodeToString([]byte("a serialized solana transaction"))

// fakeUsers is the user service as signing sees it: something that says which wallet a request
// names, or refuses. It stands in for the real one through the users.Service interface, which
// is the only thing signing knows about users.
type fakeUsers struct {
	// Every other method of the interface is left unimplemented on purpose. Signing has no
	// business calling them, and a call would panic.
	users.Service

	mu sync.Mutex

	// The wallets the user holds, as "chain/address" -> Privy wallet id.
	wallets map[string]string

	// What signing asked for, as "user chain address".
	asked []string
}

func (f *fakeUsers) DelegatedWallet(privyID string, chainType string, address string) (*data.LinkedAccount, *data.HttpError) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.asked = append(f.asked, privyID+" "+chainType+" "+address)

	walletID, held := f.wallets[chainType+"/"+address]
	if !held || privyID != testPrivyID {
		return nil, &data.HttpError{
			Code:    http.StatusBadRequest,
			Message: data.Message{Message: "requested wallet is not a delegated wallet for this user"},
		}
	}

	return &data.LinkedAccount{WalletID: walletID, Type: "wallet", Address: address, ChainType: chainType, Delegated: true}, nil
}

func (f *fakeUsers) questions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]string(nil), f.asked...)
}

// privyRPC stands in for Privy's signing endpoint, and records what reached it.
type privyRPC struct {
	mu sync.Mutex

	// Overrides for the answer.
	status   int
	response string

	calls   int
	path    string
	body    string
	authSig string
	appID   string
}

func (p *privyRPC) seen() (calls int, path string, body string, authSig string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.calls, p.path, p.body, p.authSig
}

type harness struct {
	Service
	users  *fakeUsers
	rpc    *privyRPC
	jwtKey *ecdsa.PrivateKey
	cfg    *enclave.TEEConfig
}

// A signing service with a fake user service behind it, the real Privy service pointed at a
// stand-in, and the real verifier.
func newHarness(t *testing.T, rpc *privyRPC) *harness {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rpc.mu.Lock()
		defer rpc.mu.Unlock()

		if r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, "/v1/wallets/") || !strings.HasSuffix(r.URL.Path, "/rpc") {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}

		body, _ := io.ReadAll(r.Body)

		rpc.calls++
		rpc.path = r.URL.Path
		rpc.body = string(body)
		rpc.authSig = r.Header.Get("privy-authorization-signature")
		rpc.appID = r.Header.Get("privy-app-id")

		if rpc.status != 0 {
			w.WriteHeader(rpc.status)
			_, _ = w.Write([]byte(`{"error":"privy refused to sign"}`))
			return
		}

		response := rpc.response
		if response == "" {
			var request struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal(body, &request)

			if request.Method == "signTransaction" {
				response = `{"method":"signTransaction","data":{"signed_transaction":"` + solSignedTx + `","encoding":"base64"}}`
			} else {
				response = `{"method":"` + request.Method + `","data":{"signature":"` + ethSignature + `","encoding":"hex"}}`
			}
		}

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(response))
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

	cfg := &enclave.TEEConfig{
		Environment: "local",
		Axal:        enclave.AxalConfig{AxalRequestSecretKey: testSecret},
		Privy: enclave.PrivyConfig{
			AppID:                 "test-app",
			DelegatedActionsKeyId: "test-signer-id",
			DelegatedActionsKey:   "wallet-auth:" + base64.StdEncoding.EncodeToString(pkcs8),
			JWTVerificationKey:    string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: jwtPublicKey})),
		},
	}

	userService := &fakeUsers{wallets: map[string]string{
		data.ChainTypeEthereum + "/" + ethWalletAddr: "weth0",
		data.ChainTypeSolana + "/" + solWalletAddr:   "wsol0",
	}}

	service := NewService(auth.NewVerifier(cfg), userService, privy.NewServiceAt(server.URL, server.Client(), cfg))

	return &harness{Service: service, users: userService, rpc: rpc, jwtKey: jwtKey, cfg: cfg}
}

// A Privy access token for a user, signed with the key the verifier trusts.
func (h *harness) jwtFor(t *testing.T, privyID string) string {
	t.Helper()

	token, err := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"aud": "test-app",
		"iss": "privy.io",
		"sub": privyID,
		"iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString(h.jwtKey)
	if err != nil {
		t.Fatalf("could not sign a test jwt: %v", err)
	}

	return token
}

func hmacOf(secret string, preimage string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(preimage))

	return hex.EncodeToString(mac.Sum(nil))
}

// The HMAC a caller of the Axal solana route computes, written out from the documented
// preimage rather than through AuthPayload — so the test fails if the two ever drift apart.
func solHMAC(secret string, transaction string, walletAddress string, privyID string) string {
	return hmacOf(secret, transaction+":"+privyID+":"+walletAddress)
}

// The Axal route: the wallet the request names is put to the user service, on solana, and the
// body that reaches Privy is exactly the one Privy documents.
func TestAxalSolSignTransaction_SignsWithTheNamedWallet(t *testing.T) {
	h := newHarness(t, &privyRPC{})

	req := data.NewAxalSolSignTransactionRequest(solTestTx, testPrivyID, solWalletAddr)

	resp, httpErr := h.AxalSolSignTransaction(req, solHMAC(testSecret, solTestTx, solWalletAddr, testPrivyID))
	if httpErr != nil {
		t.Fatalf("AxalSolSignTransaction() error = %+v", httpErr)
	}

	if resp.Method != "signTransaction" || resp.Data.SignedTransaction != solSignedTx || resp.Data.Encoding != "base64" {
		t.Errorf("response = %+v, want the signed transaction Privy returned", resp)
	}

	// The user service was asked about this user, this address, and the route's own chain.
	if got, want := h.users.questions(), []string{testPrivyID + " solana " + solWalletAddr}; len(got) != 1 || got[0] != want[0] {
		t.Errorf("asked the user service %q, want %q", got, want)
	}

	calls, path, body, authSig := h.rpc.seen()
	if calls != 1 {
		t.Fatalf("signing requests = %d, want 1", calls)
	}

	// The request is addressed to the wallet the user service returned.
	if want := "/v1/wallets/wsol0/rpc"; path != want {
		t.Errorf("rpc path = %q, want %q", path, want)
	}

	// Exactly Privy's body. The wallet address and the Privy id are the enclave's own routing
	// and must not leak into it: the authorization signature covers this body, so a stray
	// field is a signature Privy cannot reproduce.
	wantBody := `{"method":"signTransaction","params":{"transaction":"` + solTestTx + `","encoding":"base64"}}`
	if body != wantBody {
		t.Errorf("rpc body = %s, want %s", body, wantBody)
	}
	if authSig == "" {
		t.Error("the rpc request carried no privy-authorization-signature, so Privy would refuse it")
	}
}

// The HMAC has to cover everything that decides what is signed and by whom. Each case changes
// one of those under a signature computed for the original and must be refused before the
// user service or Privy is asked anything at all.
func TestAxalSolSignTransaction_RejectsARequestTheHMACDoesNotCover(t *testing.T) {
	otherTx := base64.StdEncoding.EncodeToString([]byte("a different transaction"))

	for name, signature := range map[string]string{
		"wrong secret":            solHMAC("another-secret", solTestTx, solWalletAddr, testPrivyID),
		"a different transaction": solHMAC(testSecret, otherTx, solWalletAddr, testPrivyID),
		"a different wallet":      solHMAC(testSecret, solTestTx, solOtherAddr, testPrivyID),
		"a different user":        solHMAC(testSecret, solTestTx, solWalletAddr, "did:privy:cm00000000000000000002"),
		// What a helper written for the eth route produces if it lower cases the wallet itself.
		"a lower cased wallet":      solHMAC(testSecret, solTestTx, strings.ToLower(solWalletAddr), testPrivyID),
		"not a signature":           "deadbeef",
		"an empty signature":        "",
		"the preimage, not its mac": solTestTx + ":" + testPrivyID + ":" + solWalletAddr,
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, &privyRPC{})

			req := data.NewAxalSolSignTransactionRequest(solTestTx, testPrivyID, solWalletAddr)

			resp, httpErr := h.AxalSolSignTransaction(req, signature)
			if httpErr == nil {
				t.Fatalf("AxalSolSignTransaction() returned %+v, want a refusal", resp)
			}
			if httpErr.Code != http.StatusUnauthorized {
				t.Errorf("Code = %d, want 401", httpErr.Code)
			}
			if calls, _, _, _ := h.rpc.seen(); calls != 0 {
				t.Errorf("signing requests = %d, want 0", calls)
			}
			if asked := h.users.questions(); len(asked) != 0 {
				t.Errorf("the user service was asked %q: an unauthenticated request must not get that far", asked)
			}
		})
	}
}

// The user route: the wallet is resolved against the JWT's user, with no user named in the body.
func TestUserSolSignTransaction_SignsForTheJWTsUser(t *testing.T) {
	h := newHarness(t, &privyRPC{})

	req := data.NewUserSolSignTransactionRequest(solTestTx, solWalletAddr)

	resp, httpErr := h.UserSolSignTransaction(req, h.jwtFor(t, testPrivyID))
	if httpErr != nil {
		t.Fatalf("UserSolSignTransaction() error = %+v", httpErr)
	}
	if resp.Data.SignedTransaction != solSignedTx {
		t.Errorf("signed transaction = %q, want %q", resp.Data.SignedTransaction, solSignedTx)
	}

	// The user put to the user service is the one the token was issued to.
	if got, want := h.users.questions(), testPrivyID+" solana "+solWalletAddr; len(got) != 1 || got[0] != want {
		t.Errorf("asked the user service %q, want %q", got, want)
	}
	if _, path, _, _ := h.rpc.seen(); path != "/v1/wallets/wsol0/rpc" {
		t.Errorf("rpc path = %q, want /v1/wallets/wsol0/rpc", path)
	}
}

func TestUserSolSignTransaction_RejectsAnInvalidJWT(t *testing.T) {
	h := newHarness(t, &privyRPC{})

	// A well-formed token signed by a key the enclave does not trust.
	stranger := newHarness(t, &privyRPC{})

	for name, token := range map[string]string{
		"not a jwt":             "not-a-jwt",
		"signed by another key": stranger.jwtFor(t, testPrivyID),
	} {
		t.Run(name, func(t *testing.T) {
			req := data.NewUserSolSignTransactionRequest(solTestTx, solWalletAddr)

			resp, httpErr := h.UserSolSignTransaction(req, token)
			if httpErr == nil {
				t.Fatalf("UserSolSignTransaction() returned %+v, want a refusal", resp)
			}
			if httpErr.Code != http.StatusUnauthorized {
				t.Errorf("Code = %d, want 401", httpErr.Code)
			}
			if calls, _, _, _ := h.rpc.seen(); calls != 0 {
				t.Errorf("signing requests = %d, want 0", calls)
			}
			if asked := h.users.questions(); len(asked) != 0 {
				t.Errorf("the user service was asked %q for a request with no valid user", asked)
			}
		})
	}
}

// The eth user route takes the user from the token in the same way, and refuses a token it
// cannot verify before asking anyone anything.
func TestUserEthSecp256k1Sign_RejectsAnInvalidJWT(t *testing.T) {
	h := newHarness(t, &privyRPC{})

	// A well-formed token signed by a key the enclave does not trust.
	stranger := newHarness(t, &privyRPC{})

	for name, token := range map[string]string{
		"not a jwt":             "not-a-jwt",
		"signed by another key": stranger.jwtFor(t, testPrivyID),
	} {
		t.Run(name, func(t *testing.T) {
			req := data.NewUserEthSecp256k1SignRequest(ethTestHash, ethWalletAddr)

			resp, httpErr := h.UserEthSecp256k1Sign(req, token)
			if httpErr == nil {
				t.Fatalf("UserEthSecp256k1Sign() returned %+v, want a refusal", resp)
			}
			if httpErr.Code != http.StatusUnauthorized {
				t.Errorf("Code = %d, want 401", httpErr.Code)
			}
			if calls, _, _, _ := h.rpc.seen(); calls != 0 {
				t.Errorf("signing requests = %d, want 0", calls)
			}
			if asked := h.users.questions(); len(asked) != 0 {
				t.Errorf("the user service was asked %q for a request with no valid user", asked)
			}
		})
	}
}

// An authenticated caller can put any address in the body. When the user service says the
// wallet is not the user's, its answer is passed on as it is and nothing is sent to Privy.
// This holds on every route, since they all sign through the same step.
func TestSigning_RefusesAWalletTheUserServiceRefuses(t *testing.T) {
	routes := map[string]func(h *harness) *data.HttpError{
		"user solana": func(h *harness) *data.HttpError {
			_, httpErr := h.UserSolSignTransaction(data.NewUserSolSignTransactionRequest(solTestTx, solOtherAddr), h.jwtFor(t, testPrivyID))
			return httpErr
		},
		"axal solana": func(h *harness) *data.HttpError {
			req := data.NewAxalSolSignTransactionRequest(solTestTx, testPrivyID, solOtherAddr)
			_, httpErr := h.AxalSolSignTransaction(req, hmacOf(testSecret, req.AuthPayload()))
			return httpErr
		},
		"user eth": func(h *harness) *data.HttpError {
			// A solana wallet of theirs is not an eth wallet of theirs.
			_, httpErr := h.UserEthSecp256k1Sign(data.NewUserEthSecp256k1SignRequest(ethTestHash, solWalletAddr), h.jwtFor(t, testPrivyID))
			return httpErr
		},
		"axal eth": func(h *harness) *data.HttpError {
			req := data.NewAxalEthSecp256k1SignRequest(ethTestHash, testPrivyID, "0xbbbb000000000000000000000000000000000002")
			_, httpErr := h.AxalEthSecp256k1Sign(req, hmacOf(testSecret, req.AuthPayload()))
			return httpErr
		},
	}

	for name, sign := range routes {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, &privyRPC{})

			httpErr := sign(h)
			if httpErr == nil {
				t.Fatal("a signature was returned for a wallet the user service refused")
			}
			if httpErr.Code != http.StatusBadRequest || httpErr.Message.Message != "requested wallet is not a delegated wallet for this user" {
				t.Errorf("error = %d %q, want the user service's own refusal", httpErr.Code, httpErr.Message.Message)
			}
			if calls, _, _, _ := h.rpc.seen(); calls != 0 {
				t.Errorf("signing requests = %d, want 0", calls)
			}
		})
	}
}

// A 200 from Privy that carries no transaction is not a signature, and must not be handed to
// a caller as one.
func TestSolSignTransaction_RejectsAResponseWithoutASignedTransaction(t *testing.T) {
	h := newHarness(t, &privyRPC{response: `{"method":"signTransaction","data":{"encoding":"base64"}}`})

	req := data.NewAxalSolSignTransactionRequest(solTestTx, testPrivyID, solWalletAddr)

	resp, httpErr := h.AxalSolSignTransaction(req, solHMAC(testSecret, solTestTx, solWalletAddr, testPrivyID))
	if httpErr == nil {
		t.Fatalf("AxalSolSignTransaction() returned %+v for a response with no signed transaction", resp)
	}
	if httpErr.Code != http.StatusInternalServerError {
		t.Errorf("Code = %d, want 500", httpErr.Code)
	}
}

// Privy refusing to sign — a policy violation, a wallet that is not a signer of the
// transaction — is passed through with Privy's status and message, on every route.
func TestSigning_PassesAPrivyRefusalThrough(t *testing.T) {
	h := newHarness(t, &privyRPC{status: http.StatusBadRequest})

	solReq := data.NewAxalSolSignTransactionRequest(solTestTx, testPrivyID, solWalletAddr)
	_, solErr := h.AxalSolSignTransaction(solReq, solHMAC(testSecret, solTestTx, solWalletAddr, testPrivyID))

	ethReq := data.NewAxalEthSecp256k1SignRequest(ethTestHash, testPrivyID, ethWalletAddr)
	_, ethErr := h.AxalEthSecp256k1Sign(ethReq, hmacOf(testSecret, ethReq.AuthPayload()))

	for route, httpErr := range map[string]*data.HttpError{"solana": solErr, "eth": ethErr} {
		if httpErr == nil {
			t.Errorf("%s: signing succeeded although Privy refused to sign", route)
			continue
		}
		if httpErr.Code != http.StatusBadRequest || httpErr.Message.Message != "privy refused to sign" {
			t.Errorf("%s: error = %d %q, want Privy's own 400 and message", route, httpErr.Code, httpErr.Message.Message)
		}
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

	verifier := auth.NewVerifier(&enclave.TEEConfig{Axal: enclave.AxalConfig{AxalRequestSecretKey: secret}})

	if httpErr := verifier.Axal(req.AuthPayload(), documented); httpErr != nil {
		t.Errorf("the documented HMAC does not validate: %+v", httpErr)
	}
}

// The three eth routes sign with the eth wallet the request names: the user service is asked
// about the ethereum chain, and Privy is sent its own body and nothing of the enclave's.
func TestEthSigning_SignsWithTheNamedWallet(t *testing.T) {
	personal := &data.AxalEthPersonalSignRequest{Method: "personal_sign", PrivyID: testPrivyID, WalletAddress: ethWalletAddr, Purpose: "login"}
	personal.Params.Message = "hello"
	personal.Params.Encoding = "utf-8"

	hashBody := `{"method":"secp256k1_sign","params":{"hash":"` + ethTestHash + `"}}`

	routes := map[string]struct {
		sign     func(h *harness) (string, *data.HttpError)
		wantBody string
	}{
		"user secp256k1": {
			sign: func(h *harness) (string, *data.HttpError) {
				resp, httpErr := h.UserEthSecp256k1Sign(data.NewUserEthSecp256k1SignRequest(ethTestHash, ethWalletAddr), h.jwtFor(t, testPrivyID))
				if httpErr != nil {
					return "", httpErr
				}
				return resp.Data.Signature, nil
			},
			wantBody: hashBody,
		},
		"axal secp256k1": {
			sign: func(h *harness) (string, *data.HttpError) {
				req := data.NewAxalEthSecp256k1SignRequest(ethTestHash, testPrivyID, ethWalletAddr)
				resp, httpErr := h.AxalEthSecp256k1Sign(req, hmacOf(testSecret, req.AuthPayload()))
				if httpErr != nil {
					return "", httpErr
				}
				return resp.Data.Signature, nil
			},
			wantBody: hashBody,
		},
		"axal personal sign": {
			sign: func(h *harness) (string, *data.HttpError) {
				resp, httpErr := h.AxalEthPersonalSign(personal, hmacOf(testSecret, personal.AuthPayload()))
				if httpErr != nil {
					return "", httpErr
				}
				return resp.Data.Signature, nil
			},
			wantBody: `{"method":"personal_sign","params":{"message":"hello","encoding":"utf-8"}}`,
		},
	}

	for name, route := range routes {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, &privyRPC{})

			signature, httpErr := route.sign(h)
			if httpErr != nil {
				t.Fatalf("signing error = %+v", httpErr)
			}
			if signature != ethSignature {
				t.Errorf("signature = %q, want the one Privy returned", signature)
			}

			if got, want := h.users.questions(), testPrivyID+" ethereum "+ethWalletAddr; len(got) != 1 || got[0] != want {
				t.Errorf("asked the user service %q, want %q", got, want)
			}

			calls, path, body, authSig := h.rpc.seen()
			if calls != 1 || path != "/v1/wallets/weth0/rpc" {
				t.Errorf("signing requests = %d to %q, want 1 to /v1/wallets/weth0/rpc", calls, path)
			}
			if body != route.wantBody {
				t.Errorf("rpc body = %s, want %s", body, route.wantBody)
			}
			if authSig == "" {
				t.Error("the rpc request carried no privy-authorization-signature")
			}
		})
	}
}

// An Axal eth request whose signature does not match is refused before anything else happens.
func TestAxalEthSigning_RejectsAnInvalidHMAC(t *testing.T) {
	personal := &data.AxalEthPersonalSignRequest{Method: "personal_sign", PrivyID: testPrivyID, WalletAddress: ethWalletAddr, Purpose: "login"}
	personal.Params.Message = "hello"
	personal.Params.Encoding = "utf-8"

	hashReq := data.NewAxalEthSecp256k1SignRequest(ethTestHash, testPrivyID, ethWalletAddr)

	// A signature that is valid, but for another wallet.
	otherWallet := data.NewAxalEthSecp256k1SignRequest(ethTestHash, testPrivyID, "0xbbbb000000000000000000000000000000000002")

	routes := map[string]func(h *harness) *data.HttpError{
		"secp256k1 with another secret": func(h *harness) *data.HttpError {
			_, httpErr := h.AxalEthSecp256k1Sign(hashReq, hmacOf("another-secret", hashReq.AuthPayload()))
			return httpErr
		},
		"secp256k1 signed for another wallet": func(h *harness) *data.HttpError {
			_, httpErr := h.AxalEthSecp256k1Sign(hashReq, hmacOf(testSecret, otherWallet.AuthPayload()))
			return httpErr
		},
		"personal sign with another secret": func(h *harness) *data.HttpError {
			_, httpErr := h.AxalEthPersonalSign(personal, hmacOf("another-secret", personal.AuthPayload()))
			return httpErr
		},
	}

	for name, sign := range routes {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, &privyRPC{})

			httpErr := sign(h)
			if httpErr == nil {
				t.Fatal("a signature was returned for a request Axal did not sign")
			}
			if httpErr.Code != http.StatusUnauthorized {
				t.Errorf("Code = %d, want 401", httpErr.Code)
			}
			if calls, _, _, _ := h.rpc.seen(); calls != 0 {
				t.Errorf("signing requests = %d, want 0", calls)
			}
			if asked := h.users.questions(); len(asked) != 0 {
				t.Errorf("the user service was asked %q: an unauthenticated request must not get that far", asked)
			}
		})
	}
}

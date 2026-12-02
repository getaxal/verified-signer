package privy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/getaxal/verified-signer/enclave"
	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
)

// One request as it reached the stand-in.
type seen struct {
	method  string
	path    string
	query   string
	headers http.Header
	body    string
}

// A Privy service pointed at a stand-in that answers every request the same way, and records it.
func newTestService(t *testing.T, status int, answer string) (Service, *seen) {
	t.Helper()

	got := &seen{}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		*got = seen{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, headers: r.Header.Clone(), body: string(body)}

		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(server.Close)

	// The key RPC requests are signed with, in the form the config carries it.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("could not generate an authorization key: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("could not marshal the authorization key: %v", err)
	}

	client := NewServiceAt(server.URL, server.Client(), &enclave.TEEConfig{
		Privy: enclave.PrivyConfig{
			AppID:               "test-app",
			AppSecret:           "test-secret",
			DelegatedActionsKey: "wallet-auth:" + base64.StdEncoding.EncodeToString(pkcs8),
		},
	})

	return client, got
}

// Every call carries the app's id and its Basic credential. Without them Privy refuses it.
func TestService_EveryCallCarriesTheAppCredential(t *testing.T) {
	client, got := newTestService(t, http.StatusOK, `{"id":"did:privy:u1","linked_accounts":[]}`)

	user, httpErr := client.GetUser("did:privy:u1")
	if httpErr != nil {
		t.Fatalf("GetUser() error = %+v", httpErr)
	}
	if user.PrivyID != "did:privy:u1" {
		t.Errorf("user id = %q, want did:privy:u1", user.PrivyID)
	}

	if got.method != http.MethodGet || got.path != "/v1/users/did:privy:u1" {
		t.Errorf("request = %s %s, want GET /v1/users/did:privy:u1", got.method, got.path)
	}
	if appID := got.headers.Get("privy-app-id"); appID != "test-app" {
		t.Errorf("privy-app-id = %q, want test-app", appID)
	}

	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("test-app:test-secret"))
	if credential := got.headers.Get("Authorization"); credential != want {
		t.Errorf("Authorization = %q, want the app id and secret as a Basic credential", credential)
	}
}

// When Privy answers with another status, the caller gets that status and Privy's own message,
// which is what a route passes on.
func TestService_APrivyErrorKeepsItsStatusAndMessage(t *testing.T) {
	client, _ := newTestService(t, http.StatusTooManyRequests, `{"error":"slow down"}`)

	_, httpErr := client.GetUser("did:privy:u1")
	if httpErr == nil {
		t.Fatal("GetUser() succeeded on a 429")
	}
	if httpErr.Code != http.StatusTooManyRequests || httpErr.Message.Message != "slow down" {
		t.Errorf("error = %d %q, want 429 slow down", httpErr.Code, httpErr.Message.Message)
	}
}

// A 200 the client cannot read is the enclave's failure to report, not a result.
func TestService_AnUnreadableAnswerIsAnInternalError(t *testing.T) {
	client, _ := newTestService(t, http.StatusOK, `not json`)

	if _, httpErr := client.GetUser("did:privy:u1"); httpErr == nil || httpErr.Code != http.StatusInternalServerError {
		t.Errorf("error = %+v, want a 500", httpErr)
	}
}

// The embedded wallet create asks for one wallet, on the chain named, with the signer attached.
func TestService_CreateEmbeddedWalletAsksForOneWalletWithTheSigner(t *testing.T) {
	client, got := newTestService(t, http.StatusOK, `{"id":"did:privy:u1","linked_accounts":[{"id":"w1","type":"wallet","chain_type":"solana","delegated":true}]}`)

	accounts, httpErr := client.CreateEmbeddedWallet("did:privy:u1", data.ChainTypeSolana, "quorum-1")
	if httpErr != nil {
		t.Fatalf("CreateEmbeddedWallet() error = %+v", httpErr)
	}
	if len(accounts) != 1 || accounts[0].WalletID != "w1" {
		t.Errorf("accounts = %+v, want the one the response carried", accounts)
	}

	if got.method != http.MethodPost || got.path != "/v1/users/did:privy:u1/wallets" {
		t.Errorf("request = %s %s, want POST /v1/users/did:privy:u1/wallets", got.method, got.path)
	}
	if want := `{"wallets":[{"chain_type":"solana","additional_signers":[{"signer_id":"quorum-1"}]}]}`; got.body != want {
		t.Errorf("body = %s, want %s", got.body, want)
	}
}

// The purpose wallet create carries an idempotency key derived from the external id, so that
// asking again for the same wallet is the same request to Privy.
func TestService_CreateWalletSendsAStableIdempotencyKey(t *testing.T) {
	client, got := newTestService(t, http.StatusOK, `{"id":"w9","address":"0xabc","chain_type":"ethereum","external_id":"u1-wealth"}`)

	wallet, httpErr := client.CreateWallet("did:privy:u1", data.ChainTypeEthereum, "quorum-1", "u1-wealth")
	if httpErr != nil {
		t.Fatalf("CreateWallet() error = %+v", httpErr)
	}
	if wallet.ID != "w9" {
		t.Errorf("wallet id = %q, want w9", wallet.ID)
	}

	if got.method != http.MethodPost || got.path != "/v1/wallets" {
		t.Errorf("request = %s %s, want POST /v1/wallets", got.method, got.path)
	}
	if key := got.headers.Get("privy-idempotency-key"); key != "wallet-create:u1-wealth" {
		t.Errorf("privy-idempotency-key = %q, want wallet-create:u1-wealth", key)
	}

	var body struct {
		ExternalID string `json:"external_id"`
		Owner      struct {
			UserID string `json:"user_id"`
		} `json:"owner"`
	}
	if err := json.Unmarshal([]byte(got.body), &body); err != nil {
		t.Fatalf("body did not decode: %v", err)
	}
	if body.ExternalID != "u1-wealth" || body.Owner.UserID != "did:privy:u1" {
		t.Errorf("body = %s, want the external id and the owner", got.body)
	}
}

// The chain asked for is the chain the wallet is created on.
func TestService_CreateWalletIsMadeOnTheChainAskedFor(t *testing.T) {
	client, got := newTestService(t, http.StatusOK, `{"id":"w9","address":"So1anaAddr","chain_type":"solana","external_id":"u1-wealth_plan-solana"}`)

	wallet, httpErr := client.CreateWallet("did:privy:u1", data.ChainTypeSolana, "quorum-1", "u1-wealth_plan-solana")
	if httpErr != nil {
		t.Fatalf("CreateWallet() error = %+v", httpErr)
	}
	if wallet.ChainType != data.ChainTypeSolana {
		t.Errorf("wallet chain = %q, want solana", wallet.ChainType)
	}

	var body struct {
		ChainType string `json:"chain_type"`
	}
	if err := json.Unmarshal([]byte(got.body), &body); err != nil {
		t.Fatalf("body did not decode: %v", err)
	}
	if body.ChainType != data.ChainTypeSolana {
		t.Errorf("request chain_type = %q, want solana", body.ChainType)
	}
	if key := got.headers.Get("privy-idempotency-key"); key != "wallet-create:u1-wealth_plan-solana" {
		t.Errorf("privy-idempotency-key = %q, want wallet-create:u1-wealth_plan-solana", key)
	}
}

// A created wallet with no id or address is not a wallet anyone can use.
func TestService_CreateWalletRejectsAWalletWithoutAnAddress(t *testing.T) {
	client, _ := newTestService(t, http.StatusOK, `{"id":"w9"}`)

	if _, httpErr := client.CreateWallet("did:privy:u1", data.ChainTypeEthereum, "quorum-1", "u1-wealth"); httpErr == nil || httpErr.Code != http.StatusInternalServerError {
		t.Errorf("error = %+v, want a 500", httpErr)
	}
}

// No wallet under an external id is an ordinary answer, and is not reported as an error. Any
// other failure is.
func TestService_WalletByExternalIDTellsMissingFromFailed(t *testing.T) {
	missing, got := newTestService(t, http.StatusNotFound, `{"error":"not found"}`)

	wallet, httpErr := missing.WalletByExternalID("u1-wealth")
	if wallet != nil || httpErr != nil {
		t.Errorf("got %+v, %+v, want no wallet and no error for a 404", wallet, httpErr)
	}
	if got.path != "/v1/wallets/"+data.ExternalWalletRef("u1-wealth") {
		t.Errorf("path = %q, want the wallet addressed by its external id", got.path)
	}

	failing, _ := newTestService(t, http.StatusBadGateway, `{"error":"upstream"}`)

	if _, httpErr := failing.WalletByExternalID("u1-wealth"); httpErr == nil || httpErr.Code != http.StatusBadGateway {
		t.Errorf("error = %+v, want the 502 passed on", httpErr)
	}
}

// The list is filtered by user as well as address. The user filter is the ownership check.
func TestService_UserWalletsAtFiltersByUserAndAddress(t *testing.T) {
	client, got := newTestService(t, http.StatusOK, `{"data":[{"id":"w1","address":"0xabc"}]}`)

	wallets, httpErr := client.UserWalletsAt("did:privy:u1", "0xabc")
	if httpErr != nil {
		t.Fatalf("UserWalletsAt() error = %+v", httpErr)
	}
	if len(wallets) != 1 || wallets[0].ID != "w1" {
		t.Errorf("wallets = %+v, want the one listed", wallets)
	}
	if got.path != "/v1/wallets" || got.query != "address=0xabc&user_id=did%3Aprivy%3Au1" {
		t.Errorf("request = %s?%s, want /v1/wallets filtered by address and user", got.path, got.query)
	}
}

// Every signing method posts to the wallet's RPC endpoint, carries the authorization
// signature, and sends Privy's own body for that method and nothing else.
func TestService_SigningMethodsSendPrivysBodyWithTheAuthorizationSignature(t *testing.T) {
	hash := data.NewUserEthSecp256k1SignRequest("0xabc", "0xaaaa000000000000000000000000000000000001").GetPrivySignData()
	transaction := data.NewUserSolSignTransactionRequest("dHg=", "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM").GetPrivySignData()

	message := data.PrivyPersonalSignData{Method: "personal_sign"}
	message.Params.Message = "hello"
	message.Params.Encoding = "utf-8"

	methods := map[string]struct {
		answer   string
		sign     func(Service) (string, *data.HttpError)
		wantBody string
	}{
		"secp256k1_sign": {
			answer: `{"method":"secp256k1_sign","data":{"signature":"0x01","encoding":"hex"}}`,
			sign: func(s Service) (string, *data.HttpError) {
				signed, httpErr := s.Secp256k1Sign("w1", hash)
				if httpErr != nil {
					return "", httpErr
				}
				return signed.Data.Signature, nil
			},
			wantBody: `{"method":"secp256k1_sign","params":{"hash":"0xabc"}}`,
		},
		"personal_sign": {
			answer: `{"method":"personal_sign","data":{"signature":"0x01","encoding":"hex"}}`,
			sign: func(s Service) (string, *data.HttpError) {
				signed, httpErr := s.PersonalSign("w1", message)
				if httpErr != nil {
					return "", httpErr
				}
				return signed.Data.Signature, nil
			},
			wantBody: `{"method":"personal_sign","params":{"message":"hello","encoding":"utf-8"}}`,
		},
		"signTransaction": {
			answer: `{"method":"signTransaction","data":{"signed_transaction":"0x01","encoding":"base64"}}`,
			sign: func(s Service) (string, *data.HttpError) {
				signed, httpErr := s.SolSignTransaction("w1", transaction)
				if httpErr != nil {
					return "", httpErr
				}
				return signed.Data.SignedTransaction, nil
			},
			wantBody: `{"method":"signTransaction","params":{"transaction":"dHg=","encoding":"base64"}}`,
		},
	}

	for name, method := range methods {
		t.Run(name, func(t *testing.T) {
			service, got := newTestService(t, http.StatusOK, method.answer)

			signed, httpErr := method.sign(service)
			if httpErr != nil {
				t.Fatalf("signing error = %+v", httpErr)
			}
			if signed != "0x01" {
				t.Errorf("signed = %q, want what Privy returned", signed)
			}

			if got.method != http.MethodPost || got.path != "/v1/wallets/w1/rpc" {
				t.Errorf("request = %s %s, want POST /v1/wallets/w1/rpc", got.method, got.path)
			}
			if got.headers.Get("privy-authorization-signature") == "" {
				t.Error("the request carried no privy-authorization-signature")
			}
			if got.body != method.wantBody {
				t.Errorf("body = %s, want %s", got.body, method.wantBody)
			}
		})
	}
}

// A 200 from Privy that carries no transaction is not a signature, and is not returned as one.
func TestService_SolSignTransactionRejectsAnAnswerWithoutASignedTransaction(t *testing.T) {
	service, _ := newTestService(t, http.StatusOK, `{"method":"signTransaction","data":{"encoding":"base64"}}`)

	request := data.NewUserSolSignTransactionRequest("dHg=", "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM").GetPrivySignData()

	signed, httpErr := service.SolSignTransaction("w1", request)
	if httpErr == nil {
		t.Fatalf("SolSignTransaction() returned %+v for an answer with no signed transaction", signed)
	}
	if httpErr.Code != http.StatusInternalServerError {
		t.Errorf("Code = %d, want 500", httpErr.Code)
	}
}

// Privy refusing to sign is passed on with Privy's status and message, for every method.
func TestService_ASigningRefusalKeepsItsStatusAndMessage(t *testing.T) {
	service, _ := newTestService(t, http.StatusBadRequest, `{"error":"policy violation"}`)

	hash := data.NewUserEthSecp256k1SignRequest("0xabc", "0xaaaa000000000000000000000000000000000001").GetPrivySignData()

	_, httpErr := service.Secp256k1Sign("w1", hash)
	if httpErr == nil || httpErr.Code != http.StatusBadRequest || httpErr.Message.Message != "policy violation" {
		t.Errorf("error = %+v, want Privy's own 400 and message", httpErr)
	}
}

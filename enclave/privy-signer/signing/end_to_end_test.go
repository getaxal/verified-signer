package signing

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/getaxal/verified-signer/enclave/privy-signer/auth"
	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	"github.com/getaxal/verified-signer/enclave/privy-signer/privy"
	"github.com/getaxal/verified-signer/enclave/privy-signer/users"
)

// Privy as the whole enclave sees it for a user who already holds both wallets: the user
// record, the wallet list a lookup by address falls back to, and the signing endpoint.
type wholePrivy struct {
	mu       sync.Mutex
	requests []string
	rpcBody  string
}

func (p *wholePrivy) log() []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	return append([]string(nil), p.requests...)
}

// The services as main wires them: the real user service and the real signing service, on one
// Privy service. Nothing here is faked but Privy itself.
func newWiredServices(t *testing.T, state *wholePrivy) Service {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()

		state.requests = append(state.requests, r.Method+" "+r.URL.Path)

		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/users/"):
			_ = json.NewEncoder(w).Encode(data.PrivyUser{
				PrivyID: testPrivyID,
				LinkedAccounts: []data.LinkedAccount{
					{WalletID: "weth0", Type: "wallet", Address: ethWalletAddr, ChainType: "ethereum", Delegated: true},
					{WalletID: "wsol0", Type: "wallet", Address: solWalletAddr, ChainType: "solana", Delegated: true, WalletClientType: "privy", ConnectorType: "embedded"},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/wallets":
			// The user holds no wallet at any other address.
			_ = json.NewEncoder(w).Encode(data.WalletListResponse{Data: []*data.PrivyWallet{}})

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rpc"):
			body, _ := io.ReadAll(r.Body)
			state.rpcBody = string(body)

			if strings.Contains(string(body), "signTransaction") {
				_, _ = w.Write([]byte(`{"method":"signTransaction","data":{"signed_transaction":"` + solSignedTx + `","encoding":"base64"}}`))
			} else {
				_, _ = w.Write([]byte(`{"method":"secp256k1_sign","data":{"signature":"` + ethSignature + `","encoding":"hex"}}`))
			}

		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	// The harness is only borrowed for its configuration: keys the client and verifier accept.
	cfg := newHarness(t, &privyRPC{}).cfg

	privyService := privy.NewServiceAt(server.URL, server.Client(), cfg)
	userService := users.NewService(privyService, cfg.Privy.DelegatedActionsKeyId)

	return NewService(auth.NewVerifier(cfg), userService, privyService)
}

// A signature on each chain, through both real services. The user is read once, and after that
// a signature costs Privy one call: the signature itself.
func TestEndToEnd_SignsOnBothChainsThroughTheUserService(t *testing.T) {
	state := &wholePrivy{}
	signer := newWiredServices(t, state)

	solReq := data.NewAxalSolSignTransactionRequest(solTestTx, testPrivyID, solWalletAddr)

	solResp, httpErr := signer.AxalSolSignTransaction(solReq, solHMAC(testSecret, solTestTx, solWalletAddr, testPrivyID))
	if httpErr != nil {
		t.Fatalf("AxalSolSignTransaction() error = %+v", httpErr)
	}
	if solResp.Data.SignedTransaction != solSignedTx {
		t.Errorf("signed transaction = %q, want %q", solResp.Data.SignedTransaction, solSignedTx)
	}

	ethReq := data.NewAxalEthSecp256k1SignRequest(ethTestHash, testPrivyID, ethWalletAddr)

	ethResp, httpErr := signer.AxalEthSecp256k1Sign(ethReq, hmacOf(testSecret, ethReq.AuthPayload()))
	if httpErr != nil {
		t.Fatalf("AxalEthSecp256k1Sign() error = %+v", httpErr)
	}
	if ethResp.Data.Signature != ethSignature {
		t.Errorf("signature = %q, want %q", ethResp.Data.Signature, ethSignature)
	}

	want := []string{
		"GET /v1/users/" + testPrivyID,
		"POST /v1/wallets/wsol0/rpc",
		"POST /v1/wallets/weth0/rpc",
	}
	got := state.log()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("requests to Privy:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// An address that is not the user's is refused by the user service, in the wording of the
// route's own chain, and nothing is signed.
func TestEndToEnd_RefusesAWalletThatIsNotTheUsers(t *testing.T) {
	state := &wholePrivy{}
	signer := newWiredServices(t, state)

	// On solana, an address that is nobody's.
	solReq := data.NewAxalSolSignTransactionRequest(solTestTx, testPrivyID, solOtherAddr)
	_, solErr := signer.AxalSolSignTransaction(solReq, solHMAC(testSecret, solTestTx, solOtherAddr, testPrivyID))

	// On eth, the user's own solana wallet: theirs, but not on this chain.
	ethReq := data.NewAxalEthSecp256k1SignRequest(ethTestHash, testPrivyID, "0xbbbb000000000000000000000000000000000002")
	_, ethErr := signer.AxalEthSecp256k1Sign(ethReq, hmacOf(testSecret, ethReq.AuthPayload()))

	for wording, httpErr := range map[string]*data.HttpError{
		"requested wallet is not a delegated solana wallet for this user": solErr,
		"requested wallet is not a delegated eth wallet for this user":    ethErr,
	} {
		if httpErr == nil {
			t.Fatalf("a signature was returned where %q was expected", wording)
		}
		if httpErr.Code != http.StatusBadRequest || httpErr.Message.Message != wording {
			t.Errorf("error = %d %q, want 400 %q", httpErr.Code, httpErr.Message.Message, wording)
		}
	}

	for _, request := range state.log() {
		if strings.HasSuffix(request, "/rpc") {
			t.Errorf("a signing request reached Privy: %s", request)
		}
	}
}

package users

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/getaxal/verified-signer/enclave"
	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	"github.com/getaxal/verified-signer/enclave/privy-signer/privy"
)

// The key quorum the test services attach to the wallets they create.
const testSignerID = "test-signer-id"

// A user service that talks to a stand-in for Privy, through the real Privy service.
func newTestService(t *testing.T, server *httptest.Server) *service {
	t.Helper()

	privyService := privy.NewServiceAt(server.URL, server.Client(), &enclave.TEEConfig{
		Privy: enclave.PrivyConfig{AppID: "test-app"},
	})

	return newService(privyService, testSignerID)
}

// walletAPI stands in for the part of Privy that keeps wallets by external id: the lookup and
// the create. A mock Privy hands it the requests it does not answer itself, so that every mock
// can serve the purpose wallets a user read provisions without each one repeating this.
type walletAPI struct {
	mu sync.Mutex

	wallets map[string]*data.PrivyWallet // by external id
	lookups int
	creates map[string]int // by chain

	// What the creates carried. signers holds, for each create, the signer ids it asked to
	// have attached.
	idemKeys []string
	owners   []string
	signers  [][]string

	// Non-zero to fail a chain's create with this status, minting nothing.
	failCreate map[string]int
}

// Answers a wallet lookup by external id, or a wallet create. It reports false for any other
// request, which is then the caller's to answer.
func (a *walletAPI) handle(w http.ResponseWriter, r *http.Request) bool {
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/wallets/"):
		ref := strings.TrimPrefix(r.URL.Path, "/v1/wallets/")

		a.mu.Lock()
		defer a.mu.Unlock()

		a.lookups++

		for externalID, wallet := range a.wallets {
			if data.ExternalWalletRef(externalID) == ref {
				b, _ := json.Marshal(wallet)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(b)
				return true
			}
		}

		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"wallet not found"}`))

		return true

	case r.Method == http.MethodPost && r.URL.Path == "/v1/wallets":
		var body data.CreateWalletForOwnerRequest
		_ = json.NewDecoder(r.Body).Decode(&body)

		a.mu.Lock()
		defer a.mu.Unlock()

		if a.creates == nil {
			a.creates = make(map[string]int)
			a.wallets = make(map[string]*data.PrivyWallet)
		}
		a.creates[body.ChainType]++
		a.idemKeys = append(a.idemKeys, r.Header.Get("privy-idempotency-key"))
		if body.Owner != nil {
			a.owners = append(a.owners, body.Owner.UserID)
		}

		asked := []string{}
		for _, signer := range body.AdditionalSigners {
			if signer != nil {
				asked = append(asked, signer.SignerID)
			}
		}
		a.signers = append(a.signers, asked)

		if status := a.failCreate[body.ChainType]; status != 0 {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"create failed"}`))
			return true
		}

		wallet := mintPurposeWallet(len(a.wallets)+1, body.ChainType, body.ExternalID, body.AdditionalSigners)
		a.wallets[body.ExternalID] = wallet

		b, _ := json.Marshal(wallet)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)

		return true
	}

	return false
}

func (a *walletAPI) created(chainType string) int {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.creates[chainType]
}

func (a *walletAPI) lookedUp() int {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.lookups
}

func (a *walletAPI) failCreatesOn(chainType string, status int) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.failCreate == nil {
		a.failCreate = make(map[string]int)
	}
	a.failCreate[chainType] = status
}

// A purpose wallet as Privy's wallet API returns one it has just made.
func mintPurposeWallet(n int, chainType string, externalID string, signers []*data.AdditionalSigner) *data.PrivyWallet {
	address := fmt.Sprintf("0xcccc0000000000000000000000000000000000%02d", n)
	if chainType == data.ChainTypeSolana {
		address = fmt.Sprintf("WealthPlanSoLanaWaLLet%d1111111111111111111", n)
	}

	return &data.PrivyWallet{
		ID:                fmt.Sprintf("wp%d", n),
		Address:           address,
		ChainType:         chainType,
		ExternalID:        externalID,
		AdditionalSigners: signers,
	}
}

// The external ids of the wealth plan wallets the test user is owed.
func wealthPlanExternalID(t *testing.T, chainType string) string {
	t.Helper()

	externalID, err := data.WalletExternalIDOn(walletTestPrivyID, "wealth_plan", chainType)
	if err != nil {
		t.Fatalf("no external id for the %s wealth plan wallet: %v", chainType, err)
	}

	return externalID
}

// Fails the test unless a record carries both wealth plan wallets, each tagged with its own
// external id and marked as one Axal can sign with.
func requireWealthPlanWallets(t *testing.T, name string, user *data.PrivyUser) {
	t.Helper()

	for _, chainType := range []string{data.ChainTypeEthereum, data.ChainTypeSolana} {
		if user.GetDelegatedWalletByExternalID(chainType, wealthPlanExternalID(t, chainType)) == nil {
			t.Errorf("%s record has no %s wealth plan wallet: %+v", name, chainType, user.LinkedAccounts)
		}
	}
}

// fakePrivy is the Privy service answered from memory. It stands in through the privy.Service
// interface, for the tests that care what Privy answered and not how it was asked.
type fakePrivy struct {
	// Anything a test has not set up is left unimplemented, and panics if it is called.
	privy.Service

	mu sync.Mutex

	// The user record Privy serves.
	user data.PrivyUser

	// What the embedded wallet create answers with, by chain.
	created map[string][]*data.LinkedAccount

	// How many times each chain's create was asked for.
	creates map[string]int

	// The wallets Privy keeps by external id.
	purpose map[string]*data.PrivyWallet
}

func (p *fakePrivy) GetUser(userID string) (*data.PrivyUser, *data.HttpError) {
	p.mu.Lock()
	defer p.mu.Unlock()

	user := p.user
	user.LinkedAccounts = append([]data.LinkedAccount(nil), p.user.LinkedAccounts...)

	return &user, nil
}

func (p *fakePrivy) CreateEmbeddedWallet(userID string, chainType string, signerID string) ([]*data.LinkedAccount, *data.HttpError) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.creates == nil {
		p.creates = make(map[string]int)
	}
	p.creates[chainType]++

	return p.created[chainType], nil
}

func (p *fakePrivy) WalletByExternalID(externalID string) (*data.PrivyWallet, *data.HttpError) {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.purpose[externalID], nil
}

func (p *fakePrivy) CreateWallet(userID string, chainType string, signerID string, externalID string) (*data.PrivyWallet, *data.HttpError) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.purpose == nil {
		p.purpose = make(map[string]*data.PrivyWallet)
	}

	wallet := mintPurposeWallet(len(p.purpose)+1, chainType, externalID, []*data.AdditionalSigner{{SignerID: signerID}})
	p.purpose[externalID] = wallet

	return wallet, nil
}

func (p *fakePrivy) createCount(chainType string) int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.creates[chainType]
}

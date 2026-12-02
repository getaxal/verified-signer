// Package privy is the enclave's Privy service: the one place that calls Privy's REST API.
//
// It makes the calls and nothing else: one method per endpoint, no cache, and no opinion on
// when a call should be made or what its answer means for a user. Those decisions belong to
// the services that use it, and they reach it through the Service interface.
package privy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"

	"github.com/getaxal/verified-signer/common/network"
	"github.com/getaxal/verified-signer/enclave"
	authorizationsignature "github.com/getaxal/verified-signer/enclave/privy-signer/authorization_signature"
	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	log "github.com/sirupsen/logrus"
)

const apiURL = "https://api.privy.io"

// Privy's paths, as templates.
const (
	userPath = "/v1/users/%s"

	// A user's own wallets collection. A POST here provisions the embedded wallet the user does
	// not yet have on a chain. It cannot add a second one.
	userWalletsPath = "/v1/users/%s/wallets"

	// The wallets collection. A POST mints a wallet per call for an owner named in the body.
	// A GET with a user_id filter lists the wallets Privy considers that user's.
	walletsPath = "/v1/wallets"

	walletPath    = "/v1/wallets/%s"
	walletRPCPath = "/v1/wallets/%s/rpc"
)

// Service is every call the enclave makes to Privy. The user service and the signing service
// both hold this interface, and nothing else in the enclave talks to Privy.
type Service interface {
	// GetUser fetches a user record.
	GetUser(userID string) (*data.PrivyUser, *data.HttpError)

	// CreateEmbeddedWallet provisions the embedded wallet a user does not yet have on a chain,
	// with a signer attached, and returns the linked accounts of the user afterwards.
	CreateEmbeddedWallet(userID string, chainType string, signerID string) ([]*data.LinkedAccount, *data.HttpError)

	// CreateWallet mints an additional wallet on a chain, owned by a user, with a signer
	// attached and an external id to find it by.
	CreateWallet(userID string, chainType string, signerID string, externalID string) (*data.PrivyWallet, *data.HttpError)

	// WalletByExternalID fetches the wallet carrying an external id, or nil when there is none.
	WalletByExternalID(externalID string) (*data.PrivyWallet, *data.HttpError)

	// UserWalletsAt lists the wallets Privy considers a user's at an address.
	UserWalletsAt(userID string, address string) ([]*data.PrivyWallet, *data.HttpError)

	// Secp256k1Sign has a wallet sign a hash.
	Secp256k1Sign(walletID string, request data.PrivySigningData) (*data.EthSecp256k1SignResponse, *data.HttpError)

	// PersonalSign has a wallet sign an EIP-191 personal message.
	PersonalSign(walletID string, request data.PrivyPersonalSignData) (*data.PersonalSignResponse, *data.HttpError)

	// SolSignTransaction has a wallet sign a solana transaction and returns it signed. The
	// transaction is not sent.
	SolSignTransaction(walletID string, request data.PrivySolSignTransactionData) (*data.SolSignTransactionResponse, *data.HttpError)
}

// service is the Privy service: the calls, made over HTTPS.
type service struct {
	baseURL string
	http    *http.Client
	appID   string

	// The app id and secret, as the Basic credential every call carries.
	basicAuth string

	// The key signing requests are signed with. See walletRPC.
	authorizationKey string
}

// NewService returns a Privy service that reaches Privy through the host's vsock forwarder.
// TLS ends inside the enclave.
func NewService(cfg *enclave.TEEConfig) Service {
	log.Infof("Setting up the privy service in %s env", cfg.GetEnv())

	return NewServiceAt(apiURL, network.InitHttpsClientWithTLSVsockTransport(cfg.Ports.PrivyAPIVsockPort, "api.privy.io"), cfg)
}

// NewServiceAt returns a Privy service for a Privy API at another address, over the HTTP
// client given. It is what tests use to point the enclave at a stand-in.
func NewServiceAt(baseURL string, httpClient *http.Client, cfg *enclave.TEEConfig) Service {
	return &service{
		baseURL:          baseURL,
		http:             httpClient,
		appID:            cfg.Privy.AppID,
		basicAuth:        base64.StdEncoding.EncodeToString([]byte(cfg.Privy.AppID + ":" + cfg.Privy.AppSecret)),
		authorizationKey: cfg.Privy.DelegatedActionsKey,
	}
}

// GetUser fetches a user record.
func (s *service) GetUser(userID string) (*data.PrivyUser, *data.HttpError) {
	var user data.PrivyUser
	if httpErr := s.call(http.MethodGet, s.url(userPath, userID), nil, &user, nil); httpErr != nil {
		return nil, httpErr
	}

	return &user, nil
}

// CreateEmbeddedWallet asks Privy to provision the embedded wallet a user does not yet have on
// a chain, with a signer attached, and returns the linked accounts the response carries.
//
// The response is the whole user, not only the wallet just made. For a chain the user already
// holds an embedded wallet on, Privy answers 200 and creates nothing.
func (s *service) CreateEmbeddedWallet(userID string, chainType string, signerID string) ([]*data.LinkedAccount, *data.HttpError) {
	var created data.CreateWalletResponse
	if httpErr := s.call(http.MethodPost, s.url(userWalletsPath, userID), data.NewCreateEmbeddedWalletRequest(chainType, signerID), &created, nil); httpErr != nil {
		return nil, httpErr
	}

	return created.LinkedAccounts, nil
}

// CreateWallet mints a wallet on a chain, owned by a user, with a signer attached and an
// external id to find it by.
//
// It goes to the wallets collection and not to the user's own: that one only provisions the
// wallet a user does not yet have, so it cannot add a second.
func (s *service) CreateWallet(userID string, chainType string, signerID string, externalID string) (*data.PrivyWallet, *data.HttpError) {
	request := data.NewCreateDelegatedWalletRequest(chainType, userID, signerID, externalID)

	// The request carries no secret: a chain type, an external id, the user's DID and the
	// signer's key quorum id, which is a public identifier and not a key. Logging it is what
	// makes a 4xx answerable — the rejection is almost always about a field in here.
	if body, err := json.Marshal(request); err == nil {
		log.Infof("Wallet create: POST %s %s", walletsPath, string(body))
	}

	// Derived from the external id, so it is the same key every time this wallet is
	// requested. Privy holds idempotency records for 24 hours, which covers the retry window
	// the enclave's own guards cannot see. It is not the last line of defence — the external
	// id is unique per app, so a duplicate create collides there even once this record has
	// expired.
	headers := map[string]string{"privy-idempotency-key": "wallet-create:" + externalID}

	var wallet data.PrivyWallet
	if httpErr := s.call(http.MethodPost, s.url(walletsPath), request, &wallet, headers); httpErr != nil {
		return nil, httpErr
	}

	if wallet.ID == "" || wallet.Address == "" {
		log.Errorf("Create wallet API error: created wallet for user %s came back without an id or address: %s", userID, wallet.Summary())
		return nil, data.InternalServerError()
	}

	log.Infof("Wallet create: Privy created %s for user %s", wallet.Summary(), userID)

	return &wallet, nil
}

// WalletByExternalID fetches the wallet carrying an external id, or nil when Privy holds none.
func (s *service) WalletByExternalID(externalID string) (*data.PrivyWallet, *data.HttpError) {
	var wallet data.PrivyWallet

	httpErr := s.call(http.MethodGet, s.url(walletPath, data.ExternalWalletRef(externalID)), nil, &wallet, nil)
	if httpErr != nil {
		// No wallet under this external id is the expected answer the first time a purpose is
		// provisioned, not a failure.
		if httpErr.Code == http.StatusNotFound {
			log.Infof("Wallet lookup: Privy holds no wallet under external id %s", externalID)
			return nil, nil
		}

		return nil, httpErr
	}

	if wallet.Address == "" {
		log.Errorf("Wallet lookup API error: wallet under external id %s came back without an address: %s", externalID, wallet.Summary())
		return nil, data.InternalServerError()
	}

	log.Infof("Wallet lookup: external id %s resolves to %s", externalID, wallet.Summary())

	return &wallet, nil
}

// UserWalletsAt lists the wallets Privy considers a user's at an address.
//
// The user_id filter is answered from Privy's own ownership graph, which is what makes this
// the question to ask about a wallet a caller has named.
func (s *service) UserWalletsAt(userID string, address string) ([]*data.PrivyWallet, *data.HttpError) {
	query := neturl.Values{}
	query.Set("user_id", userID)
	query.Set("address", address)

	var listed data.WalletListResponse
	if httpErr := s.call(http.MethodGet, s.url(walletsPath)+"?"+query.Encode(), nil, &listed, nil); httpErr != nil {
		return nil, httpErr
	}

	log.Infof("Wallet list: user %s has %d wallet(s) at %s", userID, len(listed.Data), address)

	return listed.Data, nil
}

// Secp256k1Sign has a wallet sign a hash.
func (s *service) Secp256k1Sign(walletID string, request data.PrivySigningData) (*data.EthSecp256k1SignResponse, *data.HttpError) {
	var signed data.EthSecp256k1SignResponse
	if httpErr := s.walletRPC(walletID, request, &signed); httpErr != nil {
		return nil, httpErr
	}

	return &signed, nil
}

// PersonalSign has a wallet sign an EIP-191 personal message.
func (s *service) PersonalSign(walletID string, request data.PrivyPersonalSignData) (*data.PersonalSignResponse, *data.HttpError) {
	var signed data.PersonalSignResponse
	if httpErr := s.walletRPC(walletID, request, &signed); httpErr != nil {
		return nil, httpErr
	}

	return &signed, nil
}

// SolSignTransaction has a wallet sign a solana transaction and returns it signed.
//
// The transaction is signed, not sent: what comes back is the serialized transaction with
// this wallet's signature filled in, and broadcasting it is the caller's business.
func (s *service) SolSignTransaction(walletID string, request data.PrivySolSignTransactionData) (*data.SolSignTransactionResponse, *data.HttpError) {
	var signed data.SolSignTransactionResponse
	if httpErr := s.walletRPC(walletID, request, &signed); httpErr != nil {
		return nil, httpErr
	}

	// A 200 that carries no transaction is not a signature. Passing it on would hand the
	// caller an empty string to broadcast, and the failure would surface somewhere with no
	// trace of where it began.
	if signed.Data.SignedTransaction == "" {
		log.Errorf("Solana signing API error: privy answered 200 without a signed transaction for wallet %s", walletID)
		return nil, data.InternalServerError()
	}

	return &signed, nil
}

// Sends a signing request to a wallet and decodes the answer into response. Every signing
// method goes through here.
//
// Besides the app's credential, the request carries an authorization signature: Privy accepts
// it because the key that made the signature belongs to a key quorum attached to the wallet.
// The signature covers the request body exactly as it is sent.
func (s *service) walletRPC(walletID string, request any, response any) *data.HttpError {
	url := s.url(walletRPCPath, walletID)

	signature, err := authorizationsignature.GetAuthorizationSignature(request, http.MethodPost, s.authorizationKey, url, s.appID)
	if err != nil {
		log.Errorf("Error getting authorization signature: %v", err)
		return data.InternalServerError()
	}

	return s.call(http.MethodPost, url, request, response, map[string]string{"privy-authorization-signature": signature})
}

func (s *service) url(path string, args ...any) string {
	return s.baseURL + fmt.Sprintf(path, args...)
}

// Makes one call to Privy and decodes a 200 into out.
//
// Every failure comes back as an error a route can answer with. When Privy answered with
// another status, it is that status and Privy's own message. When the call could not be made,
// or its answer could not be read, it is a 500.
func (s *service) call(method string, url string, body any, out any, headers map[string]string) *data.HttpError {
	var payload io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			log.Errorf("Privy %s %s: could not encode the request: %v", method, url, err)
			return data.InternalServerError()
		}

		payload = bytes.NewReader(encoded)
	}

	req, err := http.NewRequest(method, url, payload)
	if err != nil {
		log.Errorf("Privy %s %s: could not build the request: %v", method, url, err)
		return data.InternalServerError()
	}

	req.Header.Set("privy-app-id", s.appID)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Basic "+s.basicAuth)
	for name, value := range headers {
		req.Header.Set(name, value)
	}

	res, err := s.http.Do(req)
	if err != nil {
		log.Errorf("Privy %s %s: could not make the request: %v", method, url, err)
		return data.InternalServerError()
	}
	defer res.Body.Close()

	answer, err := io.ReadAll(res.Body)
	if err != nil {
		log.Errorf("Privy %s %s: could not read the response: %v", method, url, err)
		return data.InternalServerError()
	}

	if res.StatusCode != http.StatusOK {
		// Not logged as an error here: for some calls another status is an ordinary answer,
		// and whoever made the call knows which.
		log.Infof("Privy %s %s: answered %d: %s", method, url, res.StatusCode, string(answer))
		return &data.HttpError{Code: res.StatusCode, Message: data.Message{Message: errorMessage(answer)}}
	}

	if err := json.Unmarshal(answer, out); err != nil {
		log.Errorf("Privy %s %s: could not decode the response: %v", method, url, err)
		return data.InternalServerError()
	}

	return nil
}

// The message Privy gave for an error, which is what the enclave's caller is shown.
func errorMessage(body []byte) string {
	var answer struct {
		Error string `json:"error"`
	}

	if err := json.Unmarshal(body, &answer); err != nil {
		return "Unable to parse Privy Error"
	}

	return answer.Error
}

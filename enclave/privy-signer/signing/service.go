// Package signing is the enclave's signing service. It takes a signing request, establishes
// who is asking, and has Privy sign with the wallet the request names.
//
// It keeps no state, and it does neither of the other services' work. Whether a wallet is the
// user's to sign with is a question it puts to the user service, through users.Service. The
// call to Privy is made by the Privy service, through privy.Service.
package signing

import (
	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	"github.com/getaxal/verified-signer/enclave/privy-signer/privy"
	"github.com/getaxal/verified-signer/enclave/privy-signer/users"
)

// Service is the signing service as the router sees it: one method per signing route.
//
// The user routes take the user's Privy access token. The Axal routes take Axal's signature
// over the request, which names the user and the wallet as well as what is to be signed.
type Service interface {
	UserEthSecp256k1Sign(req *data.UserEthSecp256k1SignRequest, token string) (*data.EthSecp256k1SignResponse, *data.HttpError)
	AxalEthSecp256k1Sign(req *data.AxalEthSecp256k1SignRequest, signature string) (*data.EthSecp256k1SignResponse, *data.HttpError)
	AxalEthPersonalSign(req *data.AxalEthPersonalSignRequest, signature string) (*data.PersonalSignResponse, *data.HttpError)
	UserSolSignTransaction(req *data.UserSolSignTransactionRequest, token string) (*data.SolSignTransactionResponse, *data.HttpError)
	AxalSolSignTransaction(req *data.AxalSolSignTransactionRequest, signature string) (*data.SolSignTransactionResponse, *data.HttpError)
}

// Authenticator establishes who a request comes from.
type Authenticator interface {
	// Verifies a user's access token and returns the id of the user it was issued to.
	User(token string) (string, *data.HttpError)

	// Verifies that a payload carries Axal's signature.
	Axal(payload string, signature string) *data.HttpError
}

// service is the signing service.
type service struct {
	auth  Authenticator
	users users.Service
	privy privy.Service
}

// NewService returns a signing service that checks callers with auth, asks the user service
// which wallet to sign with, and signs through the Privy service.
func NewService(auth Authenticator, userService users.Service, privyService privy.Service) Service {
	return &service{auth: auth, users: userService, privy: privyService}
}

// Returns the Privy id of the wallet a request names, for a user who has already been
// established.
//
// This runs before anything is sent to Privy, and it resolves the wallet against the user: it
// is the step that makes a request unable to sign with a wallet that is not theirs.
func (s *service) walletID(privyID string, chainType string, walletAddress string) (string, *data.HttpError) {
	wallet, httpErr := s.users.DelegatedWallet(privyID, chainType, walletAddress)
	if httpErr != nil {
		return "", httpErr
	}

	return wallet.WalletID, nil
}

package signing

import (
	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	log "github.com/sirupsen/logrus"
)

// UserSolSignTransaction signs a solana transaction for a user. The user is the one the access
// token was issued to, and the wallet the request names has to be theirs.
//
// The transaction is signed and returned, not sent.
func (s *service) UserSolSignTransaction(req *data.UserSolSignTransactionRequest, token string) (*data.SolSignTransactionResponse, *data.HttpError) {
	privyID, httpErr := s.auth.User(token)
	if httpErr != nil {
		log.Errorf("invalid user auth with err: %v", httpErr.Message.Message)
		return nil, httpErr
	}

	walletID, httpErr := s.walletID(privyID, data.ChainTypeSolana, req.WalletAddress)
	if httpErr != nil {
		return nil, httpErr
	}

	return s.privy.SolSignTransaction(walletID, req.GetPrivySignData())
}

// AxalSolSignTransaction signs a solana transaction for Axal. The request names the user as
// well as the wallet, and Axal's signature covers both along with the transaction.
func (s *service) AxalSolSignTransaction(req *data.AxalSolSignTransactionRequest, signature string) (*data.SolSignTransactionResponse, *data.HttpError) {
	if httpErr := s.auth.Axal(req.AuthPayload(), signature); httpErr != nil {
		log.Errorf("invalid HMAC signature for solana signTransaction request for user %s", req.PrivyID)
		return nil, httpErr
	}

	walletID, httpErr := s.walletID(req.PrivyID, data.ChainTypeSolana, req.WalletAddress)
	if httpErr != nil {
		return nil, httpErr
	}

	return s.privy.SolSignTransaction(walletID, req.GetPrivySignData())
}

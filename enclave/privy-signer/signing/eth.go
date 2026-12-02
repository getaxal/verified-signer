package signing

import (
	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	log "github.com/sirupsen/logrus"
)

// UserEthSecp256k1Sign signs a hash for a user. The user is the one the access token was
// issued to, and the wallet the request names has to be theirs.
func (s *service) UserEthSecp256k1Sign(req *data.UserEthSecp256k1SignRequest, token string) (*data.EthSecp256k1SignResponse, *data.HttpError) {
	privyID, httpErr := s.auth.User(token)
	if httpErr != nil {
		log.Errorf("invalid user auth with err: %v", httpErr.Message.Message)
		return nil, httpErr
	}

	walletID, httpErr := s.walletID(privyID, data.ChainTypeEthereum, req.WalletAddress)
	if httpErr != nil {
		return nil, httpErr
	}

	return s.privy.Secp256k1Sign(walletID, req.GetPrivySignData())
}

// AxalEthSecp256k1Sign signs a hash for Axal. The request names the user as well as the
// wallet, and Axal's signature covers both along with the hash.
func (s *service) AxalEthSecp256k1Sign(req *data.AxalEthSecp256k1SignRequest, signature string) (*data.EthSecp256k1SignResponse, *data.HttpError) {
	if httpErr := s.auth.Axal(req.AuthPayload(), signature); httpErr != nil {
		log.Errorf("invalid HMAC signature for payload hash: %s", req.Params.Hash)
		return nil, httpErr
	}

	walletID, httpErr := s.walletID(req.PrivyID, data.ChainTypeEthereum, req.WalletAddress)
	if httpErr != nil {
		return nil, httpErr
	}

	return s.privy.Secp256k1Sign(walletID, req.GetPrivySignData())
}

// AxalEthPersonalSign signs a validated personal message for Axal, under the same rules: the
// wallet is named by the request, covered by Axal's signature, and checked against the user.
func (s *service) AxalEthPersonalSign(req *data.AxalEthPersonalSignRequest, signature string) (*data.PersonalSignResponse, *data.HttpError) {
	if httpErr := s.auth.Axal(req.AuthPayload(), signature); httpErr != nil {
		log.Errorf("invalid HMAC signature for personal sign request for user %s", req.PrivyID)
		return nil, httpErr
	}

	walletID, httpErr := s.walletID(req.PrivyID, data.ChainTypeEthereum, req.WalletAddress)
	if httpErr != nil {
		return nil, httpErr
	}

	return s.privy.PersonalSign(walletID, req.GetPrivySignData())
}

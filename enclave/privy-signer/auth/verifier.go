package auth

import (
	"net/http"

	"github.com/getaxal/verified-signer/enclave"
	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	log "github.com/sirupsen/logrus"
)

// Verifier establishes who a request comes from. There are two kinds of caller: a user, who
// presents a Privy access token, and Axal's backend, which signs what it sends with a shared
// secret.
type Verifier struct {
	cfg *enclave.TEEConfig
}

func NewVerifier(cfg *enclave.TEEConfig) *Verifier {
	return &Verifier{cfg: cfg}
}

// User verifies a Privy access token and returns the id of the user it was issued to.
func (v *Verifier) User(token string) (string, *data.HttpError) {
	privyID, err := ValidateJWTAndExtractPrivyID(token, v.cfg)
	if err != nil {
		// The token itself is left out of the log: it is a credential, and one that failed
		// here for being expired would still read as a valid one elsewhere.
		log.Errorf("invalid privy jwt: %v", err)

		return "", &data.HttpError{
			Code:    http.StatusUnauthorized,
			Message: data.Message{Message: "Unauthorized User"},
		}
	}

	return privyID, nil
}

// Axal verifies that a payload carries Axal's signature.
//
// What the payload covers is the request's business. Every Axal request builds it from what
// is being signed, the user and the wallet, so none of the three can be swapped under a valid
// signature.
func (v *Verifier) Axal(payload string, signature string) *data.HttpError {
	if !VerifyAxalSignature(payload, signature, v.cfg.Axal.AxalRequestSecretKey) {
		return &data.HttpError{
			Code:    http.StatusUnauthorized,
			Message: data.Message{Message: "Unauthorized User - Invalid HMAC"},
		}
	}

	return nil
}

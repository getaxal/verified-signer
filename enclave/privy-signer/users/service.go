// Package users is the enclave's user service. It answers who a user is and which wallets
// they hold, and it is the only part of the enclave that creates a wallet.
//
// Everything about a user's record lives here: reading it from Privy, caching it,
// provisioning the wallets a user is owed, and deciding whether a wallet a caller has named
// is one Axal may sign with for that user. Signing lives elsewhere and reaches this package
// through the Service interface.
//
// Every method answers when its work is done. Nothing is left running in the background.
// Two requests for the same user take turns (see userLocks), so the second finds what the
// first did and a repeated request never creates a second wallet.
package users

import (
	"fmt"
	"net/http"

	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	"github.com/getaxal/verified-signer/enclave/privy-signer/privy"
	log "github.com/sirupsen/logrus"
)

// Service is the user service as the rest of the enclave sees it. The router and the signing
// service hold this interface and nothing else of this package.
type Service interface {
	// GetUser returns a user with every wallet they are owed, creating the ones that are
	// missing before it answers: a first wallet on each chain, and each purpose wallet. It is
	// where a caller learns a user's wallet addresses.
	//
	// It fails if any wallet could not be created. Calling it again is safe, and creates only
	// what is still missing.
	GetUser(privyID string) (*data.PrivyUser, *data.HttpError)

	// CreateWallet provisions an additional delegated eth wallet for a user, named by what it
	// is for, and returns it. Asking again for the same purpose returns the same wallet.
	CreateWallet(privyID string, purpose string) (*data.LinkedAccount, *data.HttpError)

	// DelegatedWallet returns the wallet a user holds at an address on a chain, if it is one
	// Axal may sign with. An address that is not such a wallet of theirs is an error.
	//
	// This is what signing asks before it signs. It only looks: it never creates a wallet.
	DelegatedWallet(privyID string, chainType string, address string) (*data.LinkedAccount, *data.HttpError)
}

// service is the user service.
type service struct {
	// Every call to Privy goes through this.
	privy privy.Service

	// The key quorum attached to every wallet the enclave creates. It is what lets the
	// enclave sign with the wallet, and what marks a wallet as one it may sign with.
	signerID string

	cache *userCache

	// One lock per user. It is held while a user's record is read from Privy or changed, and
	// it is the only lock here.
	locks userLocks
}

// NewService returns a user service that reads and creates through the Privy service, and
// attaches signerID to the wallets it creates.
func NewService(privyService privy.Service, signerID string) Service {
	return newService(privyService, signerID)
}

func newService(privyService privy.Service, signerID string) *service {
	return &service{
		privy:    privyService,
		signerID: signerID,
		cache:    newUserCache(),
	}
}

// GetUser returns a user with every wallet they are owed, creating the ones that are missing
// before it answers. This is the read behind GET /api/v1/user, which is where a user's wallets
// come into being and where a caller learns their addresses.
//
// A user is owed a first wallet on each chain, and then each purpose wallet. If any of them
// could not be created the call fails. The ones that were created are kept, so calling again
// creates only what is still missing.
func (s *service) GetUser(privyID string) (*data.PrivyUser, *data.HttpError) {
	// A user with nothing left to create is the usual case. It needs no lock: the record is
	// read from the cache and returned.
	if user := s.cache.get(privyID); user != nil && !owesAny(user, firstWallets) && !owesAnyPurposeWallet(privyID, user) {
		log.Infof("Cache Hit: %s", privyID)
		return user, nil
	}

	unlock := s.locks.lock(privyID)
	defer unlock()

	// Read again under the lock. A request for this user that held it a moment ago may have
	// created the very wallets this one came for.
	user, httpErr := s.readLocked(privyID)
	if httpErr != nil {
		return nil, httpErr
	}

	// First wallets before purpose wallets: Privy will not create a user's second wallet
	// before their first exists.
	user, httpErr = s.ensureFirstWalletsLocked(privyID, user, firstWallets)
	if httpErr != nil {
		return nil, httpErr
	}

	return s.ensurePurposeWalletsLocked(privyID, user, purposeWallets)
}

// What a chain is called in the message a caller reads when their wallet is refused. The eth
// wording predates the second chain and is part of the documented API, so it is kept as is.
var chainLabels = map[string]string{
	data.ChainTypeEthereum: "eth",
	data.ChainTypeSolana:   "solana",
}

// DelegatedWallet returns the wallet a user holds at an address on a chain, if it is one
// Axal may sign with. An address that is not such a wallet of theirs is an error.
//
// The enclave never infers a signer. A user may hold several delegated wallets, so an
// address that is not one of theirs is rejected rather than served by a different wallet: a
// signature from the wrong key produces a user operation that fails validation on chain,
// which is far more expensive to diagnose than a 4xx. This is also the ownership check, and
// it is why requests name a wallet by address rather than by index or by Privy wallet id,
// neither of which can be verified against the user.
//
// The chain is fixed by the route, never taken from the request, so a wallet on another chain
// cannot be signed with through it.
func (s *service) DelegatedWallet(privyID string, chainType string, address string) (*data.LinkedAccount, *data.HttpError) {
	// Only a read. A user who has no wallet on this chain is refused below: wallets are
	// created by GetUser, which is also the only place a caller learns their addresses.
	user, httpErr := s.read(privyID)
	if httpErr != nil {
		return nil, httpErr
	}

	if wallet := user.GetDelegatedWalletByAddress(chainType, address); wallet != nil && wallet.WalletID != "" {
		return wallet, nil
	}

	// A purpose wallet is owned by a key quorum and is not among the user's linked accounts,
	// so the record cannot name it however fresh it is. Privy is asked instead, and scoping
	// that question to this user is what replaces the ownership proof the record used to
	// provide: the wallet comes back only if Privy's own ownership graph puts it under this
	// user.
	//
	// It is also what sees a delegation the cached record predates. A wallet the record still
	// calls undelegated is signable the moment our quorum is among its signers, and the
	// wallet object is where that shows.
	log.Infof("Wallet %s is not on the record for user %s, resolving it at Privy", address, privyID)

	wallet, httpErr := s.walletAt(privyID, chainType, address)
	if httpErr != nil {
		return nil, httpErr
	}

	if wallet != nil {
		if account := s.signableAccount(privyID, wallet, chainType); account != nil {
			// Added to the cached record, so the next signature with this wallet resolves
			// without the lookup.
			s.remember(privyID, user, account)

			return account, nil
		}
	}

	label := chainLabels[chainType]

	log.Errorf("Signing API error: requested wallet is not a delegated %s wallet of user %s", label, privyID)

	return nil, &data.HttpError{
		Code: http.StatusBadRequest,
		Message: data.Message{
			Message: fmt.Sprintf("requested wallet is not a delegated %s wallet for this user", label),
		},
	}
}

// Reads a user record, from the cache or from Privy. It creates nothing.
//
// A record that is cached is returned without a lock. Only fetching one from Privy takes the
// user's lock, so that a burst of first requests for a user makes one call, and so that a
// fetch never overwrites a record that a create is in the middle of updating.
func (s *service) read(privyID string) (*data.PrivyUser, *data.HttpError) {
	if user := s.cache.get(privyID); user != nil {
		log.Infof("Cache Hit: %s", privyID)
		return user, nil
	}

	unlock := s.locks.lock(privyID)
	defer unlock()

	return s.readLocked(privyID)
}

// Reads a user record for a caller that holds the user's lock.
func (s *service) readLocked(privyID string) (*data.PrivyUser, *data.HttpError) {
	// Whoever held the lock before this caller may have fetched the record already.
	if user := s.cache.get(privyID); user != nil {
		return user, nil
	}

	user, httpErr := s.privy.GetUser(privyID)
	if httpErr != nil {
		return nil, httpErr
	}

	s.cache.put(privyID, user)

	return user, nil
}

// Adds a wallet to a user's cached record.
func (s *service) remember(privyID string, base *data.PrivyUser, account *data.LinkedAccount) {
	unlock := s.locks.lock(privyID)
	defer unlock()

	s.rememberLocked(privyID, base, account)
}

// Adds a wallet to a user's cached record, for a caller that holds the user's lock.
//
// It is added to the record that is in the cache now, not to the one the caller read earlier.
// base is only used when the cache holds nothing.
func (s *service) rememberLocked(privyID string, base *data.PrivyUser, account *data.LinkedAccount) *data.PrivyUser {
	current := base
	if cached := s.cache.get(privyID); cached != nil {
		current = cached
	}

	updated := withAccounts(current, []*data.LinkedAccount{account})
	s.cache.put(privyID, updated)

	return updated
}

// Fetches the user's wallet at an address, or nil when Privy holds no such wallet for them.
//
// Asking for the user's wallets is the ownership check, and it is why this is a list rather
// than a lookup by address. Privy answers from its own ownership graph -- the wallet's owner
// quorum resolving to this user -- so nothing here depends on a naming convention of ours.
// That matters because the address is caller-supplied: without Privy's answer, an
// authenticated user could name any address in the app and be signed for.
func (s *service) walletAt(privyID string, chainType string, address string) (*data.PrivyWallet, *data.HttpError) {
	wallets, httpErr := s.privy.UserWalletsAt(privyID, address)
	if httpErr != nil {
		return nil, httpErr
	}

	for _, wallet := range wallets {
		if wallet == nil {
			continue
		}

		// The filter is re-checked rather than trusted. If Privy ever widened it, or ignored a
		// combination of filters, a wallet at another address would be a wallet we were not
		// asked about. The comparison is the chain's own: exact on solana, where an address
		// that differs only in case is a different key.
		if data.SameWalletAddress(chainType, wallet.Address, address) {
			return wallet, nil
		}
	}

	log.Infof("Wallet lookup: user %s holds no wallet at %s", privyID, address)

	return nil, nil
}

// Reports whether Axal may sign with a wallet, rendered as a linked account when it may and
// nil with a logged reason when it may not.
//
// This answers signing authority only -- our key quorum among the wallet's signers, on the
// chain the caller is signing for. The quorum is what Privy checks on a signing request, so
// without it the wallet serves user-initiated signing and fails every Axal-initiated one,
// silently, at a time nobody is watching. The chain is checked because the quorum alone would
// pass a wallet on any chain, and each signing route speaks exactly one.
//
// Ownership is deliberately not answered here, because the two callers prove it differently
// and folding them together would weaken one of them. Provisioning derives the external id
// from the authenticated user, so the wallet it looks up or creates is theirs by
// construction. Signing is handed an address by the caller and cannot assume anything, so it
// asks Privy whose the wallet is.
func (s *service) signableAccount(privyID string, wallet *data.PrivyWallet, chainType string) *data.LinkedAccount {
	if !wallet.HasAdditionalSigner(s.signerID) || wallet.ChainType != chainType {
		log.Errorf("Wallet cannot be signed for by Axal on behalf of user %s: expected signer %s on %s among %s",
			privyID, s.signerID, chainType, wallet.Summary())
		return nil
	}

	// Ownership is proven by the caller, but this much is free and does not depend on Privy's
	// filter behaving: a wallet that carries an external id at all must carry one of this
	// user's. Wallet 0 carries none and is unaffected, while another user's purpose wallet
	// would be refused here even if the ownership filter had let it through.
	if wallet.ExternalID != "" && !data.ExternalIDBelongsToUser(wallet.ExternalID, privyID) {
		log.Errorf("Wallet carries another user's external id, refusing to sign for user %s: %s",
			privyID, wallet.Summary())
		return nil
	}

	account := linkedAccountFromWallet(wallet)

	return &account
}

// Reported as a wallet's HD index when the wallet is known to have one but the record that
// holds it has not been read yet. Not zero, which is the index of the user's primary wallet.
const unknownWalletIndex = -1

// Renders a Privy wallet in the linked account shape the rest of the enclave and the HTTP API
// speak in, for the case where the user's record cannot supply it.
//
// Two fields have no counterpart on a wallet object and are filled in rather than copied:
//
//   - Delegated is set from the signer check. Privy reports no delegated flag on a wallet
//     object, and what the flag means everywhere in this codebase is "Axal can sign for this",
//     which an attached quorum is exactly.
//   - WalletIndex is set to unknownWalletIndex. The wallet does have an HD index -- it is a
//     real embedded wallet -- but only linked_accounts knows it, and this path exists
//     precisely because that record is not available yet. Zero is not usable as "unknown"
//     here: it is the index of the user's primary wallet, so it would name a different wallet.
func linkedAccountFromWallet(wallet *data.PrivyWallet) data.LinkedAccount {
	return data.LinkedAccount{
		WalletID:    wallet.ID,
		Type:        "wallet",
		Address:     wallet.Address,
		ChainType:   wallet.ChainType,
		PublicKey:   wallet.PublicKey,
		ExternalID:  wallet.ExternalID,
		Delegated:   true,
		WalletIndex: unknownWalletIndex,
	}
}

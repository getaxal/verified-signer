package users

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	log "github.com/sirupsen/logrus"
)

// A wallet a user holds beyond their first one on a chain, named by what it is for.
//
// Privy knows it by an external id the enclave derives from the user and the purpose. That id
// is the wallet's tag: it is how the enclave finds the wallet again, and how a caller tells
// which of a user's wallets is which.
type purposeWallet struct {
	chainType string
	purpose   string
}

// The purpose wallets every user is owed. A user read makes sure of them, after the first
// wallets: Privy requires a user's wallet at HD index 0 to exist before it creates another.
var purposeWallets = []purposeWallet{
	{chainType: data.ChainTypeEthereum, purpose: "wealth_plan"},
	{chainType: data.ChainTypeSolana, purpose: "wealth_plan"},
}

func (w purposeWallet) externalID(privyID string) (string, error) {
	return data.WalletExternalIDOn(privyID, w.purpose, w.chainType)
}

// Reports whether a user's record is missing any of the purpose wallets every user is owed.
func owesAnyPurposeWallet(privyID string, user *data.PrivyUser) bool {
	for _, wallet := range purposeWallets {
		externalID, err := wallet.externalID(privyID)
		if err != nil || user.GetDelegatedWalletByExternalID(wallet.chainType, externalID) == nil {
			return true
		}
	}

	return false
}

// CreateWallet provisions an additional delegated eth wallet for a user, named by what it is
// for, and returns it.
//
// Asking twice for the same purpose returns the same wallet rather than minting a second
// one. That matters more than it looks: a duplicate wallet is not a failed request that
// can be retried away, it is a second address that may already have received money, with
// no way to tell which one the user's funds went to. Four guards stack up, so no single
// one has to be perfect:
//
//  1. requests for one user take turns in this enclave, so a second request for the same
//     purpose finds the wallet the first one made;
//  2. the create is skipped entirely when the user already holds the wallet;
//  3. the wallet is looked up by external id directly, which answers whether one exists
//     regardless of what the user's linked accounts show;
//  4. Privy is sent a deterministic idempotency key, and the external id is unique per app,
//     so a duplicate create collides server side rather than quietly producing a second
//     funded address.
//
// Guards 3 and 4 are the ones that hold across instances, and guard 3 is the only one that
// does not depend on Privy echoing our external id back inside linked_accounts.
func (s *service) CreateWallet(privyID string, purpose string) (*data.LinkedAccount, *data.HttpError) {
	wallet := purposeWallet{chainType: data.ChainTypeEthereum, purpose: purpose}

	externalID, err := wallet.externalID(privyID)
	if err != nil {
		log.Errorf("Create wallet API error: purpose %q is not usable for user %s: %v", purpose, privyID, err)
		return nil, &data.HttpError{
			Code:    http.StatusBadRequest,
			Message: data.Message{Message: "purpose is invalid"},
		}
	}

	// Provisioning is rare and each call moves money-bearing state, so it is logged step by
	// step. The cost of a few lines per call is nothing next to reconstructing, after the
	// fact, which of Privy's answers the enclave acted on.
	log.Infof("Wallet provisioning: user %s, purpose %q, external id %s", privyID, purpose, externalID)

	// One request for a user at a time. A second one for the same purpose waits here, and then
	// finds the wallet the first one made.
	unlock := s.locks.lock(privyID)
	defer unlock()

	user, httpErr := s.readLocked(privyID)

	// The user's eth wallet at HD index 0 has to exist first. It is the wallet the rest of the
	// product assumes, and Privy will not create another before it.
	if httpErr == nil {
		user, httpErr = s.ensureFirstWalletsLocked(privyID, user, []firstWallet{ethereumWallet})
	}

	if httpErr == nil {
		user, httpErr = s.ensurePurposeWalletsLocked(privyID, user, []purposeWallet{wallet})
	}

	if httpErr != nil {
		log.Errorf("Wallet provisioning failed: user %s, purpose %q, external id %s, responding %d %s",
			privyID, purpose, externalID, httpErr.Code, httpErr.Message.Message)
		return nil, httpErr
	}

	provisioned := user.GetDelegatedWalletByExternalID(wallet.chainType, externalID)
	if provisioned == nil {
		log.Errorf("Wallet provisioning failed: the wallet under external id %s is not on user %s's record after it was provisioned", externalID, privyID)
		return nil, data.InternalServerError()
	}

	log.Infof("Wallet provisioning succeeded: user %s, purpose %q, wallet %s at index %d",
		privyID, purpose, provisioned.WalletID, provisioned.WalletIndex)

	return provisioned, nil
}

// Makes sure a user holds each of a set of purpose wallets, and returns their record with the
// wallets on it. The caller holds the user's lock.
//
// Wallets the record already shows are left alone. The others are looked for at Privy and
// created if they are not there, all at the same time, and this waits for all of them.
//
// If any wallet could not be provisioned the call fails. The ones that were are kept, so the
// next call asks only for what is still missing.
func (s *service) ensurePurposeWalletsLocked(privyID string, user *data.PrivyUser, wallets []purposeWallet) (*data.PrivyUser, *data.HttpError) {
	type missingWallet struct {
		purposeWallet
		externalID string
	}

	var missing []missingWallet

	for _, wallet := range wallets {
		externalID, err := wallet.externalID(privyID)
		if err != nil {
			log.Errorf("Wallet provisioning: no external id for user %s's %s %s wallet: %v", privyID, wallet.chainType, wallet.purpose, err)
			return nil, data.InternalServerError()
		}

		if existing := user.GetDelegatedWalletByExternalID(wallet.chainType, externalID); existing != nil {
			continue
		}

		missing = append(missing, missingWallet{wallet, externalID})
	}

	if len(missing) == 0 {
		return user, nil
	}

	log.Infof("Wallet provisioning: user %s's record (accounts %s) is missing %d purpose wallet(s), asking Privy",
		privyID, summarizeAccounts(user), len(missing))

	found := inParallel(len(missing), func(i int) (*data.PrivyWallet, *data.HttpError) {
		return s.findOrCreateAtPrivy(privyID, missing[i].chainType, missing[i].externalID)
	})

	// The record in hand was read before any wallet made in this request existed. Privy's
	// record is where a wallet's HD index comes from, so it is read again, once, when a wallet
	// that was found or made is not on the record in hand.
	for i, wallet := range missing {
		if found[i].httpErr == nil && user.GetDelegatedWalletByAddress(wallet.chainType, found[i].value.Address) == nil {
			user = s.rereadLocked(privyID, user)
			break
		}
	}

	var failure *data.HttpError

	for i, wallet := range missing {
		httpErr := found[i].httpErr

		if httpErr == nil {
			var account *data.LinkedAccount

			account, httpErr = s.accountForPurposeWallet(privyID, user, wallet.chainType, wallet.externalID, found[i].value)
			if httpErr == nil {
				// On the record with its external id, so that the next call recognises the
				// wallet without asking Privy, and a signature with it needs no lookup. The
				// external id is ours rather than Privy's: Privy does not list it in
				// linked_accounts.
				user = withAccounts(user, []*data.LinkedAccount{account})
			}
		}

		if httpErr != nil && failure == nil {
			failure = httpErr
		}
	}

	// Whatever was provisioned is kept, even when the call is about to fail over another
	// wallet. It exists at Privy now, and the next call has to find it on the record.
	s.cache.put(privyID, user)

	if failure != nil {
		return nil, failure
	}

	return user, nil
}

// Returns the wallet Privy holds under an external id, creating it if there is none. It makes
// calls to Privy and touches nothing else, so several can run at the same time.
func (s *service) findOrCreateAtPrivy(privyID string, chainType string, externalID string) (*data.PrivyWallet, *data.HttpError) {
	// The user's record can only show the wallet if Privy echoes our external id back inside
	// linked_accounts, and it does not. Asking Privy for the wallet by external id settles
	// whether one exists, because external ids are unique per app and addressable directly.
	//
	// This is the one duplicate guard that is both authoritative and independent of what
	// Privy echoes back, which is what makes it worth a round trip before every create.
	existing, httpErr := s.privy.WalletByExternalID(externalID)
	if httpErr != nil {
		return nil, httpErr
	}
	if existing != nil {
		return existing, nil
	}

	log.Infof("Wallet provisioning: no wallet exists under external id %s, creating one for user %s", externalID, privyID)

	wallet, httpErr := s.privy.CreateWallet(privyID, chainType, s.signerID, externalID)
	if httpErr != nil {
		// A failed create does not mean no wallet. The request may have landed and its
		// response been lost, and Privy caches 4xx and 5xx responses against the idempotency
		// key and replays them for 24 hours — so this error may be a replay of one already
		// recovered from. Reporting failure without looking would strand a wallet that
		// exists, and leave the next call to be answered by the same cached error.
		log.Warnf("Wallet provisioning: create for user %s failed with %d, checking whether a wallet exists under external id %s anyway",
			privyID, httpErr.Code, externalID)

		recovered, lookupErr := s.privy.WalletByExternalID(externalID)
		if lookupErr == nil && recovered != nil {
			log.Warnf("Wallet provisioning: create for user %s failed but wallet %s exists under external id %s, returning it",
				privyID, recovered.ID, externalID)
			return recovered, nil
		}

		if lookupErr != nil {
			log.Errorf("Wallet provisioning: could not check for a wallet under external id %s after the create failed, reporting the create failure", externalID)
		} else {
			log.Errorf("Wallet provisioning: create for user %s failed and no wallet exists under external id %s", privyID, externalID)
		}

		return nil, httpErr
	}

	return wallet, nil
}

// Turns a Privy wallet into the linked account the rest of the enclave works with, or fails
// if the wallet is not one Axal can sign for on this user's behalf.
//
// What makes the wallet usable is on the wallet itself: our quorum among its signers, the
// chain it is on, and an external id saying it was provisioned for this user. What the user's
// record adds, when it has the wallet, is the HD index.
func (s *service) accountForPurposeWallet(privyID string, record *data.PrivyUser, chainType string, externalID string, wallet *data.PrivyWallet) (*data.LinkedAccount, *data.HttpError) {
	// Ownership, for this path: the external id was derived from the authenticated user, so a
	// wallet carrying it is theirs. Asserted rather than assumed, in case the id we looked up
	// and the id on the wallet ever diverge.
	if !data.ExternalIDBelongsToUser(wallet.ExternalID, privyID) {
		log.Errorf("Create wallet API error: wallet under external id %s does not belong to user %s: %s",
			externalID, privyID, wallet.Summary())
		return nil, data.InternalServerError()
	}

	account := s.signableAccount(privyID, wallet, chainType)
	if account == nil {
		log.Errorf("Create wallet API error: the wallet under external id %s is not usable for user %s", externalID, privyID)
		return nil, data.InternalServerError()
	}

	// Prefer the user's record. A wallet created this way is a real embedded wallet and lands
	// in linked_accounts at the next HD index, which is where its wallet_index comes from —
	// the wallet object does not carry it.
	//
	// It is preferred, not required. That record is eventually consistent: usually the wallet
	// is there the instant the create returns, but it has been seen to lag past the end of
	// the request that made it. Failing in that window would turn a wallet that exists, is
	// funded and is signable into a 500.
	if onRecord := record.GetDelegatedWalletByAddress(chainType, wallet.Address); onRecord != nil {
		log.Infof("Wallet %s (%s) is on user %s's record at index %d",
			wallet.ID, wallet.Address, privyID, onRecord.WalletIndex)

		fromRecord := *onRecord

		// The external id is not in linked_accounts — Privy does not echo it there — so it is
		// carried over from the wallet object. Without it the cached record cannot recognise
		// this wallet on a repeat call.
		fromRecord.ExternalID = wallet.ExternalID

		return &fromRecord, nil
	}

	log.Warnf("Wallet %s (%s) is not yet on user %s's record; returning it with an unknown wallet_index",
		wallet.ID, wallet.Address, privyID)

	return account, nil
}

// Reads a user's record from Privy again, for a caller that holds the user's lock, and keeps
// on it what only the enclave knows.
//
// Privy's record is taken as it is. Two things are put back onto it from the record the
// enclave already had: a wallet Privy's record has not caught up with yet, and the external
// id of a purpose wallet, which Privy does not list.
//
// If the read fails, the record the enclave had is returned as it was.
func (s *service) rereadLocked(privyID string, known *data.PrivyUser) *data.PrivyUser {
	fresh, httpErr := s.privy.GetUser(privyID)
	if httpErr != nil {
		log.Warnf("Could not reread user %s: %+v", privyID, httpErr)
		return known
	}

	positions := make(map[string]int, len(fresh.LinkedAccounts))
	for i, acc := range fresh.LinkedAccounts {
		if acc.WalletID != "" {
			positions[acc.WalletID] = i
		}
	}

	for _, acc := range known.LinkedAccounts {
		if acc.WalletID == "" {
			continue
		}

		if i, listed := positions[acc.WalletID]; listed {
			if fresh.LinkedAccounts[i].ExternalID == "" {
				fresh.LinkedAccounts[i].ExternalID = acc.ExternalID
			}
			continue
		}

		fresh.LinkedAccounts = append(fresh.LinkedAccounts, acc)
	}

	return fresh
}

// Renders the identifying fields of a user's linked accounts for a log line.
//
// Deliberately not the raw record: linked accounts carry the user's email and wallet
// addresses, and neither is needed to work out why a wallet was not found on the user.
func summarizeAccounts(user *data.PrivyUser) string {
	if len(user.LinkedAccounts) == 0 {
		return "[]"
	}

	parts := make([]string, 0, len(user.LinkedAccounts))
	for _, acc := range user.LinkedAccounts {
		parts = append(parts, fmt.Sprintf("{id:%q type:%q chain:%q index:%d delegated:%t external_id:%q}",
			acc.WalletID, acc.Type, acc.ChainType, acc.WalletIndex, acc.Delegated, acc.ExternalID))
	}

	return "[" + strings.Join(parts, " ") + "]"
}

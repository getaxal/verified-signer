package privysigner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	"github.com/jellydator/ttlcache/v3"
	log "github.com/sirupsen/logrus"
)

// userFetchResult carries both the user and the structured HttpError through a
// singleflight.Group, since singleflight.Do only exposes a plain error channel.
type userFetchResult struct {
	user    *data.PrivyUser
	httpErr *data.HttpError
}

// Gets a user given a Privy userID, and provisions the wallets they are owed: a delegated eth
// wallet and a delegated solana one. This is the read behind GET /api/v1/user, which is where
// a user's first wallets come into being.
//
// This call waits for both wallets, because its answer is where a caller learns their
// addresses. Signing does not come through here: a signature needs one chain's wallet and must
// not wait while another chain's is created, so the signing routes use userWithWalletOn instead.
//
// A user who is owed both wallets has them created at the same time, so the call takes as long
// as the slower create and not as long as the two together.
//
// A failure to create the eth wallet fails the call. A failure to create the solana one does
// not: the user comes back without it, and the create is tried again later (see ensureSolWallet).
// The two no longer depend on each other: a solana create that was started beside an eth create
// which then failed still runs to its end, and the wallet is on the record for the next read.
func (cli *PrivyClient) GetUser(privyId string) (*data.PrivyUser, *data.HttpError) {
	user, httpErr := cli.readUser(privyId)
	if httpErr != nil {
		return nil, httpErr
	}

	// With an eth wallet to create, start the solana create now so that it runs meanwhile.
	// A user who already holds an eth wallet has one create at most, and nothing to overlap.
	if user.GetUsersEthDelegatedWallet() == nil {
		cli.provisionInBackground(privyId, data.ChainTypeSolana, user)
	}

	user, httpErr = cli.ensureEthWallet(privyId, user)
	if httpErr != nil {
		return nil, httpErr
	}

	// This is where the call waits for the solana wallet. If the create started above is still
	// running, this joins it and no second one is sent. If it has finished, its wallet is
	// already on the record and nothing is sent. If it failed, it is not repeated here.
	return cli.ensureSolWallet(privyId, user), nil
}

// Gets a user for an operation on one chain. It waits for that chain's wallet, and provisions
// the other chain's in the background.
//
// This is what keeps the chains apart without giving up provisioning on read. Any read of a
// user still gets them every wallet they are owed, so an existing user picks up a solana
// wallet the first time anything touches them. But an eth signature does not wait while that
// wallet is created, and is not slowed by a create that keeps failing; the same holds the
// other way round.
//
// The chain being waited for is provisioned as it always was: eth is created if missing and
// its failure is an error, solana is created if missing and its failure is not.
func (cli *PrivyClient) userWithWalletOn(privyId string, chainType string) (*data.PrivyUser, *data.HttpError) {
	user, httpErr := cli.readUser(privyId)
	if httpErr != nil {
		return nil, httpErr
	}

	switch chainType {
	case data.ChainTypeEthereum:
		cli.provisionInBackground(privyId, data.ChainTypeSolana, user)
		return cli.ensureEthWallet(privyId, user)
	case data.ChainTypeSolana:
		cli.provisionInBackground(privyId, data.ChainTypeEthereum, user)
		return cli.ensureSolWallet(privyId, user), nil
	}

	return user, nil
}

// Names one user's wallet on one chain, for the things that are tracked per user and chain.
func provisionKey(privyId string, chainType string) string {
	return privyId + "/" + chainType
}

// Starts creating a user's wallet on a chain without waiting for it, if they are owed one.
//
// It returns at once in every case. The work is skipped when the user already has the wallet,
// when a recent create for it failed and is still being waited out, and when one is already
// being created in the background. That last check matters for load: without it every request
// for a user would start a goroutine of its own for as long as the create took.
func (cli *PrivyClient) provisionInBackground(privyId string, chainType string, user *data.PrivyUser) {
	switch chainType {
	case data.ChainTypeEthereum:
		if user.GetUsersEthDelegatedWallet() != nil {
			return
		}
	case data.ChainTypeSolana:
		if !user.NeedsSolWallet() {
			return
		}
	default:
		return
	}

	key := provisionKey(privyId, chainType)

	if !cli.createAllowed(key) {
		return
	}

	if _, running := cli.backgroundProvisions.LoadOrStore(key, struct{}{}); running {
		return
	}

	cli.background.Add(1)

	go func() {
		defer cli.background.Done()
		defer cli.backgroundProvisions.Delete(key)

		// Nobody is waiting on this goroutine, so nothing above it would catch a panic: it
		// would end the process, and with it every signature in flight. A wallet that could
		// not be provisioned is not worth that.
		defer func() {
			if r := recover(); r != nil {
				log.Errorf("background %s wallet provisioning for user %s panicked: %v", chainType, privyId, r)
			}
		}()

		switch chainType {
		case data.ChainTypeEthereum:
			if _, httpErr := cli.ensureEthWallet(privyId, user); httpErr != nil {
				log.Errorf("could not create an eth wallet for user %s in the background: %d %s", privyId, httpErr.Code, httpErr.Message.Message)
			}
		case data.ChainTypeSolana:
			cli.ensureSolWallet(privyId, user)
		}
	}()
}

// Reads a user record, from the cache or from Privy. It creates nothing.
//
// Concurrent first reads of one user are collapsed into a single GET.
func (cli *PrivyClient) readUser(privyId string) (*data.PrivyUser, *data.HttpError) {
	if user := cli.cachedUser(privyId); user != nil {
		log.Infof("Cache Hit: %s", privyId)
		return user, nil
	}

	res, _, _ := cli.userFetchGroup.Do(privyId, func() (interface{}, error) {
		// singleflight only collapses calls that overlap. One that starts just after another
		// finished finds the record that one cached.
		if user := cli.cachedUser(privyId); user != nil {
			log.Infof("Cache Hit (in-flight): %s", privyId)
			return userFetchResult{user: user}, nil
		}

		user, httpErr := cli.fetchUser(privyId)
		if httpErr != nil {
			return userFetchResult{httpErr: httpErr}, nil
		}

		cli.cacheUser(privyId, user)

		return userFetchResult{user: user}, nil
	})

	result := res.(userFetchResult)
	if result.httpErr != nil {
		return nil, result.httpErr
	}

	// Hand each collapsed caller its own *PrivyUser rather than the single shared pointer,
	// matching what a cache hit returns, so a downstream mutation can never race across the
	// goroutines that collapsed onto this flight.
	user := *result.user
	return &user, nil
}

// Fetches a user record from Privy.
func (cli *PrivyClient) fetchUser(privyId string) (*data.PrivyUser, *data.HttpError) {
	url := fmt.Sprintf("%s%s", cli.baseUrl, GET_USER_PATH.Build(privyId))

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		log.Errorf("Error creating request: %v", err)
		return nil, cli.createInternalServerError()
	}

	cli.addStandardPrivyHeaders(req)

	res, err := cli.client.Do(req)
	if err != nil {
		log.Errorf("Error making request: %v", err)
		return nil, cli.createInternalServerError()
	}

	defer res.Body.Close()

	// Check status code
	if res.StatusCode != http.StatusOK {
		return nil, handlePrivyError(res)
	}

	// Read response body
	body, err := io.ReadAll(res.Body)
	if err != nil {
		log.Errorf("Error reading response body: %v", err)
		return nil, cli.createInternalServerError()
	}

	var user data.PrivyUser
	if err := json.Unmarshal(body, &user); err != nil {
		return nil, cli.createInternalServerError()
	}

	return &user, nil
}

// The cached record for a user, as the caller's own copy, or nil when there is none.
func (cli *PrivyClient) cachedUser(privyId string) *data.PrivyUser {
	item := cli.userCache.Get(privyId)
	if item == nil {
		return nil
	}

	user := item.Value()

	return &user
}

// Writes a user record into the cache.
//
// The signing path resolves wallet addresses out of this record, so whatever is stored
// here is what the enclave believes a user's wallets to be until it expires.
func (cli *PrivyClient) cacheUser(privyId string, user *data.PrivyUser) {
	cli.userCache.Set(privyId, *user, ttlcache.DefaultTTL)
}

// Folds a set of linked accounts into a user's cached record and returns the result.
//
// The merge starts from the record that is in the cache now, not from the one the caller read
// earlier. The two differ whenever something else changed the record in between -- the other
// chain's wallet being created, or an address resolved at Privy -- and writing back the caller's
// older copy would silently undo that. `base` is only used when the cache holds nothing.
func (cli *PrivyClient) mergeIntoCachedUser(privyId string, base *data.PrivyUser, accounts []*data.LinkedAccount) *data.PrivyUser {
	cli.cacheMu.Lock()
	defer cli.cacheMu.Unlock()

	current := base
	if cached := cli.cachedUser(privyId); cached != nil {
		current = cached
	}

	// mergedUser copies the account slice before changing it, so a record handed out earlier
	// is never altered underneath whoever holds it.
	updated := mergedUser(current, accounts)
	cli.cacheUser(privyId, updated)

	return updated
}

// Makes sure a user has a delegated eth wallet, creating one if they do not.
//
// Concurrent callers for one user share a single create. Without that, two callers that both
// read a wallet-less user would both POST, and the user would end up with two wallets.
//
// A caller that waits here always gets an attempt: the pause that follows a failed create only
// holds back the background path (see provisionInBackground). An eth request that needs the
// wallet now is not told to come back later.
func (cli *PrivyClient) ensureEthWallet(privyId string, user *data.PrivyUser) (*data.PrivyUser, *data.HttpError) {
	if user.GetUsersEthDelegatedWallet() != nil {
		return user, nil
	}

	res, _, _ := cli.walletProvisionGroup.Do(provisionKey(privyId, data.ChainTypeEthereum), func() (interface{}, error) {
		created, httpErr := cli.createEthWalletIfMissing(privyId, user)
		return userFetchResult{user: created, httpErr: httpErr}, nil
	})

	result := res.(userFetchResult)
	if result.httpErr != nil {
		return nil, result.httpErr
	}

	withWallet := *result.user
	return &withWallet, nil
}

// Runs inside the provisioning critical section for one user's eth wallet.
func (cli *PrivyClient) createEthWalletIfMissing(privyId string, user *data.PrivyUser) (*data.PrivyUser, *data.HttpError) {
	// A create that finished a moment ago is in the cache, not in the record this caller read
	// before it. Checking again here is what stops a caller that just missed that flight from
	// starting a second create.
	if cached := cli.cachedUser(privyId); cached != nil {
		user = cached
	}

	if user.GetUsersEthDelegatedWallet() != nil {
		log.Infof("User %s has a linked address", privyId)
		return user, nil
	}

	log.Infof("User %s doesnt have a linked address, creating one for them", privyId)

	key := provisionKey(privyId, data.ChainTypeEthereum)

	accounts, httpErr := cli.postCreateEmbeddedWallet(privyId, data.NewCreateEthWalletRequest(cli.teeConfig.Privy.DelegatedActionsKeyId))
	if httpErr != nil {
		cli.deferCreate(key)
		return nil, httpErr
	}

	// Keep every account the response carries, not just the first delegated eth wallet: a
	// user may hold several wallets and callers select between them by address, so
	// dropping the rest here would make them unsignable.
	updated := cli.mergeIntoCachedUser(privyId, user, accounts)

	// Assert delegation actually took rather than trusting the Privy default. A wallet
	// created without our signer attached would serve user-initiated signing and fail
	// every Axal-initiated one, silently, at a time nobody is watching.
	if updated.GetUsersEthDelegatedWallet() == nil {
		log.Errorf("created wallet for user %s did not come back delegated", privyId)
		cli.deferCreate(key)
		return nil, cli.createInternalServerError()
	}

	cli.createRetryAt.Delete(key)

	return updated, nil
}

// Makes sure a user has a delegated solana wallet, creating one if they hold no solana wallet
// at all. It never fails: a user it could not provision comes back as they were.
//
// Nothing here is an error because of who calls it. The user read behind GET /api/v1/user
// provisions both chains, and a solana create that fails must not cost the caller the eth
// wallet that read also returns. A user who comes out of here without a solana wallet can
// still be read and can still sign on eth; the solana routes refuse them with their own error.
//
// A failed create is not tried again for walletCreateRetryInterval. Without that pause every
// read of the user would repeat a create that is failing, for as long as it kept failing.
func (cli *PrivyClient) ensureSolWallet(privyId string, user *data.PrivyUser) *data.PrivyUser {
	// The create endpoint only provisions the embedded wallet a user does not yet have, and
	// answers 200 without creating anything for a chain type they already hold. So for a user
	// whose solana wallet was made without our signer there is nothing to ask for: attaching
	// a signer to an existing wallet takes its owner's authorization, which only the user's
	// own client can supply. NeedsSolWallet is false for them, and they are left alone.
	key := provisionKey(privyId, data.ChainTypeSolana)

	if !user.NeedsSolWallet() || !cli.createAllowed(key) {
		return user
	}

	res, _, _ := cli.walletProvisionGroup.Do(key, func() (interface{}, error) {
		return cli.createSolWalletIfMissing(privyId, user), nil
	})

	withWallet := *res.(*data.PrivyUser)
	return &withWallet
}

// Runs inside the provisioning critical section for one user's solana wallet.
func (cli *PrivyClient) createSolWalletIfMissing(privyId string, user *data.PrivyUser) *data.PrivyUser {
	// As for the eth wallet: prefer the cached record, which holds a create that finished just
	// before this one started.
	if cached := cli.cachedUser(privyId); cached != nil {
		user = cached
	}

	key := provisionKey(privyId, data.ChainTypeSolana)

	if !user.NeedsSolWallet() || !cli.createAllowed(key) {
		return user
	}

	log.Infof("User %s doesnt have a solana wallet, creating one for them", privyId)

	// A separate create from the eth one: sent together, a rejection of the solana wallet would
	// reject the eth wallet with it.
	accounts, httpErr := cli.postCreateEmbeddedWallet(privyId, data.NewCreateSolWalletRequest(cli.teeConfig.Privy.DelegatedActionsKeyId))
	if httpErr != nil {
		log.Errorf("could not create a solana wallet for user %s, continuing without one: %d %s", privyId, httpErr.Code, httpErr.Message.Message)
		cli.deferCreate(key)
		return user
	}

	// Only the solana wallets are taken. The response is the whole user, and the rest of it
	// is already on the record or is not this create's to add.
	updated := cli.mergeIntoCachedUser(privyId, user, solWalletAccounts(accounts))

	// Asserted for the same reason as the eth wallet, and logged rather than returned for the
	// reason given on ensureSolWallet.
	if updated.GetUsersSolDelegatedWallet() == nil {
		log.Errorf("created solana wallet for user %s did not come back delegated", privyId)
	}

	// A 200 that carried no solana wallet at all leaves the user still owed one. Pause as for
	// a failure, so that answer is not asked for again on every read.
	if updated.NeedsSolWallet() {
		cli.deferCreate(key)
	} else {
		cli.createRetryAt.Delete(key)
	}

	return updated
}

// Reports whether a wallet create may be attempted now for one user and chain, which it may
// not while a recent failure for them is still being waited out.
func (cli *PrivyClient) createAllowed(key string) bool {
	retryAt, waiting := cli.createRetryAt.Load(key)
	if !waiting {
		return true
	}

	if time.Now().Before(retryAt.(time.Time)) {
		return false
	}

	cli.createRetryAt.Delete(key)

	return true
}

// Puts off the next wallet create for one user and chain, after one that did not produce a
// usable wallet.
func (cli *PrivyClient) deferCreate(key string) {
	cli.createRetryAt.Store(key, time.Now().Add(walletCreateRetryInterval))
}

// The solana wallets among a set of linked accounts.
func solWalletAccounts(accounts []*data.LinkedAccount) []*data.LinkedAccount {
	wallets := make([]*data.LinkedAccount, 0, 1)
	for _, acc := range accounts {
		if acc != nil && acc.Type == "wallet" && acc.ChainType == data.ChainTypeSolana {
			wallets = append(wallets, acc)
		}
	}

	return wallets
}

// Asks Privy to provision an embedded wallet on the user's own wallets collection, and
// returns the linked accounts the response carries.
//
// This endpoint provisions the wallet a user does not yet have for a chain type — the one at
// HD index 0. It cannot add a second wallet on a chain; purpose-built wallets are created
// with postCreateWallet instead.
func (cli *PrivyClient) postCreateEmbeddedWallet(userId string, walletCreateReq *data.CreateWalletRequest) ([]*data.LinkedAccount, *data.HttpError) {
	url := fmt.Sprintf("%s%s", cli.baseUrl, CREATE_WALLET_PATH.Build(userId))

	requestBody, err := json.Marshal(walletCreateReq)

	if err != nil {
		log.Errorf("failed to marshal wallet create request: %v", err)
		return nil, &data.HttpError{
			Code: 500,
			Message: data.Message{
				Message: "Internal Server Error",
			},
		}
	}

	req, err := http.NewRequest("POST", url, bytes.NewBuffer(requestBody))

	if err != nil {
		log.Errorf("failed to create request: %v", err)
		return nil, &data.HttpError{
			Code: 500,
			Message: data.Message{
				Message: "Internal Server Error",
			},
		}
	}

	cli.addStandardPrivyHeaders(req)

	res, err := cli.client.Do(req)

	if err != nil {
		log.Errorf("error sending the client request: %v", err)
		return nil, &data.HttpError{
			Code: 500,
			Message: data.Message{
				Message: "Internal Server Error",
			},
		}
	}

	defer res.Body.Close()

	// Check status code
	if res.StatusCode != http.StatusOK {
		httpErr := handlePrivyError(res)
		return nil, httpErr
	}

	// Read response body
	body, err := io.ReadAll(res.Body)
	if err != nil {
		log.Errorf("Error reading response body: %v", err)
		return nil, &data.HttpError{
			Code: 500,
			Message: data.Message{
				Message: "Internal Server Error",
			},
		}
	}

	var createWalletResp data.CreateWalletResponse
	if err := json.Unmarshal(body, &createWalletResp); err != nil {
		log.Errorf("unable to marshall response data:%v", string(body))
		return nil, &data.HttpError{
			Code: 500,
			Message: data.Message{
				Message: "Internal Server Error",
			},
		}
	}

	return createWalletResp.LinkedAccounts, nil
}

// Folds the linked accounts from a create-wallet response into the user.
//
// Privy may echo the user's full account set rather than only the wallet just created, so
// a plain append would duplicate what we already hold. The merge has to be safe to repeat.
//
// A wallet Privy holds carries an id. It is matched on that id: one already on the user is
// refreshed in place, and a new one is added.
//
// Every other account has no id: an email, a wallet linked from outside, a social login. Those
// are matched on what they are -- type, chain and address -- and added only as far as the user
// is short of them. An echoed account is therefore left alone, and one that is new is still
// added. Counting, and not just checking for presence, is what keeps two accounts that look
// alike here from being taken for one: several account types carry nothing this record
// decodes to tell them apart.
func mergeLinkedAccounts(user *data.PrivyUser, accounts []*data.LinkedAccount) {
	positions := make(map[string]int, len(user.LinkedAccounts))
	held := make(map[accountKind]int)

	for i, acc := range user.LinkedAccounts {
		if acc.WalletID != "" {
			positions[acc.WalletID] = i
		} else {
			held[kindOf(&acc)]++
		}
	}

	for _, acc := range accounts {
		if acc == nil {
			continue
		}

		if acc.WalletID == "" {
			// One the user already holds accounts for one in the response.
			if kind := kindOf(acc); held[kind] > 0 {
				held[kind]--
				continue
			}

			user.LinkedAccounts = append(user.LinkedAccounts, *acc)
			continue
		}

		if i, seen := positions[acc.WalletID]; seen {
			user.LinkedAccounts[i] = *acc
			continue
		}

		user.LinkedAccounts = append(user.LinkedAccounts, *acc)
		positions[acc.WalletID] = len(user.LinkedAccounts) - 1
	}
}

// What a linked account with no id is told apart by.
type accountKind struct {
	accountType string
	chainType   string
	address     string
}

func kindOf(acc *data.LinkedAccount) accountKind {
	return accountKind{accountType: acc.Type, chainType: acc.ChainType, address: acc.Address}
}

// Drops a user's cached record, forcing the next read to come from Privy.
func (cli *PrivyClient) InvalidateUser(privyId string) {
	cli.userCache.Delete(privyId)
}

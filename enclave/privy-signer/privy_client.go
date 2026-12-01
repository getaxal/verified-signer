package privysigner

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/getaxal/verified-signer/enclave"
	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	"github.com/jellydator/ttlcache/v3"
	"golang.org/x/sync/singleflight"

	"github.com/getaxal/verified-signer/common/network"

	log "github.com/sirupsen/logrus"
)

var PrivyCli *PrivyClient

const (
	// How long a user record is served without asking Privy again. The signing path
	// resolves wallets out of this record, and the create path writes the record back when
	// it changes, so this is bounded by how stale the rest of the record may safely get --
	// linked emails, accepted terms, MFA -- rather than by the wallet set.
	userCacheTTL = 2 * time.Hour

	// How long to leave a user alone after a wallet create failed for them, before it is tried
	// again. It is kept apart from the user record's lifetime on purpose: the record is shared
	// by both chains, and a failure on one is not allowed to shorten it for the other.
	walletCreateRetryInterval = time.Minute

	cacheCapacity = 1000
)

type PrivyClient struct {
	Environment   string
	baseUrl       string
	client        *http.Client
	teeConfig     *enclave.TEEConfig
	authorization string
	userCache     *ttlcache.Cache[string, data.PrivyUser]
	// cacheMu makes a read-merge-write of one cached record a single step. Wallets on different
	// chains are provisioned independently, so without it two merges into the same record could
	// each start from the old one and the later write would drop the earlier wallet.
	cacheMu sync.Mutex
	// userFetchGroup collapses concurrent first-time reads of one user into a single GET.
	userFetchGroup singleflight.Group
	// walletProvisionGroup collapses concurrent creates of one user's first wallet on one chain,
	// keyed by user and chain. Two callers that both see a wallet-less user must not become two
	// wallets. Keying by chain as well is what keeps one chain from queueing behind the other.
	walletProvisionGroup singleflight.Group
	// walletCreateGroup does the same for purpose-built wallets, keyed by external id.
	// Two concurrent requests for the same user and purpose must not become two wallets.
	walletCreateGroup singleflight.Group
	// createRetryAt holds, per user and chain, the time before which a failed wallet create is
	// not tried again (provisionKey -> time.Time).
	createRetryAt sync.Map
	// backgroundProvisions marks the wallets being created in the background right now, per
	// user and chain, so that a burst of requests for one user starts one goroutine and not one
	// each.
	backgroundProvisions sync.Map
	// background counts the provisioning goroutines still running. Nothing in the enclave
	// waits on it; it is there so tests can.
	background sync.WaitGroup
}

// Inits a new Privy Client with a custom Transport Layer service that routes https through the privyAPIVsockPort. It initates it to privysigner.PrivyCli.
func InitNewPrivyClient(configPath string, cfg *enclave.TEEConfig) error {
	// Setup Privy Config for privy api details
	log.Infof("Setting up privy cfg in %s env", cfg.GetEnv())

	// Setup a new Http client for Privy API calls
	privyClient := network.InitHttpsClientWithTLSVsockTransport(cfg.Ports.PrivyAPIVsockPort, "api.privy.io")

	username := cfg.Privy.AppID
	password := cfg.Privy.AppSecret

	authorization := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	cache := ttlcache.New(
		ttlcache.WithTTL[string, data.PrivyUser](userCacheTTL),
		ttlcache.WithCapacity[string, data.PrivyUser](cacheCapacity),
		// ttlcache extends an item's life on every read unless told not to. Left on, a user
		// who keeps signing would never have their record re-read from Privy and the TTL
		// above would quietly mean forever, which is exactly the case where staleness costs
		// the most.
		ttlcache.WithDisableTouchOnHit[string, data.PrivyUser](),
	)

	PrivyCli = &PrivyClient{
		Environment:   cfg.GetEnv(),
		baseUrl:       "https://api.privy.io",
		client:        privyClient,
		teeConfig:     cfg,
		authorization: authorization,
		userCache:     cache,
	}

	return nil
}

// Adds the standard API headers for most Privy API calls
func (cli *PrivyClient) addStandardPrivyHeaders(req *http.Request) {
	req.Header.Add("privy-app-id", cli.teeConfig.Privy.AppID)
	req.Header.Add("Content-Type", "application/json")
	req.Header.Add("Authorization", "Basic "+cli.authorization)
}

// Simple function to get just the error message from the privy error message
func getSimplePrivyErrorMessage(responseBody []byte) string {
	var errorResp struct {
		Error string `json:"error"`
	}

	log.Infof("err: %s", string(responseBody))

	err := json.Unmarshal(responseBody, &errorResp)
	if err != nil {
		return "Unable to parse Privy Error"
	}

	return errorResp.Error // Return raw response if parsing fails
}

// A simple way to handle privy errors
func handlePrivyError(res *http.Response) *data.HttpError {
	body, err := io.ReadAll(res.Body)

	if err != nil {
		log.Errorf("Error reading body: %v", err)
		return &data.HttpError{
			Code: 500,
			Message: data.Message{
				Message: "Internal Server Error",
			},
		}
	}

	errorMessage := getSimplePrivyErrorMessage(body)

	return &data.HttpError{
		Code: res.StatusCode,
		Message: data.Message{
			Message: errorMessage,
		},
	}
}

// Helper function to create internal server error
func (cli *PrivyClient) createInternalServerError() *data.HttpError {
	return &data.HttpError{
		Code: 500,
		Message: data.Message{
			Message: "Internal Server Error",
		},
	}
}

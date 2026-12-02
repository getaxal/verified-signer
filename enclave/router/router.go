package router

import (
	"net/http"

	"github.com/getaxal/verified-signer/common/vsock"
	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
	"github.com/getaxal/verified-signer/enclave/privy-signer/signing"
	"github.com/getaxal/verified-signer/enclave/privy-signer/users"
	"github.com/gin-gonic/gin"
	log "github.com/sirupsen/logrus"
)

// Authenticator establishes which user a request on a user route comes from.
type Authenticator interface {
	// Verifies a user's access token and returns the id of the user it was issued to.
	User(token string) (string, *data.HttpError)
}

// API is what the routes are served from. The router holds the services as interfaces and
// knows nothing of how either is built.
type API struct {
	Auth    Authenticator
	Users   users.Service
	Signing signing.Service
}

func InitRouter(routerVsockPort uint32, api *API) {
	// Initialize Gin router
	r := gin.Default()

	// Init routes
	initRoutes(r, api)

	// Create vsock listener
	listener, err := vsock.Listen(routerVsockPort, &vsock.Config{})
	if err != nil {
		log.Panicf("Error creating vsock listener with error: %v", err)
	}

	defer listener.Close()

	log.Infof("TEE server listening on vsock port:%d", routerVsockPort)

	// Serve HTTP over vsock
	if err := http.Serve(listener, r); err != nil {
		log.Panicf("Error with starting http server with error: %v", err)
	}
}

// Initiate the API routes here
func initRoutes(r *gin.Engine, api *API) {
	v1 := r.Group("/api/v1")
	{
		// User routes for user initiated signing
		userGroup := v1.Group("/user")
		{
			userGroup.GET("", api.GetUserHandler)
			userGroup.POST("/wallet", api.CreateUserWalletHandler)

			signerGroup := userGroup.Group("/signer")
			{
				ethGroup := signerGroup.Group("/eth")
				{
					ethGroup.POST("/secp256k1Sign", api.UserEthSecp256k1SignTxHandler)
				}

				solGroup := signerGroup.Group("/solana")
				{
					solGroup.POST("/signTransaction", api.UserSolSignTransactionHandler)
				}
			}

		}

		// Axal routes for axal initiated signing
		axalGroup := v1.Group("/axal")
		{
			axalSignerGroup := axalGroup.Group("/signer")
			{
				axalEthGroup := axalSignerGroup.Group("/eth")
				{
					axalEthGroup.POST("/secp256k1Sign", api.AxalEthSecp256k1SignTxHandler)
					axalEthGroup.POST("/personalSign", api.AxalEthPersonalSignHandler)
				}

				axalSolGroup := axalSignerGroup.Group("/solana")
				{
					axalSolGroup.POST("/signTransaction", api.AxalSolSignTransactionHandler)
				}
			}
		}

		//APIs for getting TEE attestation
		attestationGroup := v1.Group("/attest")
		{
			attestationGroup.GET("/bytes/:nonce", GetAttestationBytesHandler)
			attestationGroup.GET("/doc/:nonce", GetAttestationDocHandler)
		}

		healthGroup := v1.Group("/health")
		{
			healthGroup.GET("/ping", PingCheckHandler)
		}
	}
}

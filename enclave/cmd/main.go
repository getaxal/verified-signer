package main

import (
	"flag"

	"github.com/getaxal/verified-signer/enclave/privy-signer/auth"
	"github.com/getaxal/verified-signer/enclave/privy-signer/privy"
	"github.com/getaxal/verified-signer/enclave/privy-signer/signing"
	"github.com/getaxal/verified-signer/enclave/privy-signer/users"

	"github.com/getaxal/verified-signer/enclave/router"

	"github.com/getaxal/verified-signer/enclave"

	log "github.com/sirupsen/logrus"
)

var TeeCfg *enclave.TEEConfig

func main() {
	log.Info("Initiating enclave for Axal Verified Signer")

	// Define command line flag for config path
	configPath := flag.String("config", "config.yaml", "Path to configuration file")
	flag.Parse()

	// Setup network port management config
	teeCfg, err := enclave.LoadTEEConfig(*configPath)

	if err != nil {
		log.Fatalf("Could not fetch TEE config due to err: %v", err)
	}

	TeeCfg = teeCfg

	// The services are built here and handed to each other as interfaces. The Privy service
	// makes every call to Privy. The user service reads and creates through it. The signing
	// service asks the user service which wallet to sign with and signs through the Privy
	// service. The router serves the user and signing services.
	privyService := privy.NewService(teeCfg)
	verifier := auth.NewVerifier(teeCfg)

	userService := users.NewService(privyService, teeCfg.Privy.DelegatedActionsKeyId)
	signingService := signing.NewService(verifier, userService, privyService)

	router.InitRouter(TeeCfg.Ports.RouterVsockPort, &router.API{
		Auth:    verifier,
		Users:   userService,
		Signing: signingService,
	})
}

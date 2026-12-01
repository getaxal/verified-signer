# Enclave architecture

The enclave is the part of the verified signer that holds signing authority. It runs inside an
AWS Nitro Enclave, takes signing requests on one vsock port, decides whether the caller may
sign with the wallet they named, and asks Privy to produce the signature.

It has no network interface and no persistent storage. Everything it reaches, it reaches through
the host process on the parent EC2 instance.

This page describes the enclave as the code is today. Related pages:

- [API.md](API.md): the HTTP contract, route by route.
- [PRIVY_ENDPOINTS.md](PRIVY_ENDPOINTS.md): every call the enclave makes to Privy.
- [Host architecture](../../host/docs/ARCHITECTURE.md): the proxy on the other side of the vsock.

## Terms

| Term | Meaning here |
|---|---|
| vsock | The socket family a Nitro Enclave uses to talk to its parent instance. An address is a context id (CID) and a port. The parent is CID 3. This enclave is launched as CID 5. |
| Delegated wallet | A Privy wallet that a user owns and that has Axal's key quorum attached as an additional signer. Only delegated wallets can be signed with here. |
| Key quorum | Privy's name for a set of authorization keys or users that can authorize actions on a wallet. The enclave holds the private authorization key for Axal's quorum. |
| EIF | Enclave image file: the Docker image converted into the form a Nitro Enclave boots. |
| PCR | A measurement of the enclave image, reported in an attestation document. |
| NSM | The Nitro Secure Module, the device inside the enclave that produces attestation documents. |

## System context

![The enclave inside the parent EC2 instance, with the host's HTTP proxy in front of it, the host's byte forwarders behind it, and Privy, Secrets Manager and instance metadata beyond](diagrams/system-context.png)

Green arrows are vsock hops between the enclave and the host. Blue arrows are network hops.

The diagrams on this page are generated from the `.dot` files in [diagrams/](diagrams/). After editing one,
run `diagrams/render.sh` to rebuild its PNG. It needs Graphviz.

There are four channels between the enclave and the host:

| Channel | Enclave side | Host side | On the wire | Readable by |
|---|---|---|---|---|
| Inbound API | Listens on `router_vsock_port` | HTTP server on TCP 8080, forwards each request to CID 5 port 50003 | Plain HTTP | The host |
| Privy | Dials CID 3 on `privy_api_vsock_port` | Forwards bytes from vsock 50002 to `api.privy.io:443` | TLS, ended inside the enclave | The enclave and Privy |
| Secrets Manager | Dials CID 3 on `aws_secret_manager_vsock_port` | Forwards bytes from vsock 50001 to `secretsmanager.us-east-2.amazonaws.com:443` | TLS, ended inside the enclave | The enclave and AWS |
| Instance metadata | Dials CID 3 on `ec2_creds_vsock_port` | Forwards bytes from vsock 50004 to `169.254.169.254:80` | Plain HTTP | The host |

The host's port numbers are written into [host/cmd/main.go](../../host/cmd/main.go). The enclave
reads its own from `config.yaml`. The two must agree.

On the two TLS channels the enclave verifies the server's certificate for the hostname it
expects, so the host can delay or drop that traffic but cannot read it or stand in for the
server.

## What the enclave checks before it signs

Before a signature is requested from Privy, the enclave establishes three things:

1. **Who is asking.** A Privy JWT on the user routes, an HMAC on the Axal routes.
2. **That the wallet is that user's.** The request names a wallet by address. The address must
   resolve to a wallet Privy lists under the user.
3. **That Axal may sign with it.** Axal's key quorum must be among the wallet's signers, on the
   chain the route is for.

It does not look at what is being signed. A hash is opaque. A Solana transaction is checked for
base64 and size, and is not parsed. A personal message is checked for encoding and size. Whether
a given transaction is one the user would want is decided by whoever holds the credential: the
user for a JWT, the Axal backend for the HMAC key.

Earlier diagrams of this system, and the READMEs, show a transaction verifier inside the enclave
that checks each request against user-defined rules before it reaches the signer. That package,
`enclave/verifier`, was removed in commit `198ecb7` and is not on `main`. Nothing in the enclave
plays that role today.

## Startup

[cmd/main.go](../cmd/main.go) runs these steps in order. A failure in any of them stops the
process.

1. Parse `-config`. The default is `config.yaml`; the image passes `/config.yaml`.
2. `LoadTEEConfig` reads the environment and the vsock ports from the file. It fails if the
   environment is empty or if the Secrets Manager, Privy or router port is zero.
3. Fetch AWS credentials. In `prod`, `staging` and `dev` these are the instance role's
   temporary credentials, read from instance metadata (IMDSv2) through the host. In `local` they
   come from `config.yaml`.
4. Read the secret `<environment>/axal` from Secrets Manager. In `local` the HMAC key comes from
   `config.yaml` instead.
5. Refuse to start if the HMAC key is empty. An empty key would make every HMAC forgeable.
6. Read the secret `<environment>/privy` (`dev/privy` when the environment is `local`) and
   require its app id, app secret, authorization key and JWT verification key.
7. `InitNewPrivyClient` builds the HTTPS client for Privy and the user cache.
8. `router.InitRouter` listens on the router vsock port and serves.

Two consequences:

- **The host must be running first.** Steps 3, 4 and 6 go through the host's forwarders.
- **Secrets are read once.** Rotating one takes an enclave restart.

The Secrets Manager client in [common/aws/secret_manager](../../common/aws/secret_manager/secret_manager.go)
signs its own requests (AWS Signature Version 4) and uses no AWS SDK.

## Configuration and secrets

`config.yaml` is not in the repository (`*.yaml` is ignored). The Dockerfile copies
`enclave/config.yaml` into the image, so its contents are part of what the image measurements
cover.

| Key | Meaning |
|---|---|
| `environment` | `prod`, `staging`, `dev` or `local`. Selects the secret names and whether JWT expiry is enforced. |
| `ports.aws_secret_manager_vsock_port` | vsock port the host forwards to Secrets Manager. |
| `ports.privy_api_vsock_port` | vsock port the host forwards to Privy. |
| `ports.router_vsock_port` | vsock port the enclave serves its API on. |
| `ports.ec2_creds_vsock_port` | vsock port the host forwards to instance metadata. Not checked for zero at startup. |
| `region` | Defaults to `us-east-2`. Nothing reads it after that: the Secrets Manager endpoint is `us-east-2` on both sides when instance-role credentials are used. |
| `axal.axal_request_secret_key` | `local` only. The HMAC key. |
| `aws_credentials.*` | `local` only. `access_key`, `access_secret`, `session_token`, `region`. |

Secrets held in AWS Secrets Manager, as JSON:

| Secret | Field | Used for |
|---|---|---|
| `<env>/axal` | `axal_request_secret_key` | The HMAC key for the `/axal` routes. |
| `<env>/privy` | `app_id`, `app_secret` | Basic auth on every Privy call. `app_id` is also the audience a user JWT must carry. |
| | `jwt_verification_key` | The PEM public key user JWTs are verified against. |
| | `delegated_actions_key` | The private authorization key, in Privy's `wallet-auth:` form, that signs RPC requests. |
| | `key_id` | The id of Axal's key quorum. Attached to wallets as their additional signer and looked for on a wallet before signing. Not checked at startup. |

## Routes

All routes are registered in [router/router.go](../router/router.go) under `/api/v1`.

| Route | Auth | What it does |
|---|---|---|
| `GET /health/ping` | None | Liveness check. |
| `GET /attest/bytes/:nonce` | None | The raw attestation document, hex encoded. |
| `GET /attest/doc/:nonce` | None | The attestation document, verified and parsed by the enclave. |
| `GET /user` | JWT | Returns the user. Provisions their first Ethereum and Solana wallets. |
| `POST /user/wallet` | JWT | Provisions an additional Ethereum wallet for a named purpose. |
| `POST /user/signer/eth/secp256k1Sign` | JWT | Signs a hash. |
| `POST /user/signer/solana/signTransaction` | JWT | Signs a Solana transaction. |
| `POST /axal/signer/eth/secp256k1Sign` | HMAC | Signs a hash. |
| `POST /axal/signer/eth/personalSign` | HMAC | Signs an EIP-191 personal message. |
| `POST /axal/signer/solana/signTransaction` | HMAC | Signs a Solana transaction. |

Request and response bodies are in [API.md](API.md).

## Life of a signing request

![A signing request passing from the caller through the host to the enclave, the enclave's calls to Privy, and the signature returning the same way](diagrams/signing-request.png)

Solid arrows are requests and dashed arrows are replies. The first two calls to Privy are made only
when the cache cannot answer.

Step by step, for every signing route:

1. The handler rejects a request with no `auth` header: `401`.
2. It binds the JSON body and validates its shape: `400`. This runs before the credential is
   verified.
3. The credential is verified. A JWT yields the user's Privy id from its `sub` claim. An HMAC
   covers the user id the body names.
4. The user is read, from the cache or from Privy. If they have no wallet on the route's chain,
   one is created and the request waits for it. If they have none on the other chain, one is
   created in the background and the request does not wait.
5. `wallet_address` is resolved to one of that user's delegated wallets on the chain the route
   is for. The chain comes from the route, never from the request.
6. The RPC body is built, signed with the authorization key and posted to Privy.
7. Privy's answer is returned. A Privy error is passed through with Privy's status and message.

`GET /user` and `POST /user/wallet` verify the JWT first and validate the body second.

## Authentication

### User routes: Privy JWT

The `auth` header carries the raw token, with no `Bearer` prefix. It is verified inside the
enclave by [auth/jwt.go](../privy-signer/auth/jwt.go). No call to Privy is made.

| Check | Rule |
|---|---|
| Algorithm | `ES256`. Anything else is rejected. |
| Signature | Against `jwt_verification_key`. |
| `aud` | Must equal the Privy app id. |
| `iss` | Must be `privy.io`. |
| `sub` | Must start with `did:privy:`. It becomes the user id for the request. |
| `exp` | Enforced in `prod` and `staging` only. In `dev` and `local` an expired token is accepted. |

### Axal routes: HMAC

The `auth` header carries `hex(HMAC_SHA256(key, preimage))`, checked by
[auth/hmac.go](../privy-signer/auth/hmac.go) with a constant-time comparison. An empty key or an
empty signature never verifies.

| Route | Preimage |
|---|---|
| eth `secp256k1Sign` | `hash:privyId:lower(walletAddress)` |
| eth `personalSign` | `method:purpose:encoding:lower(walletAddress):hex(sha256(message)):privyId` |
| Solana `signTransaction` | `transaction:privyId:walletAddress`, with the address as sent |

Each preimage covers what is signed, the user and the wallet, so none of the three can be
changed under a valid HMAC. The preimage carries no timestamp or nonce. A captured request can
therefore be sent again, and yields a signature over the same payload.

## Wallets

The enclave holds no wallet keys. Privy holds them, and signs when a request arrives with a
valid authorization signature from a key quorum attached to the wallet.

**What a user's wallets are.** They come from the `linked_accounts` of the Privy user record. A
wallet is signable when its entry has `delegated: true` and the route's `chain_type`.

**Provisioning.** Every route that reads a user creates the first wallets they are missing, on
both chains. What differs is which create the request waits for:

| Route | Ethereum | Solana |
|---|---|---|
| `GET /user` | Waits | Waits |
| `POST /user/wallet` | Waits | In the background |
| Ethereum signing | Waits | In the background |
| Solana signing | In the background | Waits |

A route waits only for the chain it needs. The other chain's wallet is created in a background
goroutine, so a signature on one chain never waits while a wallet is created on the other and is
never slowed by a create that keeps failing there. `GET /user` waits for both, because its
response is where a caller learns the addresses. For a user who is owed both, it sends the two
creates at the same time, so the call takes as long as the slower create and not the two
together.

| Wallet | Created when | If the create fails while a request waits | If it fails in the background |
|---|---|---|---|
| First Ethereum wallet | The user has no delegated Ethereum wallet | The request fails | Logged, and not tried in the background again for 1 minute |
| Solana wallet | The user has no delegated Solana wallet and no embedded Solana wallet at all | The request carries on without it, and the create is not tried again for 1 minute | Logged, and not tried again for 1 minute |

`GET /user` returns the Ethereum wallets in the same response, which is why a failed Solana
create is not allowed to fail it. A request that is waiting for an Ethereum wallet always gets
an attempt, whatever happened in the background.

Neither create depends on the other. When `GET /user` fails because the Ethereum create failed,
it answers at once, and the Solana create it started alongside still runs to its end. That
wallet is on the record for the next read.

**Purpose wallets.** `POST /user/wallet` creates an additional Ethereum wallet named by purpose.
The purpose maps to the Privy external id `<DID subject>-<purpose>`. Four guards keep a repeated
or concurrent request from creating a second wallet. They are described in
[API.md](API.md#repeat-calls-are-safe).

**Resolving an address.** [privy_signing_manager.go](../privy-signer/privy_signing_manager.go)
looks for the address on the user's cached record first. If it is not there as a delegated
wallet on the route's chain, the enclave asks Privy for this user's wallets at that address and
accepts the result only when all of these hold:

1. Privy returned it under this user's id.
2. The returned address matches the one asked for.
3. Axal's key quorum is among its additional signers, and it is on the route's chain.
4. If it carries an external id, that id is one this enclave would assign to this user.

There is no default wallet and no fallback. An address that fails is refused with `400`.

**Comparing addresses.** Ethereum addresses are compared without regard to case. Solana
addresses are base58, where case is part of the value, and are compared exactly.

### The user cache

One in-memory cache, in [privy_client.go](../privy-signer/privy_client.go), holds user records
and through them the wallets.

| Property | Value |
|---|---|
| Lifetime of a record | 2 hours |
| Capacity | 1000 users |
| Reads extend the lifetime | No |
| Written by | A user read, a wallet create, and an address resolved at Privy |

A failed Solana create does not shorten a record's lifetime. Its retry is timed separately, so
the record Ethereum signing relies on is not read from Privy again because of it.

Delegation state is cached with everything else. Revoking a wallet's delegation can take up to
2 hours to show here, but Privy checks the signer on every RPC call, so a revoked wallet is
refused there.

## Signing at Privy

Every signature is one `POST /v1/wallets/{wallet_id}/rpc` to Privy. The request carries a
`privy-authorization-signature` header, built by
[authorization_signature](../privy-signer/authorization_signature/authorization_signature.go):

1. Wrap the request as `{version: 1, method: "POST", url, body, headers: {"privy-app-id": …}}`.
2. Canonicalize that JSON (RFC 8785).
3. Hash with SHA-256 and sign with ECDSA P-256, using the authorization key.
4. Base64 the DER signature.

Key parsing and hashing run in locked memory buffers that are destroyed after each signature.
The key string itself stays in the process's configuration for its lifetime.

## Attestation

[attestation/attestation.go](../attestation/attestation.go) asks the NSM for an attestation
document. The caller's nonce, a 64-bit unsigned integer, is written into the document as 8
little-endian bytes. No public key and no user data are bound in.

- `/attest/bytes/:nonce` returns the document as signed by AWS. A verifier should use this
  route, and check the signature chain and the PCRs itself.
- `/attest/doc/:nonce` returns the document after the enclave has verified and parsed it. The
  response travels through the host, so it is a convenience and not a proof.

An enclave started in debug mode reports PCRs of all zeros.

## Code map

Paths are relative to `enclave/`.

| Path | Responsibility |
|---|---|
| `cmd/main.go` | Entry point: load configuration, build the Privy client, serve. |
| `config.go` | Configuration file and secrets loading. |
| `router/` | Routes and handlers. Handlers check the header and body shape, then call the Privy client. |
| `privy-signer/privy_client.go` | The Privy client: HTTP client, cache, shared error handling. |
| `privy-signer/privy_user_manager.go` | Reading a user, provisioning first wallets, cache writes. |
| `privy-signer/privy_wallet_manager.go` | Purpose wallets, wallet lookups, the signer check. |
| `privy-signer/privy_signing_manager.go` | Resolving an address to a wallet, and the RPC call. |
| `privy-signer/privy_eth_signing.go`, `privy_sol_signing.go` | Entry points for each signing route. |
| `privy-signer/privy_auth_manager.go` | Ties JWT and HMAC checks to request types. |
| `privy-signer/privy_api_paths.go` | Privy path templates. |
| `privy-signer/auth/` | JWT verification and HMAC. |
| `privy-signer/authorization_signature/` | Privy authorization signatures. |
| `privy-signer/data/` | Request and response types, validation, HMAC preimages, the user and wallet model. |
| `attestation/` | NSM attestation. |
| `../common/network/` | HTTP and HTTPS clients that dial vsock in place of TCP. |
| `../common/aws/` | Instance-metadata credentials and the Secrets Manager client. |
| `../common/vsock/` | A vendored copy of `mdlayher/vsock`. |

`data/batch_signing.go`, `data/signing_type.go` and `data/big_int.go` define types that no route
uses.

## Concurrency

- Each request runs in its own goroutine.
- Concurrent first reads of one user collapse into a single fetch (a `singleflight` group keyed
  by Privy id).
- Concurrent creates of one user's first wallet on one chain collapse into a single create,
  keyed by user and chain. A create on one chain does not queue behind a create on the other.
- Concurrent creates of one purpose wallet collapse the same way, keyed by external id.
- A cached record is handed out as a copy. A merge into it copies the linked-accounts slice
  first, so readers never see a record change underneath them.
- A merge starts from the record in the cache at that moment, under a lock. Two wallets created
  at the same time for one user therefore both land in the record.
- `GET /user` for a user owed both wallets starts the Solana create on the background path,
  runs the Ethereum create itself, and then joins the Solana create. The two calls to Privy are
  open at the same time.
- Background provisioning runs in its own goroutine, at most one per user and chain at a time,
  however many requests arrive for that user meanwhile. A panic in it is recovered and logged,
  so it cannot end the process.

All of this is per process. Two enclaves share neither cache nor in-flight state. Across
instances, a purpose wallet is kept single by Privy: its external id is unique per app, and the
create carries a deterministic idempotency key. First-wallet creation carries no such key.
Across instances it relies on Privy creating nothing for a chain the user already holds.

## Errors and logging

Every error body is `{ "message": "…" }`. Errors that start at Privy keep Privy's status code
and message.

The enclave logs to standard output, which is the enclave console. In production mode the
console is not attached and the logs cannot be read. In debug mode, which is how dev and staging
are deployed, they are written to a file on the host.

The Solana and personal-sign routes do not log the payload. The JWT header and payload are
logged on every user request, and a token that fails verification is logged whole.

## Build and deploy

The [Dockerfile](../../Dockerfile) is at the repository root, because the build needs both
`common/` and `enclave/`. It builds a static `linux/amd64` binary and copies it, with
`config.yaml`, into a distroless image that runs as a non-root user.

The scripts in [enclave-scripts/](../../enclave-scripts/) run on the parent instance. They keep
`signer.eif` and an `enclave-logs/` folder beside themselves.

| Script | What it does |
|---|---|
| `deploy.sh <dev\|staging\|prod>` | Builds the Docker image and the EIF, replaces the running enclave, and waits for the new one to answer its health route. |
| `status.sh` | Reports the enclave, its mode, the console logger, the API and the build artifacts. |
| `logs.sh` | Prints or follows the enclave's console log. |
| `stop.sh` | Stops the console logger and terminates the enclave. |
| `common.sh` | Settings and helpers shared by the others. |

`deploy.sh` refuses to run unless the environment it is given matches `environment` in
`enclave/config.yaml`. The mode follows from the environment, so a production configuration
cannot be started in debug mode.

Every environment starts the enclave with 2 vCPUs, 512 MiB of memory and CID 5.

| | dev and staging | prod |
|---|---|---|
| Debug mode | On | Off |
| Console readable from the host | Yes, written to `enclave-logs/console.log` | No |
| PCRs in attestation documents | All zeros | The image's measurements |
| Docker build | Uses the cache | No cache |

The steps to deploy are under [Deploying](../../README.md#deploying) in the repository README.

## Tests

Run `go test ./...` from `enclave/`. Privy is replaced by local HTTP test servers, so no test
reaches Privy.

The `TestLoadTEEConfig*` tests in the root package need AWS and fail on a development machine.

## Limits of the current design

These are properties of the code as it stands.

1. **No transaction policy.** The enclave authenticates the caller and checks the wallet. It
   does not judge the transaction. See
   [What the enclave checks before it signs](#what-the-enclave-checks-before-it-signs).
2. **The host sees the inbound API in plaintext.** That includes user JWTs. A host that captures
   a JWT can send user-route requests as that user until the token expires, and without limit in
   `dev` and `local`, where expiry is not enforced.
3. **Secrets are released to the instance role, not to the enclave.** The enclave reads its
   secrets with the parent instance's IAM role, using credentials fetched from instance metadata
   through the host. The parent instance can fetch the same credentials the same way, and AWS
   sees no difference between the two callers. The secrecy of the Privy app secret, the
   authorization key and the HMAC key therefore rests on control of the parent instance and its
   role. Releasing a secret only against an attestation document is not implemented.
4. **Attestation is not tied to the API channel.** An attestation document shows that an enclave
   with those measurements answered the nonce. It carries nothing that links it to any other
   response.
5. **No replay protection and no rate limiting.** See [Axal routes: HMAC](#axal-routes-hmac).
6. **Startup logs include secrets.** `LoadTEEConfig` logs the loaded configuration, which holds
   the HMAC key, the Privy app secret and the authorization key. In production mode nothing can
   read the console. In debug mode the line is written to the host's disk. Dev and staging are
   deployed in debug mode, so their secrets are on their instances' disks. Production secrets
   must never reach a debug-mode enclave, and `deploy.sh` refuses that combination.
7. **State is in memory and per process.** A restart empties the cache. Nothing is shared
   between enclaves.

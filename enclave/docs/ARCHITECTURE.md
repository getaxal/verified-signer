# Enclave architecture

The enclave is the part of the verified signer that holds signing authority. It runs inside an
AWS Nitro Enclave, takes signing requests on one vsock port, decides whether the caller may
sign with the wallet they named, and asks Privy to produce the signature.

It has no network interface and no persistent storage. Everything it reaches, it reaches through
the host process on the parent EC2 instance.

Inside, the enclave is a router in front of three services:

- the **user service**, which knows who a user is and which wallets they hold;
- the **signing service**, which verifies a caller and gets a signature made;
- the **Privy service**, which makes every call to Privy for the other two.

This page describes the enclave as the code is today. Related pages:

- [API.md](API.md): the HTTP contract, route by route.
- [FLOWS.md](FLOWS.md): a diagram for each request flow, including the edge cases.
- [PRIVY_ENDPOINTS.md](PRIVY_ENDPOINTS.md): every call the enclave makes to Privy.
- [Host architecture](../../host/docs/ARCHITECTURE.md): the proxy on the other side of the vsock.

## Contents

| Section | What it covers |
|---|---|
| [System context](#system-context) | The enclave, the host and what they reach |
| [Services](#services) | The three services, their interfaces and how they are connected |
| [Routes](#routes) | Each route and the service method that serves it |
| [Life of a signing request](#life-of-a-signing-request) | One request, step by step, across the services |
| [Life of a wallet request](#life-of-a-wallet-request) | `GET /user` for a new user, step by step |
| [Authentication](#authentication) | The JWT and HMAC checks |
| [The user service](#the-user-service) | The cache, the four wallets every user is owed, checking a wallet, one request per user at a time |
| [The signing service](#the-signing-service) | What each signing route does |
| [The Privy service](#the-privy-service) | The calls to Privy and the authorization signature |
| [What the enclave checks before it signs](#what-the-enclave-checks-before-it-signs) | The checks, and what is not checked |
| [Startup](#startup), [Configuration and secrets](#configuration-and-secrets) | How the process starts and where its secrets come from |
| [Attestation](#attestation) | The attestation routes |
| [Concurrency](#concurrency) | What is shared, and what holds across enclaves |
| [Errors and logging](#errors-and-logging) | Error bodies and what is logged |
| [Code map](#code-map), [Build and deploy](#build-and-deploy), [Tests](#tests) | Where things are and how to run them |
| [Limits of the current design](#limits-of-the-current-design) | What the design does not protect against |

## Terms

| Term | Meaning here |
|---|---|
| vsock | The socket family a Nitro Enclave uses to talk to its parent instance. An address is a context id (CID) and a port. The parent is CID 3. This enclave is launched as CID 5. |
| Delegated wallet | A Privy wallet that a user owns and that has Axal's key quorum attached as an additional signer. Only delegated wallets can be signed with here. |
| Key quorum | Privy's name for a set of authorization keys or users that can authorize actions on a wallet. The enclave holds the private authorization key for Axal's quorum. |
| First wallet | The user's own wallet on a chain: one on Ethereum and one on Solana. |
| Purpose wallet | An additional wallet named by what it is for. Every user is owed a `wealth_plan` wallet on Ethereum and one on Solana. |
| Tag | A purpose wallet's Privy external id, such as `<user id>-wealth_plan`. A first wallet has none. It is how a wallet is found again and how a caller tells the wallets apart. |
| Service | One of the three Go interfaces the enclave's logic is split into: `users.Service`, `signing.Service` and `privy.Service`. |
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

## Services

Behind the routes the enclave is three services. Each one is a Go interface, and whatever uses
a service holds the interface, never the type behind it.

![The router calling the signing service and the user service, the signing service asking the user service for a wallet, and both of them calling Privy through the one Privy service](diagrams/services.png)

Each arrow is labelled with the interface the call goes through.

| Service | Package | What it owns |
|---|---|---|
| User service | [privy-signer/users](../privy-signer/users/) | Everything about a user's record: reading it, the user cache, checking which wallets a user holds, creating the ones they are owed, and deciding whether an address a caller named is a wallet Axal may sign with for that user. |
| Signing service | [privy-signer/signing](../privy-signer/signing/) | One method per signing route. It verifies the caller, asks the user service for the wallet the request names, and has the Privy service sign with it. |
| Privy service | [privy-signer/privy](../privy-signer/privy/) | Every call the enclave makes to Privy's REST API, one method per kind of call. |

The split gives four rules:

1. **Only the user service creates a wallet**, and only it holds the user cache.
2. **Only the Privy service talks to Privy.** The other two services call its methods.
3. **The signing service keeps no state** and decides nothing about wallets. It asks.
4. **`cmd/main.go` is where the services are put together.** It builds the Privy service, then
   the user service on top of it, then the signing service on top of both, and hands them to
   the router.

The cache and the HTTP client for Privy are private to their packages, so the first two rules
cannot be broken from outside them.

How they are connected:

| From | To | Through | For |
|---|---|---|---|
| Router | User service | `users.Service` | `GetUser` for `GET /user`, `CreateWallet` for `POST /user/wallet` |
| Router | Signing service | `signing.Service` | The five signing routes |
| Signing service | User service | `users.Service` | `DelegatedWallet`: the wallet a request names, checked against the user |
| User service | Privy service | `privy.Service` | Reading users, creating and looking up wallets |
| Signing service | Privy service | `privy.Service` | The signing calls |
| Router and signing service | Request verifier | `Authenticator` | JWT and HMAC checks, by `auth.Verifier` in [privy-signer/auth](../privy-signer/auth/) |

### users.Service

Declared in [users/service.go](../privy-signer/users/service.go).

| Method | What it does | Which wallets it creates |
|---|---|---|
| `GetUser(privyID)` | Returns the user with all four of their wallets. It fails if any could not be created. | All four: the first wallet and the `wealth_plan` wallet on each chain |
| `CreateWallet(privyID, purpose)` | Provisions an additional Ethereum wallet for a purpose. Asking again returns the same wallet. | The Ethereum first wallet, and the wallet asked for |
| `DelegatedWallet(privyID, chain, address)` | Returns the user's wallet at an address on a chain, if Axal may sign with it. Anything else is an error. | None. It only looks. |

Every method answers when its work is done. Nothing is left running in the background. See
[The wallets every user is owed](#the-wallets-every-user-is-owed) and
[One request per user at a time](#one-request-per-user-at-a-time).

### signing.Service

Declared in [signing/service.go](../privy-signer/signing/service.go). It has one method per
signing route.

| Method | Credential | Chain | Privy service method it calls |
|---|---|---|---|
| `UserEthSecp256k1Sign` | User JWT | Ethereum | `Secp256k1Sign` |
| `AxalEthSecp256k1Sign` | Axal HMAC | Ethereum | `Secp256k1Sign` |
| `AxalEthPersonalSign` | Axal HMAC | Ethereum | `PersonalSign` |
| `UserSolSignTransaction` | User JWT | Solana | `SolSignTransaction` |
| `AxalSolSignTransaction` | Axal HMAC | Solana | `SolSignTransaction` |

### privy.Service

Declared in [privy/service.go](../privy-signer/privy/service.go). It is the one interface for
Privy.

| Method | Privy endpoint | Called by |
|---|---|---|
| `GetUser` | `GET /v1/users/{user_id}` | User service |
| `CreateEmbeddedWallet` | `POST /v1/users/{user_id}/wallets` | User service |
| `CreateWallet` | `POST /v1/wallets`, on Ethereum or Solana | User service |
| `WalletByExternalID` | `GET /v1/wallets/ext_wal_<external_id>` | User service |
| `UserWalletsAt` | `GET /v1/wallets?user_id=…&address=…` | User service |
| `Secp256k1Sign` | `POST /v1/wallets/{wallet_id}/rpc` | Signing service |
| `PersonalSign` | `POST /v1/wallets/{wallet_id}/rpc` | Signing service |
| `SolSignTransaction` | `POST /v1/wallets/{wallet_id}/rpc` | Signing service |

Each call is described in [PRIVY_ENDPOINTS.md](PRIVY_ENDPOINTS.md), with links to Privy's
documentation.

## Routes

All routes are registered in [router/router.go](../router/router.go) under `/api/v1`.

| Route | Auth | Served by | What it does |
|---|---|---|---|
| `GET /health/ping` | None | Router | Liveness check. |
| `GET /attest/bytes/:nonce` | None | Attestation | The raw attestation document, hex encoded. |
| `GET /attest/doc/:nonce` | None | Attestation | The attestation document, verified and parsed by the enclave. |
| `GET /user` | JWT | `users.Service.GetUser` | Returns the user. Provisions all four of their wallets. |
| `POST /user/wallet` | JWT | `users.Service.CreateWallet` | Provisions an additional Ethereum wallet for a named purpose. |
| `POST /user/signer/eth/secp256k1Sign` | JWT | `signing.Service.UserEthSecp256k1Sign` | Signs a hash. |
| `POST /user/signer/solana/signTransaction` | JWT | `signing.Service.UserSolSignTransaction` | Signs a Solana transaction. |
| `POST /axal/signer/eth/secp256k1Sign` | HMAC | `signing.Service.AxalEthSecp256k1Sign` | Signs a hash. |
| `POST /axal/signer/eth/personalSign` | HMAC | `signing.Service.AxalEthPersonalSign` | Signs an EIP-191 personal message. |
| `POST /axal/signer/solana/signTransaction` | HMAC | `signing.Service.AxalSolSignTransaction` | Signs a Solana transaction. |

A handler checks that the `auth` header is present and that the body has the right shape, then
calls one service method and writes its answer. Request and response bodies are in
[API.md](API.md).

## Life of a signing request

![A signing request passing from the caller to the router, the signing service, the user service and the Privy service, with the Privy service's calls to Privy, and the signature returning the same way](diagrams/signing-request.png)

Solid arrows are requests and dashed arrows are replies. The caller reaches the router through
the host, which is left out here. The user service's two calls to Privy are made only when its
cache cannot answer. A signing request never creates a wallet.

| Step | Where | What happens | If it fails |
|---|---|---|---|
| 1 | Router | A request with no `auth` header is rejected. | `401` |
| 2 | Router | The JSON body is bound and its shape validated. This runs before the credential is verified. | `400` |
| 3 | Signing service | The credential is verified. A JWT yields the user's Privy id from its `sub` claim. An HMAC covers the user id the body names. | `401` |
| 4 | User service | The user is read, from the cache or from Privy. Nothing is created. | Privy's status |
| 5 | User service | `wallet_address` is matched to one of the user's delegated wallets on the route's chain. The chain comes from the route, never from the request. A user with no wallet on that chain is refused here. | `400` |
| 6 | Privy service | The signing request is signed with the authorization key and posted to Privy. | Privy's status and message |
| 7 | Router | Privy's answer is returned. | |

A request for a wallet the user does not hold on the route's chain is refused at step 5, and
nothing is created. That case has its own diagram in
[FLOWS.md](FLOWS.md#a-wallet-the-user-does-not-hold-on-that-chain).

## Life of a wallet request

`GET /user` is where a user's wallets are created. This is the call for a new user, who has
none of the four.

![GET /user for a new user: the router verifies the JWT, the user service takes the user's lock, reads the user, creates the two first wallets together, looks up and creates the two wealth plan wallets together, reads the user again, writes the record and answers with four wallets](diagrams/wallets-new-user.png)

| Step | Where | What happens | If it fails |
|---|---|---|---|
| 1 | Router | A request with no `auth` header is rejected, and the JWT is verified. | `401` |
| 2 | User service | A user who is cached with all four wallets is returned at once. Otherwise this user's lock is taken. | |
| 3 | User service | The user is read, from the cache or from Privy. | Privy's status |
| 4 | User service | The first wallets that are missing are created, at the same time. | The create's error |
| 5 | User service | The wealth plan wallets the record does not show are looked up by tag, and created if they are not there, at the same time. | The lookup's or the create's error |
| 6 | User service | The user is read once more, for the new wallets' HD indexes. | The wallets are returned with `wallet_index: -1` |
| 7 | User service | The record is written to the cache and the lock is given back. | |
| 8 | Router | The user is returned with all four wallets. | |

Every wallet is created with the same signer, Axal's key quorum.

The cases where some wallets already exist, where a create fails, and where two requests
arrive at once each have a diagram in [FLOWS.md](FLOWS.md#wallet-edge-cases).

`POST /user/wallet` is shorter: the router verifies the JWT and validates the body, and
`CreateWallet` finds or creates the Ethereum wallet for that purpose.

## Authentication

Both checks are made by `auth.Verifier` in [auth/verifier.go](../privy-signer/auth/verifier.go).
The router uses it for the two user routes. The signing service uses it for the signing routes.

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

## The user service

The enclave holds no wallet keys. Privy holds them, and signs when a request arrives with a
valid authorization signature from a key quorum attached to the wallet. What the user service
holds is knowledge: which wallets a user has, and which of them Axal may sign with.

A user's wallets come from the `linked_accounts` of their Privy user record. A wallet is
signable when its entry has `delegated: true` and the chain a route is for.

### The user cache

One in-memory cache holds user records and through them the wallets. It lives inside the user
service, in [users/cache.go](../privy-signer/users/cache.go), and nothing outside that service
can reach it.

| Property | Value |
|---|---|
| Lifetime of a record | 2 hours |
| Capacity | 1000 users |
| Reads extend the lifetime | No |
| Written by | A user read, a wallet create, and an address resolved at Privy |

A record is handed out as the caller's own copy. A change is made by writing a new record, and
never by altering one in place.

Delegation state is cached with everything else. Revoking a wallet's delegation can take up to
2 hours to show here, but Privy checks the signer on every signing call, so a revoked wallet is
refused there.

### The wallets every user is owed

Every user is owed four wallets. `GetUser` creates the ones that are missing before it
answers, so a successful `GET /user` always carries all four.

| Wallet | Chain | Tag | Created through |
|---|---|---|---|
| First wallet | Ethereum | None | `POST /v1/users/{id}/wallets` |
| First wallet | Solana | None | `POST /v1/users/{id}/wallets` |
| `wealth_plan` wallet | Ethereum | `<user id>-wealth_plan` | `POST /v1/wallets` |
| `wealth_plan` wallet | Solana | `<user id>-wealth_plan-solana` | `POST /v1/wallets` |

The two lists are in the code: first wallets in
[users/first_wallets.go](../privy-signer/users/first_wallets.go), purpose wallets in
[users/purpose_wallets.go](../privy-signer/users/purpose_wallets.go). A chain or a purpose is
added by adding an entry.

![A user who is cached with nothing left to create is returned at once. Otherwise the user's lock is taken, the user is read, the missing first wallets are created at the same time, then the missing wealth plan wallets are found or created at the same time, and the call fails if any wallet could not be made](diagrams/first-wallets.png)

**One signer on all four.** Every wallet is created with Axal's key quorum as its signer, the
same one for each. That is what lets the enclave sign with any of them using its one
authorization key. How each wallet is checked for it afterwards is in
[FLOWS.md](FLOWS.md#the-signer-on-every-wallet).

**Two steps, each done at the same time.** The first wallets come first, because Privy will
not create a user's second wallet on a chain before their first exists. Then the purpose
wallets. Within a step each wallet is one piece of work on its own goroutine, and `GetUser`
waits for all of them. Nothing is left running when it returns.

**If any wallet cannot be created, the call fails.** It returns the error from the create:
Privy's own status and message, or `500`. No user is returned.

**A repeat call creates only what is missing.** A wallet that was created is kept on the
record even when the call fails over another one, so the next call does not ask Privy for it
again.

**Who creates what:**

| Call | First wallets | Purpose wallets |
|---|---|---|
| `GET /user` | Both chains | `wealth_plan` on both chains |
| `POST /user/wallet` | Ethereum only | The Ethereum wallet for the purpose asked for |
| Signing routes | None | None |

A signing route does not create a wallet because a caller cannot sign without the wallet's
address, and `GET /user` is the only route that returns one.

#### First wallets

| Chain | The user is owed one when |
|---|---|
| Ethereum | They have no delegated Ethereum wallet without a tag. |
| Solana | They have no delegated Solana wallet without a tag, and no embedded Solana wallet at all. |

A user whose embedded Solana wallet was made without Axal's signer is not owed one. Privy
creates nothing for a chain the user already holds a wallet on, so there is nothing a create
could do for them. `GET /user` returns `200` for them, with that wallet shown as
`delegated: false`.

After a create answers, the user service takes that chain's wallets from Privy's answer and
adds them to the record. It then checks that a delegated wallet on that chain is really there.
A wallet that came back without Axal's signer counts as a failed create.

A purpose wallet is delegated and on the chain too, so it is told from the first wallet by
its tag. Without that, a user's wealth plan wallet would pass for their first wallet.

#### Purpose wallets

A purpose wallet is known to Privy by its tag, the external id
`<DID subject>-<purpose>`, with `-solana` after it on Solana. Privy keeps external ids unique
per app and write-once, which is why the two chains cannot share one and why Ethereum keeps
the plain form its existing wallets already carry.

A duplicate purpose wallet would be a second address that may already hold money, so four
guards keep a repeated or concurrent request from creating one:

| Guard | Holds across enclaves |
|---|---|
| Requests for one user take turns in this enclave, so a second request for the same purpose finds the wallet the first one made. | No |
| The create is skipped when the user's record already carries that tag. | No |
| Privy is asked for the wallet by its tag before anything is created. | Yes |
| The create carries an idempotency key derived from the tag, and Privy keeps external ids unique per app. | Yes |

If the create fails, the service looks the wallet up by its tag once more before reporting
the failure, because a create can land at Privy and still come back as an error.

Privy's user record does not list the tag, and may not list a wallet at all until some time
after it was made. So when a wallet that was found or made is not on the record in hand, the
record is read from Privy once more, to take the wallet's HD index from it. What only the
enclave knows is kept across that read: the tags, and any wallet Privy's record has not caught
up with. A wallet that is still not listed is returned with `wallet_index: -1`.

`POST /user/wallet` is the older way to get a purpose wallet, and still works. It creates
Ethereum wallets only. Asking it for `wealth_plan` returns the same wallet `GET /user` reports.
The request and response are in [API.md](API.md#repeat-calls-are-safe).

Two creates open at Privy at once for one user is assumed to be safe and has not yet been run
against Privy. See [PRIVY_ENDPOINTS.md](PRIVY_ENDPOINTS.md).

### Checking a wallet a caller named

`DelegatedWallet` in [users/service.go](../privy-signer/users/service.go) is what the signing
service calls before every signature. It looks for the address on the user's cached record
first. If it is not there as a delegated wallet on the route's chain, it asks Privy for this
user's wallets at that address and accepts the result only when all of these hold:

1. Privy returned it under this user's id.
2. The returned address matches the one asked for.
3. Axal's key quorum is among its additional signers, and it is on the route's chain.
4. If it carries an external id, that id is one this enclave would assign to this user.

A wallet accepted this way is added to the cached record, so the next signature with it needs
no lookup. There is no default wallet and no fallback. An address that fails is refused with
`400`.

Ethereum addresses are compared without regard to case. Solana addresses are base58, where case
is part of the value, and are compared exactly.

### Merging Privy's answers into a record

Privy answers a wallet create with the whole user, not only the new wallet. The merge in
[users/cache.go](../privy-signer/users/cache.go) is safe to repeat:

| Account | Matched on | Effect |
|---|---|---|
| A wallet Privy holds, which carries an id | Its id | One already on the record is refreshed. A new one is added. |
| Anything else: an email, a wallet linked from outside, a social login | Its type, chain and address | Added only as far as the record is short of it. |

A user's record is written only while that user's lock is held, and a write always starts from
the record in the cache at that moment and produces a new one.

### One request per user at a time

The user service has one lock per user, in [users/locks.go](../privy-signer/users/locks.go). It
is the only lock in the enclave's own code. Whoever holds a user's lock is the only one reading
that user's record from Privy or changing it.

| Work | Takes the user's lock |
|---|---|
| Returning a user who is cached with nothing left to create | No |
| Looking up a wallet for a signature, for a cached user | No |
| Reading a user from Privy | Yes |
| Creating a first wallet or a purpose wallet | Yes |
| Adding a wallet found at Privy to the cached record | Yes |

A second request for the same user waits its turn, and then finds what the first one did: the
record it fetched and the wallets it created. So a repeated or concurrent request gets the same
answer and never a second wallet. Requests for different users never wait on each other.

A signature for a cached user takes no lock, so it does not wait while `GET /user` is creating
that user's wallets.

## The signing service

Every signing route does the same three things, in
[signing/eth.go](../privy-signer/signing/eth.go) and
[signing/sol.go](../privy-signer/signing/sol.go):

1. **Verify the caller.** A JWT on the user routes, an HMAC on the Axal routes.
2. **Ask the user service for the wallet.** `DelegatedWallet` with the user, the route's chain
   and the address from the request. If it refuses, its error is returned and nothing is signed.
3. **Call the Privy service** with the wallet's Privy id and what is to be signed, and return
   its answer.

The signing service keeps no state. It does not look at what is being signed, it does not
cache, it never causes a wallet to be created, and it makes no call to Privy of its own.

## The Privy service

The Privy service is the enclave's client for Privy's REST API. It makes the calls and nothing
else: it has no cache and no opinion on when a call should be made.

| | |
|---|---|
| Transport | TLS from inside the enclave, carried to Privy through the host's vsock forwarder |
| Timeout | 30 seconds |
| Retries | None |
| Credential on every call | The `privy-app-id` header and the app id and secret as HTTP Basic auth |

**Errors.** When Privy answers with a status other than `200`, the caller gets that status and
Privy's own message. When a call could not be made, or its answer could not be read, the caller
gets a `500`. A `404` for a wallet looked up by external id is the ordinary answer for a wallet
that does not exist yet, and is not an error.

**The authorization signature.** Every signing call is one `POST /v1/wallets/{wallet_id}/rpc`.
It carries a `privy-authorization-signature` header, built by
[authorization_signature](../privy-signer/authorization_signature/authorization_signature.go):

1. Wrap the request as `{version: 1, method: "POST", url, body, headers: {"privy-app-id": …}}`.
2. Canonicalize that JSON (RFC 8785).
3. Hash with SHA-256 and sign with ECDSA P-256, using the authorization key.
4. Base64 the DER signature.

Key parsing and hashing run in locked memory buffers that are destroyed after each signature.
The key string itself stays in the process's configuration for its lifetime.

The body sent to Privy is the caller's `method` and `params`, with the enclave's own fields
(`privy_id`, `wallet_address`, `purpose`) removed. A Solana answer that carries no signed
transaction is refused with a `500` and is not passed on.

## What the enclave checks before it signs

Before a signature is requested from Privy, the enclave establishes three things:

| Check | Made by |
|---|---|
| **Who is asking.** A Privy JWT on the user routes, an HMAC on the Axal routes. | Signing service |
| **That the wallet is that user's.** The request names a wallet by address. The address must resolve to a wallet Privy lists under the user. | User service |
| **That Axal may sign with it.** Axal's key quorum must be among the wallet's signers, on the chain the route is for. | User service |

It does not look at what is being signed. A hash is opaque. A Solana transaction is checked for
base64 and size, and is not parsed. A personal message is checked for encoding and size. Whether
a given transaction is one the user would want is decided by whoever holds the credential: the
user for a JWT, the Axal backend for the HMAC key.

Earlier diagrams of this system show a transaction verifier inside the enclave that checks each
request against user-defined rules before it reaches the signer. That package,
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
7. Build the Privy service, the request verifier, the user service and the signing service, in
   that order.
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

| Secret | Field | Used for | Used by |
|---|---|---|---|
| `<env>/axal` | `axal_request_secret_key` | The HMAC key for the `/axal` routes. | Request verifier |
| `<env>/privy` | `app_id`, `app_secret` | Basic auth on every Privy call. `app_id` is also the audience a user JWT must carry. | Privy service, request verifier |
| | `jwt_verification_key` | The PEM public key user JWTs are verified against. | Request verifier |
| | `delegated_actions_key` | The private authorization key, in Privy's `wallet-auth:` form, that signs signing requests. | Privy service |
| | `key_id` | The id of Axal's key quorum. Attached to wallets as their additional signer and looked for on a wallet before signing. Not checked at startup. | User service |

## Attestation

[attestation/attestation.go](../attestation/attestation.go) asks the NSM for an attestation
document. The caller's nonce, a 64-bit unsigned integer, is written into the document as 8
little-endian bytes. No public key and no user data are bound in.

- `/attest/bytes/:nonce` returns the document as signed by AWS. A verifier should use this
  route, and check the signature chain and the PCRs itself.
- `/attest/doc/:nonce` returns the document after the enclave has verified and parsed it. The
  response travels through the host, so it is a convenience and not a proof.

An enclave started in debug mode reports PCRs of all zeros.

## Concurrency

- Each request runs in its own goroutine, and every request is synchronous: it answers when its
  work is done, and leaves nothing running behind it.
- All shared state is inside the user service: the cache and the per-user locks. The signing
  service and the Privy service hold none.
- Requests for one user take turns whenever one of them has to read the user from Privy or
  create a wallet. See [One request per user at a time](#one-request-per-user-at-a-time).
- The only goroutines the enclave starts itself are the wallet creates inside one `GetUser` or
  `CreateWallet` call, and the call waits for all of them. A panic in one is recovered, logged
  and treated as a failed create.
- A cached record never changes underneath a caller that holds it.

All of this is per process. Two enclaves share neither cache nor locks. What holds
across enclaves is what Privy enforces:

| Wallet | Kept single across enclaves by |
|---|---|
| Purpose wallet | Privy: its tag is unique per app, and the create carries a deterministic idempotency key. |
| First wallet | Privy creating nothing for a chain the user already holds a wallet on. The create carries no idempotency key. |

## Errors and logging

Every error body is `{ "message": "…" }`. Errors that start at Privy keep Privy's status code
and message.

The enclave logs to standard output, which is the enclave console. In production mode the
console is not attached and the logs cannot be read. In debug mode, which is how dev and staging
are deployed, they are written to a file on the host.

| What | Logged |
|---|---|
| A Solana transaction or a personal message | No |
| The JWT header and payload | Yes, on every user request |
| A token that fails verification | No. Only the reason is logged. |
| The body of a Privy answer that is not a `200` | Yes |
| Each step of creating a purpose wallet | Yes |
| The loaded configuration at startup, secrets included | Yes. See [Limits of the current design](#limits-of-the-current-design). |

## Code map

Paths are relative to `enclave/`.

| Path | Responsibility |
|---|---|
| `cmd/main.go` | Entry point: load configuration, build the three services, serve. |
| `config.go` | Configuration file and secrets loading. |
| `router/` | Routes and handlers. Handlers check the header and body shape, then call a service. |
| `privy-signer/users/service.go` | The `users.Service` interface, reading a user, and checking a wallet a caller named. |
| `privy-signer/users/first_wallets.go` | The list of first wallets, creating the ones a user is missing, and running work at the same time. |
| `privy-signer/users/purpose_wallets.go` | The list of purpose wallets, and finding or creating the ones a user is missing. |
| `privy-signer/users/cache.go` | The user cache, and merging Privy's answers into a record. |
| `privy-signer/users/locks.go` | The lock each user has, which makes requests for one user take turns. |
| `privy-signer/signing/service.go` | The `signing.Service` interface, and resolving the wallet a request names. |
| `privy-signer/signing/eth.go`, `sol.go` | The signing routes for each chain. |
| `privy-signer/privy/service.go` | The `privy.Service` interface and its implementation: every call to Privy, path templates, shared error handling. |
| `privy-signer/auth/` | JWT verification and HMAC, and the `Verifier` that ties them to a request. |
| `privy-signer/authorization_signature/` | Privy authorization signatures. |
| `privy-signer/data/` | Request and response types, validation, HMAC preimages, the user and wallet model. |
| `attestation/` | NSM attestation. |
| `../common/network/` | HTTP and HTTPS clients that dial vsock in place of TCP. |
| `../common/aws/` | Instance-metadata credentials and the Secrets Manager client. |
| `../common/vsock/` | A vendored copy of `mdlayher/vsock`. |

`data/batch_signing.go`, `data/signing_type.go` and `data/big_int.go` define types that no route
uses.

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

| Package | How it is tested |
|---|---|
| `privy-signer/privy` | The Privy service against a stand-in server: paths, headers, bodies and error mapping. |
| `privy-signer/users` | The user service on top of the real Privy service, against a stand-in Privy. A few tests replace the Privy service with a fake through `privy.Service`. |
| `privy-signer/signing` | The signing service with a fake `users.Service` behind it, plus two tests that run all three real services together. |
| `router` | That the routes are registered and that a bad request is refused before any service is reached. |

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

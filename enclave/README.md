# Enclave

The enclave is the core security component of the verified-signer-service, running inside a Trusted Execution Environment (TEE) to ensure transaction integrity and user fund protection. It consists of two main logical components: the **Privy Signer** and the **Transaction Verifier**.

Documentation is in [docs/](docs/README.md): the [architecture](docs/ARCHITECTURE.md), the
[request flows](docs/FLOWS.md), the [HTTP API](docs/API.md), the
[Privy endpoints the enclave calls](docs/PRIVY_ENDPOINTS.md) and the
[Solana backend integration notes](docs/SOLANA_BACKEND.md).

## Architecture Overview

The enclave operates as a secure intermediary that:
1. **Authenticates** each request: a Privy JWT from a user, or an HMAC from the Axal backend
2. **Checks the wallet** the request names: it must belong to that user, and Axal must be allowed to sign with it
3. **Signs** through Privy's delegated signing infrastructure
4. **Attests** to its integrity and authenticity through TEE capabilities

It does not inspect what is being signed. There is no transaction verifier in the enclave
today. See [What the enclave checks before it signs](docs/ARCHITECTURE.md#what-the-enclave-checks-before-it-signs).

Calls to Privy and AWS are made over HTTPS that ends inside the enclave, so the host cannot
read them. Requests coming in to the enclave pass through the host as plain HTTP.

![The router calling the signing service and the user service, the signing service asking the user service for a wallet, and both of them calling Privy through the one Privy service](docs/diagrams/services.png)

## Components

The enclave is a router in front of three services, all under `privy-signer/`:

| Package | What it is |
|---|---|
| `users` | The user service. It reads users, keeps the user cache, checks which wallets a user holds and creates the ones they are owed. |
| `signing` | The signing service. It verifies the caller, asks the user service for the wallet a request names, and has the Privy service sign with it. |
| `privy` | The Privy service. It wraps every call to Privy's API, and the other two services use it. |

Each service is an interface, and the router and the services reach each other only through
those interfaces. See [Services](docs/ARCHITECTURE.md#services) in the architecture page.

## API Endpoints

Full request and response shapes, including the HMAC preimages and error table, are in
[docs/API.md](docs/API.md). The summary below is the route list.

### Health Check
- **GET** `/api/v1/health/ping` - Health check endpoint for service availability

### User Management
- **GET** `/api/v1/user` - Retrieve the authenticated Privy user, creating any of their four wallets that is missing
- **POST** `/api/v1/user/wallet` - Provision an additional delegated EVM wallet for the authenticated user

#### Wallet provisioning

A user may hold several delegated EVM wallets — one per pot of money, so balances
and PnL can be tracked apart. `POST /api/v1/user/wallet` provisions one and returns
it as a linked account:

```jsonc
// request                          // response: 200, the wallet
{ "purpose": "wealth_plan" }        { "id": "...", "type": "wallet", "address": "0x...",
                                      "chain_type": "ethereum", "wallet_index": 1,
                                      "delegated": true, "external_id": "<subject>-wealth_plan" }
```

Wallets are named by **purpose, not HD index**. Privy's server API treats
`wallet_index` as read-only on the wallet it returns — only the client SDK can pin
an index — so an index in the request would name something the enclave cannot
honour. A purpose maps to a stable Privy `external_id` of `<privy DID subject>-<purpose>`,
which is what identifies the wallet on any later call. Purposes are lowercase
`[a-z][a-z0-9_-]{0,31}`; the charset is narrower than it looks because the purpose
becomes part of the external ID, which Privy restricts to `[a-zA-Z0-9_-]`.

The wallet is created on Privy's **wallet API** (`POST /v1/wallets`), with `owner` set
to the user and the enclave's key quorum attached as an `additional_signer`:

```jsonc
{ "chain_type": "ethereum", "external_id": "<subject>-wealth_plan",
  "owner": { "user_id": "did:privy:..." },
  "additional_signers": [ { "signer_id": "<delegated actions key id>" } ] }
```

Not `POST /v1/users/{user_id}/wallets`. That endpoint provisions the embedded wallet a
user does not yet have, and **answers `200` without creating anything** for a chain type
the user already holds — so every request for a second wallet succeeded while minting
nothing. Owner and additional signer are different roles and both are load bearing: the
user owns the wallet, so it is theirs and appears on their account, while the quorum is
what authorises Axal-initiated signing. Setting the quorum as `owner_id` instead would
take the wallet away from the user.

**Repeat calls return the existing wallet.** A duplicate wallet is not a failed
request that can be retried away — it is a second address that may already have
received money, with no way to tell which one the user's funds went to. Four
guards stack, so none has to be perfect on its own:

1. concurrent callers within an enclave share a single create, keyed on the
   external ID;
2. the create is skipped when the user already holds a wallet with that external ID;
3. the wallet is looked up directly as `GET /v1/wallets/ext_wal_<external_id>`, which
   answers whether one exists regardless of what the user record shows;
4. Privy receives a deterministic `privy-idempotency-key`, and the external ID is unique
   per app, so a duplicate create collides server side rather than quietly producing a
   second funded address.

Guards 3 and 4 are the ones that hold across instances, and guard 3 is the only one
that does not depend on Privy echoing our `external_id` back inside `linked_accounts`.
Guard 2 alone is not enough for exactly that reason: when the echo is missing, a user
who already holds the wallet is indistinguishable from one who does not.

Guard 4 also has a sharp edge worth knowing: **Privy caches `4xx` and `5xx` responses
against the idempotency key and replays them for 24 hours.** A create that failed on the
way back therefore answers every retry with the same cached error, while the wallet it
made sits there. So a create error is never reported before guard 3 has been asked
whether a wallet exists — the external ID, not the idempotency key, is the durable
duplicate guard.

**These are real embedded HD wallets.** The wallet lands on the user's record at the next
HD index, `delegated: true`, `connector_type: "embedded"`, `user_can_sign: true` — the same
shape as their wallet at index 0. `owner_id` comes back as a key quorum Privy derives from
the `owner.user_id` we sent, and that quorum is the same one that owns wallet 0. So the user
holds it, can see it through their client SDK, and can sign with it themselves; Axal can sign
too, via the attached quorum. Two consequences:

- **`linked_accounts` is where `wallet_index` and `delegated` come from**, because a wallet
  object carries neither. Provisioning takes them from the record it already read at the top of
  the request, and only rereads past the cache when that record cannot answer — which is only
  ever for a wallet created during the request, since the record predates it.
- **That read is eventually consistent.** Usually the wallet is on the record the instant the
  create returns, but it has been observed missing for longer than the request that made it.
  So the record is preferred, never required: when it lags, the wallet object stands in and
  `wallet_index` is reported as `-1`, never `0` — zero names the user's primary wallet.

Privy does **not** echo `external_id` inside `linked_accounts`, so it is carried over from the
wallet object. Without it the cached record could not recognise the wallet on a repeat call.

Signing resolves an address from the user record first. An address not found there — the same
lag window — is resolved with `GET /v1/wallets?user_id=<id>&address=<addr>`, and the result is
folded into the cached record so the next signature for it is a cache hit.

That fallback is also where the ownership check lives, and it is the part to be careful about.
Resolving by address means an authenticated user can name any address in the app, and the
record that would normally prove a wallet is theirs is, in that window, exactly what is
missing. So the question is put to Privy, scoped to the user: the wallet comes back only if its
owner quorum resolves to them. The returned address is re-checked against the one asked for, so
a widened filter cannot substitute a different wallet.

That second point is also where the ownership check lives, and it is the part to be careful
about. Resolving by address means an authenticated user can name any address in the app, and
the user record — which used to be the proof that a wallet was theirs — cannot speak for a
quorum-owned wallet. So the question is put to Privy, scoped to the user: the wallet comes
back only if its owner quorum resolves to them. The returned address is re-checked against the
one asked for, so a widened filter cannot substitute a different wallet.

Three assertions guard every wallet before it is returned or signed with:

1. **Privy lists the wallet under this `user_id`.** The ownership check, answered from Privy's
   own graph rather than inferred from a convention of ours.
2. **Axal's key quorum is among the wallet's `additional_signers`, on `ethereum`.** This is
   what `POST /v1/wallets/{id}/rpc` checks, so without it the wallet serves user-initiated
   signing and fails every Axal-initiated one — rebalancing, reward claiming — silently, at a
   time nobody is watching.
3. **If the wallet carries an `external_id`, it is one this enclave assigned to this user.**
   Defence in depth that does not depend on the ownership filter behaving. It is conditional
   on purpose: wallet 0 carries no external ID, so requiring one would refuse the user's own
   wallet. Provisioning applies the stronger form — present, and this user's — because it
   derives that ID from the authenticated user before asking Privy for anything.

### Ethereum Signing
- **POST** `/api/v1/user/signer/eth/secp256k1Sign` - User-authenticated raw-hash signature generation
- **POST** `/api/v1/axal/signer/eth/secp256k1Sign` - HMAC-authenticated Axal raw-hash signature generation
- **POST** `/api/v1/axal/signer/eth/personalSign` - HMAC-authenticated EIP-191 personal message signing

#### Wallet selection

A Privy user may hold more than one delegated EVM wallet, so **every signing
route requires the caller to name the wallet to sign with** via a
`wallet_address` field. Send it lowercase and `0x`-prefixed; comparison is
case-insensitive.

The enclave never infers a signer. Before signing, the named address must
resolve to a delegated `ethereum` wallet belonging to the authenticated user —
the user identified by the JWT on the user route, or by `privy_id` on the Axal
routes. An address that is absent, malformed, unknown, or owned by a different
user is rejected. There is no fallback to another wallet: a signature from the
wrong key produces a user operation that fails validation on chain, which is
far more expensive to diagnose than a `4xx`.

The wallet is covered by the request's HMAC on the Axal routes, so it is
authenticated rather than merely asserted. For `secp256k1Sign` the preimage is:

```
hash + ":" + privyId + ":" + walletAddress
```

Anyone able to modify a request body in flight therefore cannot redirect a
signature to another of the user's wallets: changing the address invalidates
the signature, and stripping it leaves an HMAC that does not verify.

The Axal `personalSign` route is provider-neutral. It accepts the `utf-8` and
`hex` encodings supported by Privy, requires a provider-independent purpose,
and verifies the requested wallet as described above. The HMAC covers the
method, purpose, encoding, wallet, SHA-256 message digest, and Privy ID. Raw
messages and signatures are not logged. Callers are responsible for applying
any use-case-specific message or challenge validation before requesting a
signature.

#### Caching

User records are cached for **2 hours** and the signing path resolves wallet addresses out
of that record, so one cache holds both the user and their wallets — address, HD index,
Privy wallet id, delegation and external id.

Two properties keep the longer TTL honest:

- **Creation writes the record back, it does not evict it.** Provisioning a wallet folds
  the create response into the cached user before returning `200`, so a caller that
  provisions a wallet and immediately signs with it finds the wallet already there. The
  merge works on a copy: the user service hands back a shallow copy whose `LinkedAccounts` slice
  still shares a backing array with the cached entry, so merging in place would mutate the
  cache underneath other readers.
- **Reads do not extend the TTL.** `ttlcache` refreshes an item on every read unless
  disabled. Left on, the users who sign most would be the ones whose record is never
  re-read from Privy, and the TTL would quietly mean forever.

Note that delegation state is cached with everything else, so revoking a wallet's
delegation can take up to the TTL to be reflected here. That is a staleness window, not an
authorization hole: Privy enforces the signer quorum at RPC time, so a revoked wallet is
refused there regardless of what the enclave believes.

### Solana Signing
- **POST** `/api/v1/user/signer/solana/signTransaction` - User-authenticated Solana transaction signing
- **POST** `/api/v1/axal/signer/solana/signTransaction` - HMAC-authenticated Axal Solana transaction signing

Both sign a base64 serialized transaction with the user's delegated Solana wallet and return
it signed; neither broadcasts it. The wallet is named by `wallet_address`, as on the Ethereum
routes, with one difference that matters: a Solana address is base58 and **case sensitive**,
so it is compared exactly and is not lowercased in the HMAC preimage. That preimage is
otherwise the `secp256k1Sign` one, with the base64 transaction where the hash is:

```
transaction + ":" + privyId + ":" + walletAddress
```

Backend integration notes, with a worked HMAC example, are in [docs/SOLANA_BACKEND.md](docs/SOLANA_BACKEND.md).

`GET /api/v1/user` provisions all four of a user's wallets before it answers, each with the
enclave's key quorum attached: an Ethereum and a Solana wallet, and a `wealth_plan` wallet on
each chain. The wealth plan wallets carry an `external_id` and the others do not, which is how
a caller tells them apart. If any wallet cannot be created the call fails, and calling it again
creates only what is still missing. The signing routes never create a wallet: a request for a
user who has no wallet on the route's chain is refused, so call `GET /api/v1/user` for a user
first. See [docs/API.md](docs/API.md#get-apiv1user).

### Attestation
- **GET** `/api/v1/attest/bytes/:nonce` - Get attestation bytes for verification
- **GET** `/api/v1/attest/doc/:nonce` - Get attestation document for integrity proof

## Security Features

### TEE Protection
- All sensitive operations run within the enclave's secure environment
- Host system cannot access or tamper with enclave memory
- Cryptographic attestation proves enclave integrity

### Secure Communication
- Calls to Privy and AWS Secrets Manager use TLS that ends inside the enclave
- The host carries that traffic and cannot read or modify it
- Requests coming in to the enclave pass through the host as plain HTTP, so the host can read them

### What is checked before signing
- The caller: a Privy JWT on the user routes, an HMAC on the Axal routes
- The wallet: it must be one Privy lists under that user, with Axal's key quorum attached, on the chain the route is for
- Not the transaction: what is being signed is not inspected

## Usage

The enclave runs as a service within the TEE and communicates with the host via VSOCK. All API calls are routed through the host, which acts as a proxy to the enclave.

### Request Flow
1. Requester sends request to host
2. Host proxies request to enclave via VSOCK
3. Enclave verifies the caller's JWT or HMAC
4. Enclave checks that the wallet the request names is that user's and can be signed with
5. Enclave has Privy sign, and the response is returned through the same path

The steps are set out in full under
[Life of a signing request](docs/ARCHITECTURE.md#life-of-a-signing-request).

## Development

### Prerequisites
- TEE-enabled environment (AWS Nitro Enclaves, Intel SGX, etc.)
- Go development environment
- Access to Privy signing infrastructure

### Building and deploying
```bash
# On a Nitro-enabled instance, with the host already running
./enclave-scripts/deploy.sh dev        # or staging, or prod
```

The full steps, and what differs between dev, staging and prod, are under
[Deploying](../README.md#deploying) in the repository README.

## Attestation

The enclave provides cryptographic attestation capabilities through the `/api/v1/attest/*` endpoints. These allow external parties to verify:
- The enclave is running genuine, unmodified code
- The enclave is running in a legitimate TEE environment
- The enclave's measurements match expected values

## Security Considerations

- The enclave operates in a zero-trust environment
- All inputs are validated and sanitized
- Cryptographic operations use secure, audited libraries
- Regular security audits and penetration testing
- Open-source enclave code for transparency and verification

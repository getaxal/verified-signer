# Privy endpoints the enclave calls

The enclave holds no wallet keys. Every wallet it creates and every signature it returns comes
from Privy's REST API. This page lists each Privy endpoint the enclave calls: when it is called,
what is sent, what is read back, and where Privy documents it.

Links to Privy's documentation were checked on 2026-12-01.

For the enclave's own API see [API.md](API.md). For how the pieces fit together see
[ARCHITECTURE.md](ARCHITECTURE.md).

## How calls are made

| | |
|---|---|
| Base URL | `https://api.privy.io`, set in [privy_client.go](../privy-signer/privy_client.go) |
| Transport | TLS from inside the enclave, carried to Privy through the host's vsock forwarder. Each call opens a new connection. |
| Timeout | 30 seconds |
| Retries | None |
| Path templates | [privy_api_paths.go](../privy-signer/privy_api_paths.go) |

Every call carries three headers
([Privy: REST API setup](https://docs.privy.io/basics/rest-api/setup)):

| Header | Value |
|---|---|
| `Authorization` | `Basic base64(app_id:app_secret)` |
| `privy-app-id` | The app id |
| `Content-Type` | `application/json` |

Two calls carry one more:

| Header | On | Value |
|---|---|---|
| `privy-authorization-signature` | `POST /v1/wallets/{wallet_id}/rpc` | See [The authorization signature](#the-authorization-signature) |
| `privy-idempotency-key` | `POST /v1/wallets` | `wallet-create:<external_id>` |

## At a glance

| Privy endpoint | Privy docs | Enclave function | Purpose |
|---|---|---|---|
| `GET /v1/users/{user_id}` | [Get user by ID](https://docs.privy.io/api-reference/users/get) | `fetchUser` | Read a user and their wallets |
| `POST /v1/users/{user_id}/wallets` | [Pregenerate wallets](https://docs.privy.io/api-reference/users/pregenerate-wallets) | `postCreateEmbeddedWallet` | Create a user's first Ethereum or Solana wallet |
| `POST /v1/wallets` | [Create wallet](https://docs.privy.io/api-reference/wallets/create) | `postCreateWallet` | Create an additional Ethereum wallet for a purpose |
| `GET /v1/wallets/{wallet_id}` | [Get wallet](https://docs.privy.io/api-reference/wallets/get) | `getWalletByExternalID` | Find a purpose wallet by its external id |
| `GET /v1/wallets` | [Get wallets](https://docs.privy.io/api-reference/wallets/get-all) | `listUserWallets` | Confirm a wallet at an address belongs to a user |
| `POST /v1/wallets/{wallet_id}/rpc` | [secp256k1_sign](https://docs.privy.io/api-reference/wallets/ethereum/secp256k1-sign), [personal_sign](https://docs.privy.io/api-reference/wallets/ethereum/personal-sign), [signTransaction](https://docs.privy.io/api-reference/wallets/solana/sign-transaction) | `executePrivySigningRequestForWallet` | Sign |

## Which enclave route makes which calls

Calls in brackets happen only under the condition given.

| Enclave route | Privy calls, in order |
|---|---|
| `GET /api/v1/user` | [`GET /v1/users/{id}`, when the user is not cached] → [`POST /v1/users/{id}/wallets` for Ethereum, when they have no delegated Ethereum wallet] together with [`POST /v1/users/{id}/wallets` for Solana, when they have no Solana wallet] |
| `POST /api/v1/user/wallet` | [`GET /v1/users/{id}`, when the user is not cached] → [`POST /v1/users/{id}/wallets` for Ethereum, when they have no delegated Ethereum wallet] → [`GET /v1/wallets/ext_wal_<external_id>`, when the wallet is not on the user's record] → [`POST /v1/wallets`, when that returned `404`] → [`GET /v1/wallets/ext_wal_<external_id>` again, when the create failed] → [`GET /v1/users/{id}` once more, when the wallet is not yet on the record already read] |
| Every signing route | [`GET /v1/users/{id}`, when the user is not cached] → [`POST /v1/users/{id}/wallets` for the route's own chain, when they have no delegated wallet on it] → [`GET /v1/wallets?user_id=…&address=…`, when the address is not a delegated wallet on the cached record] → `POST /v1/wallets/{wallet_id}/rpc` |

A signing route waits only for the wallet on its own chain. If the user has no wallet on the
other chain, the same `POST /v1/users/{id}/wallets` is sent for that chain in the background,
and the request is answered without waiting for it. `POST /api/v1/user/wallet` does the same:
it waits for Ethereum and provisions Solana in the background.

`GET /api/v1/user` waits for both wallets. When a user is owed both, the two creates are sent at
the same time and the route answers once both have.

For a cached user signing with a wallet already on their record, a signature costs one Privy
call.

## The endpoints

### GET /v1/users/{user_id}

Privy docs: [Get user by ID](https://docs.privy.io/api-reference/users/get)

Called from `fetchUser` in
[privy_user_manager.go](../privy-signer/privy_user_manager.go) when a user is not in the cache.
Reading a user creates nothing.

`{user_id}` is the user's Privy DID, such as `did:privy:cm00000000000000000001`. No body.

What the enclave reads from the response:

| Field | Used for |
|---|---|
| `id`, `created_at`, `mfa_methods`, `has_accepted_terms`, `is_guest` | Returned to the caller of `GET /api/v1/user` |
| `linked_accounts[].id` | The wallet id for the RPC call |
| `linked_accounts[].address`, `.chain_type` | Matching the wallet a request names |
| `linked_accounts[].delegated` | Whether the wallet can be signed with |
| `linked_accounts[].wallet_client_type`, `.connector_type` | Telling an embedded Solana wallet from a linked external one |
| `linked_accounts[].wallet_index` | Returned to callers |

The result is cached for 2 hours. Privy notes that lookups by user id are rate limited, and the
cache is what keeps this call off the signing path.

### POST /v1/users/{user_id}/wallets

Privy docs: [Pregenerate wallets](https://docs.privy.io/api-reference/users/pregenerate-wallets)

Called from `postCreateEmbeddedWallet` in
[privy_user_manager.go](../privy-signer/privy_user_manager.go), when a route finds the user
without a wallet on a chain it provisions (see the table above). It creates the wallet a user
does not yet have on that chain, with Axal's key quorum attached.

```jsonc
{
  "wallets": [
    {
      "chain_type": "ethereum",   // or "solana"
      "additional_signers": [ { "signer_id": "<key quorum id>" } ]
    }
  ]
}
```

The two chains are sent as two separate calls, so a rejection of one cannot reject the other.
For a user with no wallet on either chain, the two calls are open at Privy at the same time.

The response is the user object. The enclave merges its `linked_accounts` into the record it
already holds, then checks that a delegated wallet on that chain is now present. The merge can
be repeated without adding anything twice: a wallet is matched on its id, and an account that
has no id, such as an email or a wallet linked from outside, is added only when the record does
not already hold it.

| Chain | If the call fails, or the wallet comes back undelegated |
|---|---|
| Ethereum | When a request is waiting for the wallet, the request fails: a failed call returns Privy's status, and an undelegated wallet returns `500`. When the create was started in the background, it is logged and not started in the background again for 1 minute. |
| Solana | Logged. The request carries on without a Solana wallet, and the create is not tried again for 1 minute. |

This call carries no idempotency key. Duplicates are prevented inside one enclave by collapsing
concurrent creates for one user and chain into one.

### POST /v1/wallets

Privy docs: [Create wallet](https://docs.privy.io/api-reference/wallets/create)

Called from `postCreateWallet` in
[privy_wallet_manager.go](../privy-signer/privy_wallet_manager.go), for
`POST /api/v1/user/wallet`. It creates an additional Ethereum wallet that the user owns and Axal
can sign with.

```jsonc
{
  "chain_type": "ethereum",
  "external_id": "cm00000000000000000001-wealth_plan",
  "owner": { "user_id": "did:privy:cm00000000000000000001" },
  "additional_signers": [ { "signer_id": "<key quorum id>" } ]
}
```

| Field | Why it is set this way |
|---|---|
| `owner.user_id` | The user owns the wallet, so it is theirs and appears on their account. |
| `additional_signers` | Axal's key quorum, which is what lets the enclave sign with it. |
| `external_id` | `<DID subject>-<purpose>`. Privy limits it to 64 characters of `[a-zA-Z0-9_-]` and makes it write-once. It is how the wallet is found again. |

The call carries `privy-idempotency-key: wallet-create:<external_id>`
([Privy: Idempotency keys](https://docs.privy.io/api-reference/idempotency-keys)). Privy keeps
the key for 24 hours and, for this endpoint, replays a cached `4xx` or `5xx` to any retry with
the same key. A failed create is therefore never reported before the enclave has asked whether a
wallet exists under the external id.

From the response the enclave reads `id`, `address`, `chain_type`, `external_id`, `owner_id`,
`public_key` and `additional_signers`. A response without an `id` or `address` is treated as a
failure.

### GET /v1/wallets/{wallet_id}

Privy docs: [Get wallet](https://docs.privy.io/api-reference/wallets/get)

Called from `getWalletByExternalID` in
[privy_wallet_manager.go](../privy-signer/privy_wallet_manager.go). The enclave never calls this
with a wallet id. It passes `ext_wal_<external_id>` in the id's place, to ask whether a wallet
exists under an external id.

| Response | Meaning to the enclave |
|---|---|
| `200` | The wallet exists. It is used in place of creating one. |
| `404` | No wallet under that external id. Not an error: this is the normal answer the first time a purpose is requested. |
| Anything else | Passed to the caller as an error. |

It is called before a create, and again after a create that failed.

### GET /v1/wallets

Privy docs: [Get wallets](https://docs.privy.io/api-reference/wallets/get-all)

Called from `listUserWallets` in
[privy_wallet_manager.go](../privy-signer/privy_wallet_manager.go), with two query parameters:

```
GET /v1/wallets?user_id=did:privy:cm00000000000000000001&address=0xbbbb…0002
```

This is the ownership check on the signing path. A request names a wallet by address, and when
that address is not on the user's cached record the enclave asks Privy which of this user's
wallets sits at it. A wallet comes back only if Privy places it under that user.

The enclave reads `data[]` and takes the first wallet whose address matches the one asked for.
It does not follow `next_cursor`. It then requires Axal's key quorum among the wallet's
`additional_signers`, and the route's `chain_type`.

### POST /v1/wallets/{wallet_id}/rpc

Called from `executePrivySigningRequestForWallet` in
[privy_signing_manager.go](../privy-signer/privy_signing_manager.go). `{wallet_id}` is the Privy
wallet id the request's address resolved to. Every call carries the
[authorization signature](#the-authorization-signature).

Three methods are used. The body sent to Privy is the caller's `method` and `params`, with the
enclave's own fields (`privy_id`, `wallet_address`, `purpose`) removed.

| Method | Privy docs | Enclave routes | Body sent | Read from the response |
|---|---|---|---|---|
| `secp256k1_sign` | [secp256k1_sign](https://docs.privy.io/api-reference/wallets/ethereum/secp256k1-sign) | `…/user/signer/eth/secp256k1Sign`, `…/axal/signer/eth/secp256k1Sign` | `{"method":"secp256k1_sign","params":{"hash":"0x…"}}` | `data.signature`, `data.encoding` |
| `personal_sign` | [personal_sign](https://docs.privy.io/api-reference/wallets/ethereum/personal-sign) | `…/axal/signer/eth/personalSign` | `{"method":"personal_sign","params":{"message":"…","encoding":"utf-8"}}` (`encoding` is `utf-8` or `hex`) | `data.signature`, `data.encoding` |
| `signTransaction` | [signTransaction](https://docs.privy.io/api-reference/wallets/solana/sign-transaction) | `…/user/signer/solana/signTransaction`, `…/axal/signer/solana/signTransaction` | `{"method":"signTransaction","params":{"transaction":"<base64>","encoding":"base64"}}` | `data.signed_transaction`, `data.encoding` |

`signTransaction` signs and returns the transaction. It does not send it to the network. A `200`
with an empty `signed_transaction` is turned into a `500`.

## The authorization signature

Privy docs: [Authorization signatures](https://docs.privy.io/api-reference/authorization-signatures),
[Signing requests](https://docs.privy.io/controls/authorization-keys/using-owners/sign/overview),
[Implementing signing directly](https://docs.privy.io/controls/authorization-keys/using-owners/sign/direct-implementation)

Privy accepts an RPC call on a user's wallet from Axal because the call is signed by the key of
a quorum attached to that wallet. The enclave builds the signature in
[authorization_signature.go](../privy-signer/authorization_signature/authorization_signature.go):

1. Build the payload:

   ```jsonc
   {
     "version": 1,
     "method": "POST",
     "url": "https://api.privy.io/v1/wallets/<wallet_id>/rpc",
     "body": { /* the RPC body, exactly as sent */ },
     "headers": { "privy-app-id": "<app id>" }
   }
   ```

2. Canonicalize it as JSON (RFC 8785).
3. Sign the SHA-256 hash with ECDSA P-256. The key is the `delegated_actions_key` secret, a
   base64 PKCS#8 key with a `wallet-auth:` prefix.
4. Send the DER signature, base64 encoded, as `privy-authorization-signature`.

Only the RPC calls are signed. The other calls are sent with the app credentials alone.

## Not a Privy call: verifying a user's JWT

Privy docs: [Access tokens](https://docs.privy.io/authentication/user-authentication/access-tokens)

The enclave verifies a user's Privy access token itself, against the verification key held in
its secrets. It makes no request to Privy to do so. The checks are listed in
[ARCHITECTURE.md](ARCHITECTURE.md#user-routes-privy-jwt).

## Errors and rate limits

Privy docs: [API introduction, rate limits](https://docs.privy.io/api-reference/introduction)

Any response other than `200` is treated as an error, except the `404` described under
[GET /v1/wallets/{wallet_id}](#get-v1walletswallet_id). The enclave reads the `error` field of
Privy's body and returns it to its own caller as `{ "message": … }` with Privy's status code.

The enclave does not retry and does not back off. A `429` from Privy reaches the enclave's
caller as a `429`, and retrying is the caller's decision.

## Behaviour the enclave relies on that Privy's reference does not state

These come from running against Privy, as recorded in the enclave [README](../README.md). The
reference pages linked above do not state them. If one stops holding, the code named is what
breaks.

| Behaviour | Relied on by |
|---|---|
| `POST /v1/users/{user_id}/wallets` answers `200` and creates nothing when the user already holds an embedded wallet on that chain. | Purpose wallets use `POST /v1/wallets` for this reason. For the same reason, no Solana create is attempted for a user whose embedded Solana wallet is not delegated. |
| `GET /v1/wallets/ext_wal_<external_id>` returns the wallet carrying that external id. | `getWalletByExternalID`, the duplicate guard for purpose wallets. |
| A wallet created with `owner.user_id` appears in the user's `linked_accounts` as an embedded wallet at the next index, with `delegated: true`. | `accountForWallet`, which takes `wallet_index` from the user record. |
| That appearance can lag behind the create. | The same function returns the wallet with `wallet_index: -1` when the record has not caught up. |
| `linked_accounts` entries do not carry `external_id`. | The external id is copied from the wallet object onto the cached record. |

One more is assumed, and has not yet been run against Privy:

| Behaviour | Relied on by |
|---|---|
| Two `POST /v1/users/{user_id}/wallets` calls for one user, one for each chain, can be open at the same time and both succeed. | `GetUser` for a new user, and any other route called for a user with no wallets. If Privy rejects the Ethereum one, the request fails and the caller's retry creates the wallet. If it rejects the Solana one, the user comes back without a Solana wallet and the create is tried again after 1 minute. |

## Privy concepts behind this

| Concept | Privy docs |
|---|---|
| Signers: letting a server sign with a user's wallet | [Signers overview](https://docs.privy.io/wallets/using-wallets/signers/overview) |
| Adding a signer to a wallet the user already has | [Add signers](https://docs.privy.io/wallets/using-wallets/signers/add-signers) |
| Key quorums | [Key quorum overview](https://docs.privy.io/controls/key-quorum/overview) |
| Authorization signatures | [Authorization signatures](https://docs.privy.io/api-reference/authorization-signatures) |
| Idempotency keys | [Idempotency keys](https://docs.privy.io/api-reference/idempotency-keys) |
| REST API authentication | [REST API setup](https://docs.privy.io/basics/rest-api/setup) |

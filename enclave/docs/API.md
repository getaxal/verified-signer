# Enclave API

Wire contract for the enclave's HTTP API, as served through the host's VSOCK proxy.

This document covers the routes that changed for multi-wallet support, the wallet
provisioning route, and the Solana signing routes. For what the enclave *is*, see
[ARCHITECTURE.md](ARCHITECTURE.md); for caching behaviour, see the Caching section of the
[README](../README.md).

- [Conventions](#conventions)
- [Wallet selection](#wallet-selection)
- [GET /api/v1/user](#get-apiv1user)
- [POST /api/v1/user/wallet](#post-apiv1userwallet)
- [POST /api/v1/user/signer/eth/secp256k1Sign](#post-apiv1usersignerethsecp256k1sign)
- [POST /api/v1/axal/signer/eth/secp256k1Sign](#post-apiv1axalsignerethsecp256k1sign)
- [POST /api/v1/axal/signer/eth/personalSign](#post-apiv1axalsignerethpersonalsign)
- [Solana wallets](#solana-wallets)
- [POST /api/v1/user/signer/solana/signTransaction](#post-apiv1usersignersolanasigntransaction)
- [POST /api/v1/axal/signer/solana/signTransaction](#post-apiv1axalsignersolanasigntransaction)
- [HMAC reference](#hmac-reference)
- [Errors](#errors)

---

## Conventions

Every request sends `Content-Type: application/json` and an **`auth`** header. What goes
in `auth` depends on the route:

| Route group | `auth` contains |
|---|---|
| `/api/v1/user/**` | The user's Privy JWT |
| `/api/v1/axal/**` | `hex(HMAC_SHA256(sharedSecret, preimage))` — see [HMAC reference](#hmac-reference) |

Errors are always a single-field object, whatever the status:

```jsonc
{ "message": "requested wallet is not a delegated eth wallet for this user" }
```

Errors originating at Privy are passed through with Privy's own status code and message,
so a 4xx body may carry text this document does not list.

---

## Wallet selection

A user may hold several delegated EVM wallets — one per pot of money, so balances and PnL
can be tracked apart. **Every signing route therefore requires a `wallet_address`.**

- **Format.** Send lowercase, `0x`-prefixed hex: `0xabcdef0123456789abcdef0123456789abcdef01`.
  Comparison is case-insensitive, but the HMAC preimage assumes lowercase.
- **No default.** The enclave never infers a signer. A missing, empty, or malformed
  address is rejected before authentication runs.
- **No fallback.** The address must resolve to a delegated `ethereum` wallet belonging to
  the authenticated user — the JWT's user on `/user` routes, the `privy_id` in the body on
  `/axal` routes. An address that is unknown or belongs to someone else is rejected rather
  than served by a different wallet, because a signature from the wrong key produces a user
  operation that fails validation on chain.
- **Authenticated, not asserted.** On the Axal routes the address is part of the HMAC
  preimage, so a modified request body cannot redirect a signature to another of the user's
  wallets.

Addresses are the wire format rather than Privy wallet ids because an address can be
*verified* against the user's linked accounts. The enclave resolves the address to a Privy
wallet id internally and signs through `POST /v1/wallets/{wallet_id}/rpc`.

The Solana routes follow the same rules with a Solana address — see
[Solana wallets](#solana-wallets) for the two places they differ.

---

## GET /api/v1/user

Returns the authenticated Privy user with all of their wallets. It is safe to call at signup,
and safe to call again.

**Auth:** user Privy JWT.

### The four wallets

Every user is owed four wallets. This route creates whichever are missing before it answers,
so a `200` always carries all four.

| Wallet | Chain | `external_id` in the response |
|---|---|---|
| The user's eth wallet | `ethereum` | None |
| The user's Solana wallet | `solana` | None |
| The eth wealth plan wallet | `ethereum` | `<privy DID subject>-wealth_plan` |
| The Solana wealth plan wallet | `solana` | `<privy DID subject>-wealth_plan-solana` |

**Telling them apart.** A wealth plan wallet carries an `external_id`. The user's own wallet on
a chain carries none. Match on `chain_type` and `external_id`, not on the order of
`linked_accounts` or on `wallet_index`.

**If a wallet cannot be created, the call fails.** It returns the error from the create:
Privy's own status and message, or `500`. No user is returned. The wallets that were created
are kept, so calling again creates only what is still missing.

**Calling it twice is safe.** Requests for one user take turns inside the enclave. A second
call that arrives while the first is still creating wallets waits for it and returns the same
wallets. It never creates a second one.

One case returns `200` without a delegated Solana wallet: a user who already holds a Solana
wallet made without the enclave's signer. See [Solana wallets](#solana-wallets).

### Response `200`

```jsonc
{
  "id": "did:privy:cm00000000000000000001",
  "created_at": 1234567890,
  "linked_accounts": [
    {
      "id": "kx7p2m9q4w1e8r5t",      // privy wallet id
      "type": "wallet",
      "address": "0xaaaa000000000000000000000000000000000001",
      "chain_type": "ethereum",
      "wallet_index": 0,
      "delegated": true
    },
    {
      "id": "nb3v6c8x2z5l9k4j",
      "type": "wallet",
      "address": "0xbbbb000000000000000000000000000000000002",
      "chain_type": "ethereum",
      "wallet_index": 1,
      "delegated": true,
      "external_id": "cm00000000000000000001-wealth_plan"
    },
    {
      "id": "qd4h8s1f6g3j7k2l",
      "type": "wallet",
      "address": "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM",
      "chain_type": "solana",
      "wallet_index": 0,
      "delegated": true
    },
    {
      "id": "tz9w3r7y1u5i2o8p",
      "type": "wallet",
      "address": "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU",
      "chain_type": "solana",
      "wallet_index": 1,
      "delegated": true,
      "external_id": "cm00000000000000000001-wealth_plan-solana"
    }
  ],
  "mfa_methods": [],
  "has_accepted_terms": true,
  "is_guest": false
}
```

> **Changed.** `wallet_index` and `delegated` are now always present. They were previously
> tagged `omitempty`, which silently dropped `wallet_index` for wallet 0 and `delegated`
> when false — so wallet 0 read as having no index at all. `external_id` is new and appears
> only on wallets that carry one.

`linked_accounts` also carries non-wallet accounts such as email. `address` is shared
between both kinds, so filter on `chain_type` before treating an entry as a wallet.

---

## POST /api/v1/user/wallet

Provisions an additional delegated EVM wallet for the authenticated user and returns it.

`GET /api/v1/user` now provisions the `wealth_plan` wallets itself, on both chains. This route
is kept for callers that still use it: asking it for `wealth_plan` returns the same eth wallet
`GET /api/v1/user` reports. It creates eth wallets only.

**Auth:** user Privy JWT.

### Request

```jsonc
{ "purpose": "wealth_plan" }
```

| Field | Type | Notes |
|---|---|---|
| `purpose` | string | Required. `^[a-z][a-z0-9_-]{0,31}$` — lowercase, no dots. |

Wallets are named by **purpose, not HD index**. Privy's server API treats `wallet_index`
as read-only on the wallet it returns — only its client SDK can pin an index — so an index
parameter would name something the enclave cannot honour. The purpose maps to a stable
Privy external id of `<privy DID subject>-<purpose>`, which is what identifies the wallet
on every later call. The charset is narrower than it looks because that external id is
restricted to `[a-zA-Z0-9_-]` and capped at 64 characters.

### Response `200`

The created wallet, in the same shape as a `linked_accounts` entry:

```jsonc
{
  "id": "nb3v6c8x2z5l9k4j",
  "type": "wallet",
  "address": "0xbbbb000000000000000000000000000000000002",
  "chain_type": "ethereum",
  "wallet_index": 1,
  "delegated": true,
  "external_id": "cm00000000000000000001-wealth_plan"
}
```

`delegated: true` is asserted before the wallet is returned rather than assumed — a wallet
created without the enclave's signer attached would serve user-initiated signing and fail
every Axal-initiated one.

### Repeat calls are safe

**Asking twice for the same purpose returns the same wallet.** A duplicate wallet is not a
failed request that can be retried away; it is a second address that may already have
received money. Four guards stack, so none has to be perfect alone:

| Guard | Covers | Scope |
|---|---|---|
| One request per user at a time | A second request for the same purpose waits, then finds the wallet the first one made | This enclave |
| Read-before-create | The user already holds a wallet with that external id | This enclave |
| `GET /v1/wallets/ext_wal_<external_id>` | A wallet exists under the external id, whatever the user record shows | Across instances |
| `privy-idempotency-key` + unique `external_id` | Retries this process never sees | Across instances |

The third guard is the only one that does not depend on Privy echoing `external_id` back
inside `linked_accounts`, which is why it is worth an extra round trip. It is also what makes
a create error safe to doubt: Privy caches `4xx` and `5xx` responses against the idempotency
key and **replays them for 24 hours**, so a create that failed on the way back would
otherwise answer every retry with the same cached error while the wallet it made sits
unused. The external id — unique per app — is the durable duplicate guard, not the
idempotency key.

### Upstream endpoint

The wallet is created on Privy's wallet API, `POST /v1/wallets`, with `owner` set to the
user and the enclave's key quorum attached as an `additional_signer`:

```jsonc
{
  "chain_type": "ethereum",
  "external_id": "cm00000000000000000001-wealth_plan",
  "owner": { "user_id": "did:privy:cm00000000000000000001" },
  "additional_signers": [ { "signer_id": "<delegated actions key id>" } ]
}
```

Not `POST /v1/users/{user_id}/wallets`. That endpoint provisions the embedded wallet a user
does not yet have and answers `200` **without creating anything** for a chain type the user
already holds, so requests for a second wallet succeeded while minting nothing. Owner and
additional signer are distinct roles and both matter: the user owns the wallet, so it is
theirs and appears on their account, while the quorum is what authorises Axal-initiated
signing on `POST /v1/wallets/{id}/rpc`. Passing the quorum as `owner_id` instead would take
the wallet away from the user.

### These are real embedded wallets

The created wallet lands on the user's record at the next HD index, with
`delegated: true`, `connector_type: "embedded"` and `user_can_sign: true` — the same shape as
their wallet at index 0. `owner_id` is a key quorum Privy derives from `owner.user_id`, and it
is the same quorum that owns wallet 0. The user holds the wallet, sees it through their client
SDK and can sign with it; Axal can sign through the attached quorum.

`wallet_index` and `delegated` come from `linked_accounts`, since a wallet object carries
neither. **That read is eventually consistent** — usually immediate, but observed to lag past
the end of the request that created the wallet. When it lags, the response carries
`wallet_index: -1`, meaning "this wallet has an index, but the record had not supplied it yet".
It is never `0`, which would name the user's primary wallet. Identify a wallet by `id`,
`address` or `external_id`, not by index.

`external_id` is **not** echoed inside `linked_accounts`, so the response carries it over from
the wallet object.
### Signing with one

`POST /api/v1/user/sign/*` names a wallet by address. Because a purpose wallet is absent from
the user record, an address that is not found there is resolved with
`GET /v1/wallets?user_id=<privy id>&address=<address>`, and the resolved wallet is cached on the
user so the next signature for it is a cache hit. Wallet 0 still resolves from the record with
no lookup.

That query is also the **ownership check**, and scoping it to `user_id` is the whole point.
Resolving by address means an authenticated user can name any address in the app, so whose
wallet it is must be answered by Privy's own ownership graph — the wallet's owner quorum
resolving to this user — rather than inferred. The returned address is re-checked against the
one asked for, so a widened filter cannot substitute a different wallet.

Three assertions guard every wallet that is returned or signed with:

| Assertion | Without it |
|---|---|
| Privy lists the wallet under this `user_id` | An authenticated user could name any address in the app and be signed for |
| Axal's quorum is among its `additional_signers`, on `ethereum` | The wallet serves user-initiated signing and fails every Axal-initiated one, silently |
| If it carries an `external_id`, that id is one this enclave assigned to **this** user | Another user's purpose wallet would be accepted if the ownership filter ever widened |

The third is deliberately conditional. Wallet 0 carries no `external_id`, so requiring one would
refuse the user's own wallet whenever it had to be resolved this way. Provisioning applies the
stronger form — the id must be present and must be this user's — because it derives that id
from the authenticated user before asking Privy for anything.

The wallet is also written into the user cache before this call returns, so a caller that
provisions a wallet and immediately signs with it will find it.

### Ordering

Privy requires a wallet at HD index 0 to exist before creating one at a higher index. This
route reads the user first, which creates wallet 0 if it is missing, so there is no
ordering requirement on the caller.

---

## POST /api/v1/user/signer/eth/secp256k1Sign

Signs a 32-byte hash with a wallet the authenticated user holds. Used for user-initiated
actions — deposits, withdrawals, trades.

**Auth:** user Privy JWT.

### Request

```jsonc
{
  "method": "secp256k1_sign",
  "params": { "hash": "0x..." },
  "wallet_address": "0xbbbb000000000000000000000000000000000002"
}
```

| Field | Type | Notes |
|---|---|---|
| `method` | string | Required. Must be `"secp256k1_sign"`. |
| `params.hash` | string | Required. The hash to sign. |
| `wallet_address` | string | **Required.** Must be a delegated eth wallet of the JWT's user. |

> **Changed.** `wallet_address` is new and required. A request without it is rejected with
> `400`; there is no wallet-0 default.

### Response `200`

```jsonc
{ "method": "secp256k1_sign", "data": { "signature": "0x...", "encoding": "hex" } }
```

---

## POST /api/v1/axal/signer/eth/secp256k1Sign

Signs a 32-byte hash on Axal's initiative — rebalancing, reward claiming, disbursements.
No user session exists for these, so the caller names the user.

**Auth:** HMAC over the [3-part preimage](#hmac-reference).

### Request

```jsonc
{
  "privy_id": "did:privy:cm00000000000000000001",
  "method": "secp256k1_sign",
  "params": { "hash": "0x..." },
  "wallet_address": "0xbbbb000000000000000000000000000000000002"
}
```

| Field | Type | Notes |
|---|---|---|
| `privy_id` | string | Required. The user whose wallet signs. |
| `method` | string | Required. Must be `"secp256k1_sign"`. |
| `params.hash` | string | Required. |
| `wallet_address` | string | **Required.** Must be a delegated eth wallet of `privy_id`. |

> **Changed.** `wallet_address` is new and required, **and the HMAC preimage changed with
> it.** A request carrying the old 2-part preimage is rejected.

### Response `200`

```jsonc
{ "method": "secp256k1_sign", "data": { "signature": "0x...", "encoding": "hex" } }
```

---

## POST /api/v1/axal/signer/eth/personalSign

Signs an EIP-191 personal message with a wallet the named user holds.

**Auth:** HMAC over the [personal-sign preimage](#hmac-reference).

### Request

```jsonc
{
  "privy_id": "did:privy:cm00000000000000000001",
  "method": "personal_sign",
  "params": { "message": "…", "encoding": "utf-8" },
  "wallet_address": "0xbbbb000000000000000000000000000000000002",
  "purpose": "account_link"
}
```

| Field | Type | Notes |
|---|---|---|
| `privy_id` | string | Required. |
| `method` | string | Required. Must be `"personal_sign"`. |
| `params.message` | string | Required. Up to 16 KiB decoded. |
| `params.encoding` | string | Required. `"utf-8"` or `"hex"`. |
| `wallet_address` | string | Required. Was already required on this route. |
| `purpose` | string | Required. `^[a-z][a-z0-9_.-]{0,63}$`. |

The request contract is unchanged, but the route now resolves `wallet_address` against
**all** of the user's delegated wallets. It previously accepted only the first one, so it
would have rejected every wallet beyond wallet 0.

Callers remain responsible for any use-case-specific message or challenge validation before
requesting a signature. Raw messages and signatures are not logged.

### Response `200`

```jsonc
{ "method": "personal_sign", "data": { "signature": "0x...", "encoding": "hex" } }
```

---

## Solana wallets

Each user has two delegated Solana wallets, both with the enclave's key quorum attached as an
additional signer:

| Wallet | What it is | How it appears in `linked_accounts` |
|---|---|---|
| The user's Solana wallet | Their Privy embedded wallet on `solana` | `chain_type: "solana"`, `delegated: true`, no `external_id` |
| The Solana wealth plan wallet | An additional wallet, named by its tag | `chain_type: "solana"`, `delegated: true`, `external_id: "<privy DID subject>-wealth_plan-solana"` |

### Provisioning

`GET /api/v1/user` creates both. The user's Solana wallet is created through
`POST /v1/users/{user_id}/wallets` with `chain_type: "solana"` and the quorum in
`additional_signers`. The wealth plan wallet is created the way the eth one is, through
`POST /v1/wallets` with the user as owner. There is no separate route to call.

**Only `GET /api/v1/user` creates them.** An existing user gets both the first time
`GET /api/v1/user` is called for them after this ships.

| Route | A missing eth wallet is | A missing Solana wallet is |
|---|---|---|
| `GET /api/v1/user` | Created before the response | Created before the response |
| `POST /api/v1/user/wallet` | Created before the response | Left alone |
| eth signing routes | Not created. The request is refused with `400`. | Left alone |
| Solana signing routes | Left alone | Not created. The request is refused with `400`. |

**Signing routes never create a wallet.** An eth signature therefore never waits while a Solana
wallet is created, or the other way round. A caller needs a wallet's address before it can
sign with it, and `GET /api/v1/user` is the only route that returns one, so call it for a user
before their first signature.

**A Solana wallet that cannot be created fails `GET /api/v1/user`.** The call returns the
create's error and no user. Call it again: the wallets that were created are kept, and only
the missing one is asked for.

**One case returns `200` with no delegated Solana wallet of the user's own:**

| Case | What happens |
|---|---|
| The user already holds an embedded Solana wallet **without** the quorum attached (`delegated: false`) | Nothing is created in its place, and nothing is retried. Privy's create does nothing for a chain type the user already holds, and attaching a signer to an existing wallet needs its owner's authorization, so the user has to delegate it from the client app. Once they have, signing works straight away. Their Solana wealth plan wallet is still created, because it is a new wallet. |

A wallet the user linked from outside, such as Phantom, is not an embedded wallet. Privy does
not hold its key, so it is never signed with and does not stop an embedded one being created.

### Selection

The signing routes take a required `wallet_address`, resolved exactly as on the eth routes:
no default, no fallback, and it must be a delegated wallet of the authenticated user. Two
differences follow from the address format:

- **Case sensitive.** A Solana address is base58, where case is part of the value. Send it
  exactly as `linked_accounts` reports it; it is compared byte for byte and is **not**
  lowercased in the HMAC preimage.
- **One chain per route.** A Solana route only resolves `solana` wallets and an eth route
  only `ethereum` ones, whatever address is sent.

An address not found on the cached record as a delegated Solana wallet is resolved with
`GET /v1/wallets?user_id=<privy id>&address=<address>` under the same three assertions as an
eth wallet — Privy lists it under this user, the quorum is among its signers on `solana`, and
any `external_id` is this user's. This is what makes a wallet signable as soon as the user
delegates it, while the cached record still says `delegated: false`.

---

## POST /api/v1/user/signer/solana/signTransaction

Signs a Solana transaction with a wallet the authenticated user holds. The transaction is
**signed and returned, not broadcast** — submitting it to the network is the caller's step.

**Auth:** user Privy JWT.

### Request

```jsonc
{
  "method": "signTransaction",
  "params": {
    "transaction": "AQAAAAAAAAAA…",   // base64 serialized transaction
    "encoding": "base64"
  },
  "wallet_address": "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"
}
```

| Field | Type | Notes |
|---|---|---|
| `method` | string | Required. Must be `"signTransaction"`. `signAndSendTransaction` is rejected. |
| `params.transaction` | string | Required. The serialized transaction, standard base64 with padding. Up to 4096 bytes decoded. |
| `params.encoding` | string | Required. Must be `"base64"`. |
| `wallet_address` | string | **Required.** Base58, case sensitive. Must be a delegated solana wallet of the JWT's user. |

The transaction is passed to Privy as sent; the enclave checks that it is base64 and within
the size bound, and does not parse it. In particular it does not check that the wallet is one
of the transaction's signers — build the transaction so that it is. Whatever Privy answers is
passed through.

### Response `200`

```jsonc
{
  "method": "signTransaction",
  "data": {
    "signed_transaction": "AQAAAAAAAAAA…",   // base64, with this wallet's signature filled in
    "encoding": "base64"
  }
}
```

---

## POST /api/v1/axal/signer/solana/signTransaction

Signs a Solana transaction on Axal's initiative. No user session exists for these, so the
caller names the user. Signed and returned, not broadcast.

**Auth:** HMAC over the [`signTransaction` preimage](#hmac-reference).

### Request

```jsonc
{
  "privy_id": "did:privy:cm00000000000000000001",
  "method": "signTransaction",
  "params": {
    "transaction": "AQAAAAAAAAAA…",
    "encoding": "base64"
  },
  "wallet_address": "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"
}
```

| Field | Type | Notes |
|---|---|---|
| `privy_id` | string | Required. The user whose wallet signs. |
| `method` | string | Required. Must be `"signTransaction"`. |
| `params.transaction` | string | Required. Standard base64 with padding, up to 4096 bytes decoded. |
| `params.encoding` | string | Required. Must be `"base64"`. |
| `wallet_address` | string | **Required.** Base58, case sensitive. Must be a delegated solana wallet of `privy_id`. |

### Response `200`

The same shape as the user route.

---

## HMAC reference

`auth` on the Axal routes is `hex(HMAC_SHA256(sharedSecret, preimage))`. Fields are joined
with `:`. On the eth routes the wallet address is **lowercased** before joining; on the
Solana route it is **not**.

### `secp256k1Sign`

```
hash + ":" + privyId + ":" + walletAddress
```

> **Changed** from `hash + ":" + privyId`. The wallet is part of the preimage so that it is
> authenticated rather than merely asserted: without it, anyone able to modify the body in
> flight could redirect a signature to another of the user's wallets. There is one accepted
> form — a request computed over the old 2-part preimage does not validate.

### `personalSign`

```
method + ":" + purpose + ":" + encoding + ":" + lower(walletAddress) + ":" + hex(sha256(message)) + ":" + privyId
```

The message is hashed rather than included, so no raw message reaches an HTTP header or a
log line.

### Solana `signTransaction`

```
transaction + ":" + privyId + ":" + walletAddress
```

The `secp256k1Sign` preimage with the transaction where the hash is, so one helper signs for
both routes — with one exception:

- `walletAddress` is used **as sent, not lowercased**. Base58 is case sensitive, so folding
  the case would give two different keys the same preimage. A helper that lowercases the
  wallet itself produces a signature this route rejects.
- `transaction` is the base64 **string** exactly as it appears in `params.transaction`.

A signature for one route cannot validate on the other despite the shared shape: the last
field is an EVM address on one and a Solana address on the other, and no string is both.

For the body

```jsonc
{
  "privy_id": "did:privy:cm00000000000000000001",
  "method": "signTransaction",
  "params": { "transaction": "YSBzZXJpYWxpemVkIHNvbGFuYSB0cmFuc2FjdGlvbg==", "encoding": "base64" },
  "wallet_address": "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"
}
```

and the shared secret `test-secret`, `auth` is
`31af3b4ea851e0769b545f2dcd2180299dad86b57edf1cb98bf4be5bc8d0b5c5`. That value is pinned by a
test, so it changes only if the preimage does.

---

## Errors

| Status | `message` | Meaning |
|---|---|---|
| `401` | `Unauthorized user` | No `auth` header on a `/user` route. |
| `401` | `Unauthorized User` | JWT invalid, expired, or not for this app. |
| `401` | `Missing HMAC signature` | No `auth` header on an `/axal` route. |
| `401` | `Unauthorized User - Invalid HMAC` | HMAC did not verify against the expected preimage. |
| `400` | `tx data is invalid` | Malformed body, wrong `method`, missing `hash`, or missing/malformed `wallet_address` on a `secp256k1Sign` route. On a Solana `signTransaction` route: wrong `method` or `encoding`, a `transaction` that is not base64, is empty or is over the size bound, or a missing/malformed `wallet_address`. |
| `400` | `signing data is invalid` | The same, for `personalSign` — including an unsupported encoding or an empty or oversized message. |
| `400` | `wallet request is invalid` | Malformed body or invalid `purpose` on the wallet route. |
| `400` | `purpose is invalid` | The purpose cannot form a valid Privy external id. |
| `400` | `requested wallet is not a delegated eth wallet for this user` | The address is unknown, undelegated, on another chain, or belongs to a different user. |
| `400` | `requested wallet is not a delegated solana wallet for this user` | The same, on a Solana route — including an address that differs from the user's wallet only in case, and a user whose Solana wallet has not been delegated. |
| `500` | `Internal Server Error` | Privy call failed, a created wallet came back undelegated, or Privy answered a Solana signing request without a signed transaction. |
| Privy's status | Privy's message | `GET /api/v1/user` could not create one of the user's four wallets. Call it again. |

A rejected signing request never produces a signature — there is no partial success and no
substitute wallet.

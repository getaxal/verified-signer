# Solana signing: backend integration

The enclave can now sign Solana transactions with a user's delegated Solana wallet. This is
what the backend needs to call it. The full wire contract is in [API.md](API.md); this page
is the part that concerns you.

If you already call `POST /api/v1/axal/signer/eth/secp256k1Sign`, the Solana route works the
same way, with three differences:

| | eth `secp256k1Sign` | Solana `signTransaction` |
|---|---|---|
| What you send | a 32-byte hash | a whole serialized transaction, base64 |
| Wallet address | `0x…` hex, lowercased | base58, **case sensitive, never lowercased** |
| What you get back | a signature | the transaction, signed |

The enclave signs. It does not broadcast: sending the signed transaction to the network is
your step.

## 1. Find the user's Solana wallet

`GET /api/v1/user` returns the user's wallets in `linked_accounts`. The Solana wallet is the
entry with `chain_type: "solana"` and `delegated: true`:

```jsonc
{
  "id": "qd4h8s1f6g3j7k2l",
  "type": "wallet",
  "address": "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM",
  "chain_type": "solana",
  "wallet_index": 0,
  "delegated": true
}
```

`address` is what you pass as `wallet_address` when signing. Keep it exactly as returned.

Two things to know:

- **The wallet is created by this call, and only by this call.** A user with no Solana wallet
  gets one when `GET /api/v1/user` is called for them, and the response carries it. That
  includes existing users, once this ships. No other route creates it: a Solana signing
  request for a user who has no Solana wallet is refused. So call `GET /api/v1/user` for a
  user before their first Solana signature.
- **There are two Solana wallets in the response.** The user's own Solana wallet has no
  `external_id`. The Solana wealth plan wallet has
  `external_id: "<privy DID subject>-wealth_plan-solana"`. Pick by `external_id`, not by
  position in the list.
- **This route takes the user's Privy JWT.** No HMAC route returns a user's wallets, so store
  the Solana address the same way you store the eth one.

The call fails if a wallet could not be created. See
[When a Solana wallet cannot be created](#when-a-solana-wallet-cannot-be-created). One kind of
user comes back with no delegated Solana wallet of their own. See
[When there is no Solana wallet of the user's own](#when-there-is-no-solana-wallet-of-the-users-own).

## 2. Sign on Axal's initiative

`POST /api/v1/axal/signer/solana/signTransaction`

Headers: `Content-Type: application/json`, and `auth` carrying the HMAC described below.

```jsonc
{
  "privy_id": "did:privy:cm00000000000000000001",
  "method": "signTransaction",
  "params": {
    "transaction": "<base64 serialized transaction>",
    "encoding": "base64"
  },
  "wallet_address": "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"
}
```

| Field | Rule |
|---|---|
| `privy_id` | The user whose wallet signs. |
| `method` | Must be `"signTransaction"`. |
| `params.transaction` | Standard base64 **with padding** (not base64url). At most 4096 bytes once decoded. |
| `params.encoding` | Must be `"base64"`. |
| `wallet_address` | Required. Must be a delegated Solana wallet of `privy_id`. |

The enclave does not parse the transaction, so it does not check that `wallet_address` is one
of its signers. Build the transaction so that it is.

### The HMAC

Same secret and same algorithm as the eth route, and the same three-part preimage, with the
transaction where the hash was:

```
auth = hex( HMAC_SHA256( sharedSecret, transaction + ":" + privyId + ":" + walletAddress ) )
```

- `transaction` is the base64 string exactly as you put it in `params.transaction`.
- `walletAddress` is exactly as you put it in `wallet_address`. **Do not lowercase it.**

That second point is the one place an existing helper can break. The eth preimage uses a
lowercased address. If your helper lowercases the wallet itself, it will produce a signature
the enclave rejects with `401` for Solana. Pass the address through untouched.

### Check your implementation

With the shared secret `test-secret` and this body:

```jsonc
{
  "privy_id": "did:privy:cm00000000000000000001",
  "method": "signTransaction",
  "params": { "transaction": "YSBzZXJpYWxpemVkIHNvbGFuYSB0cmFuc2FjdGlvbg==", "encoding": "base64" },
  "wallet_address": "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"
}
```

the preimage is

```
YSBzZXJpYWxpemVkIHNvbGFuYSB0cmFuc2FjdGlvbg==:did:privy:cm00000000000000000001:9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM
```

and `auth` must be

```
31af3b4ea851e0769b545f2dcd2180299dad86b57edf1cb98bf4be5bc8d0b5c5
```

To reproduce it from a shell:

```bash
printf '%s' 'YSBzZXJpYWxpemVkIHNvbGFuYSB0cmFuc2FjdGlvbg==:did:privy:cm00000000000000000001:9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM' \
  | openssl dgst -sha256 -hmac 'test-secret' -hex
```

The transaction in this example is placeholder bytes, not a real transaction. It is only
there to check the HMAC. The enclave has a test pinned to these same values.

### The response

```jsonc
{
  "method": "signTransaction",
  "data": {
    "signed_transaction": "<base64 serialized transaction, signed>",
    "encoding": "base64"
  }
}
```

`signed_transaction` is the transaction you sent with this wallet's signature filled in.
Broadcast it yourself.

## 3. Sign on the user's initiative

`POST /api/v1/user/signer/solana/signTransaction`

The same request without `privy_id`, and with the user's Privy JWT in `auth` instead of an
HMAC. The user is taken from the JWT, and `wallet_address` must be one of their delegated
Solana wallets. The response is the same.

```jsonc
{
  "method": "signTransaction",
  "params": { "transaction": "<base64 serialized transaction>", "encoding": "base64" },
  "wallet_address": "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"
}
```

## When a Solana wallet cannot be created

`GET /api/v1/user` fails if it cannot create one of the user's wallets, on either chain. It
returns the create's error (Privy's status and message, or `500`) and no user.

Call it again. The wallets that were created are kept, so the next call asks Privy only for
the one that is still missing.

## When there is no Solana wallet of the user's own

One case returns `200` with no delegated Solana wallet that is the user's own:

| What you see | Why | What to do |
|---|---|---|
| A `solana` entry with `delegated: false` and no `external_id` | The user already had a Solana wallet, made without the enclave's signer attached. The enclave cannot attach it. | The user has to delegate the wallet from the client app. Once they have, signing works straight away. |

A Solana signing request with that wallet is rejected with `400` and
`requested wallet is not a delegated solana wallet for this user`. The user's Solana wealth
plan wallet is still created and can be signed with.

Eth signing is not affected by any of this. Signing routes never create a wallet, so an eth
signature does not wait on a Solana wallet being created.

## Errors

Every error body is `{ "message": "…" }`.

| Status | `message` | Meaning |
|---|---|---|
| `401` | `Missing HMAC signature` / `Unauthorized user` | No `auth` header. |
| `401` | `Unauthorized User - Invalid HMAC` | The HMAC does not match. Check the preimage against the example above. A lowercased wallet address is the likely cause. |
| `401` | `Unauthorized User` | The JWT is invalid or expired (user route). |
| `400` | `tx data is invalid` | Wrong `method` or `encoding`, a transaction that is not padded standard base64, is empty or is over 4096 bytes, a missing or malformed `wallet_address`, or a missing `privy_id` on the Axal route. Checked before the HMAC. |
| `400` | `requested wallet is not a delegated solana wallet for this user` | The address is not this user's, is not delegated, differs in case from the real one, or is not a Solana wallet. |
| `500` | `Internal Server Error` | The call to Privy failed, or Privy returned no signed transaction. |

An error that starts at Privy is passed through with Privy's own status and message, so a
`4xx` can carry text that is not in this table.

A rejected request never produces a signature, and the enclave never signs with a different
wallet from the one you named.

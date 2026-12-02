# Request flows

This page shows what happens inside the enclave, step by step, for the two things it does:
getting a user their wallets, and signing. There is one diagram for each case, including the
cases where something is already there, something is missing, or a call fails.

For how the enclave is put together, see [ARCHITECTURE.md](ARCHITECTURE.md). For the HTTP
contract, see [API.md](API.md).

## Contents

| Flow | Case |
|---|---|
| [Wallets](#wallets-get-user) | [A new user](#a-new-user) |
| | [The signer on every wallet](#the-signer-on-every-wallet) |
| [Wallet edge cases](#wallet-edge-cases) | [An existing user with eth wallets and no Solana wallets](#an-existing-user-with-eth-wallets-and-no-solana-wallets) |
| | [A wallet cannot be created](#a-wallet-cannot-be-created) |
| | [What happens to one first wallet](#what-happens-to-one-first-wallet) |
| | [What happens to one wealth plan wallet](#what-happens-to-one-wealth-plan-wallet) |
| | [Two requests for the same user at once](#two-requests-for-the-same-user-at-once) |
| | [Other cases](#other-cases) |
| [Signing](#signing) | [A signing request](#a-signing-request) |
| | [A wallet the user does not hold on that chain](#a-wallet-the-user-does-not-hold-on-that-chain) |

## How to read the diagrams

**Sequence diagrams** read from top to bottom. Each column is one participant.

| Mark | Meaning |
|---|---|
| Solid arrow | A request |
| Dashed arrow | The answer to a request |
| Red dashed arrow | An answer that is an error |
| Yellow box | Work a participant does on its own |
| Red box | Where a call stops and fails |

The column headed "Privy" stands for calls made to Privy through the enclave's Privy service.
The caller reaches the router through the host, which is left out.

**Flowcharts** follow one wallet through its decisions. A yellow diamond is a decision. A green
box is a good ending, and a red box is a failure.

The images are generated from the `.dot` files in [diagrams/](diagrams/). After editing one,
run `diagrams/render.sh`. It needs Graphviz.

## Wallets: GET /user

Every user is owed four wallets, and `GET /user` is the only route that creates all of them:

| Wallet | Chain | Tag in the response (`external_id`) |
|---|---|---|
| First wallet | Ethereum | None |
| First wallet | Solana | None |
| Wealth plan wallet | Ethereum | `<user id>-wealth_plan` |
| Wealth plan wallet | Solana | `<user id>-wealth_plan-solana` |

### A new user

![GET /user for a new user: the router verifies the JWT, the user service takes the user's lock, reads the user, creates the two first wallets together, looks up and creates the two wealth plan wallets together, reads the user again, writes the record and answers with four wallets](diagrams/wallets-new-user.png)

| Step | What happens | Calls to Privy |
|---|---|---|
| 1 | The router verifies the JWT and takes the user's id from it. | None |
| 2 | The user is not in the cache, so the user service takes this user's lock and reads the user. | 1 |
| 3 | The two first wallets are created at the same time. | 2, together |
| 4 | Each wealth plan wallet is looked up by its tag. Neither exists. | 2, together |
| 5 | Each wealth plan wallet is created. | 2, together |
| 6 | The user is read again, to take the new wallets' HD indexes from Privy's record. | 1 |
| 7 | The record is written to the cache with all four wallets, and the lock is given back. | None |

The first wallets come before the wealth plan wallets because Privy will not create a user's
second wallet on a chain before their first exists. Calls that are made together count once
towards the time the request takes, so a new user costs five round trips to Privy in a row.

After this, `GET /user` for the same user is answered from the cache with no call to Privy.

### The signer on every wallet

Every wallet the enclave creates is asked for with the same signer: Axal's key quorum, whose
id comes from `key_id` in the Privy secret. That one signer on all four wallets is what lets
the enclave sign with any of them using its one authorization key.

| Wallet | Created through | Signer asked for | How it is checked after the create |
|---|---|---|---|
| First wallet, Ethereum | `POST /v1/users/{id}/wallets` | Axal's key quorum | The user's record must show a delegated wallet on the chain. |
| First wallet, Solana | `POST /v1/users/{id}/wallets` | Axal's key quorum | The same. |
| Wealth plan wallet, Ethereum | `POST /v1/wallets` | Axal's key quorum | The wallet must list Axal's key quorum among its signers. |
| Wealth plan wallet, Solana | `POST /v1/wallets` | Axal's key quorum | The same. |

The two checks are not equally strict. A wealth plan wallet is checked against the exact signer
id, because Privy's wallet object lists a wallet's signers. A first wallet is checked through
the `delegated` flag on the user's record, which says the wallet has a signer and does not say
which.

## Wallet edge cases

### An existing user with eth wallets and no Solana wallets

This is every user from before Solana, on their first `GET /user` afterwards. They hold an
eth wallet and an eth wealth plan wallet, and nothing on Solana.

![GET /user for an existing eth user: the eth wallet is on the record and is not created, the Solana first wallet is created, the eth wealth plan wallet is found at Privy and kept, the Solana wealth plan wallet is created](diagrams/wallets-existing-eth-user.png)

| Wallet | Before | What the call does | Calls to Privy |
|---|---|---|---|
| First wallet, Ethereum | Exists | Nothing. It is on the user's record. | None |
| First wallet, Solana | Missing | Creates it. | 1 create |
| Wealth plan wallet, Ethereum | Exists | Finds it at Privy by its tag and keeps it. Nothing is created. | 1 lookup |
| Wealth plan wallet, Solana | Missing | Looks it up, finds nothing, creates it. | 1 lookup, 1 create |

The eth wealth plan wallet has to be looked up because Privy's user record does not carry the
tag. The lookup is what tells the enclave the wallet already exists, so that it is never made
twice.

A user who has an eth wallet but no eth wealth plan wallet goes the same way, except that the
eth wealth plan wallet is created too.

### A wallet cannot be created

If any of the four wallets cannot be created, the call fails. It returns the error from the
create and no user. What was created is kept, so the next call makes only the rest.

The diagram shows a new user whose Solana first wallet fails, and then the caller's retry.

![GET /user where the Solana first wallet fails: the eth wallet is kept on the cached record, the wealth plan wallets are not started, and the caller gets the create's error. On the retry only the Solana wallet and the wealth plan wallets are created, and the caller gets four wallets](diagrams/wallets-create-fails.png)

What happens depends on which wallet failed:

| What fails | Kept from that call | What the caller gets | What the retry asks Privy for |
|---|---|---|---|
| A first wallet | The other first wallet, if it was made | The create's error | The first wallet that failed, then both wealth plan wallets |
| A wealth plan wallet | Both first wallets, and the other wealth plan wallet if it was made | The create's error | Only the wealth plan wallet that failed |

The error is Privy's own status and message when Privy refused the create, and `500` when the
call could not be made or the wallet came back unusable.

A first wallet that fails stops the call before the wealth plan wallets are started. A wealth
plan wallet needs the first wallet on its chain, so there is nothing to gain by going on.

### What happens to one first wallet

Each of the two first wallets goes through this, at the same time as the other.

![One first wallet: if the record already shows a delegated untagged wallet on the chain, nothing is done. On Solana, a user who already holds a wallet made without Axal's signer gets nothing created. Otherwise the wallet is created with Axal's signer, and the call fails if Privy answers with an error or the wallet comes back without the signer](diagrams/first-wallet.png)

| Ending | Effect on `GET /user` |
|---|---|
| Nothing to do | Carries on |
| The wallet is on the record | Carries on |
| Nothing is created, and the wallet is returned as `delegated: false` | Carries on, and answers `200`. The Solana routes refuse to sign with that wallet. |
| Privy answered the create with an error | Fails with Privy's status and message |
| The wallet came back without Axal's signer | Fails with `500` |

### What happens to one wealth plan wallet

Each of the two wealth plan wallets goes through this, at the same time as the other.

![One wealth plan wallet: if the record shows the tag, nothing is done. Otherwise it is looked up at Privy by its tag. A lookup error fails the call. A 404 leads to a create, and a failed create leads to one more lookup before the call fails. A wallet that is found or made must be the user's, on the right chain, with Axal's signer](diagrams/wealth-plan-wallet.png)

Three rules keep a second wallet from ever being made for one tag:

| Rule | Why |
|---|---|
| The lookup comes before every create. | The user's record cannot show that a wallet exists, because Privy does not list the tag there. |
| A lookup that fails is a failure, not "no wallet". | Reading an outage as "no wallet" would lead to a create beside a wallet that exists. |
| A create that fails is followed by one more lookup. | A create can land at Privy and still come back as an error, and Privy replays that error for 24 hours against the same idempotency key. |

### Two requests for the same user at once

The second request waits. It is not refused, and it does not create anything.

![Two GET /user requests for one user: A takes the user's lock and creates the wallets, B waits and sends nothing to Privy, A writes the record and answers, then B takes the lock, finds nothing missing in the cache and answers with the same four wallets](diagrams/wallets-two-requests.png)

| | Request A | Request B |
|---|---|---|
| Takes the user's lock | At once | After A gives it back |
| Calls to Privy | All of them | None |
| Answer | `200`, four wallets | `200`, the same four wallets |

Requests for different users do not wait on each other. A signature for a user who is already
in the cache takes no lock, so it does not wait either.

### Other cases

| Case | What happens |
|---|---|
| The user already holds a Solana wallet made without Axal's signer | No Solana first wallet is created: Privy will not make a second, and only the user's own client can add the signer. `GET /user` answers `200` with that wallet shown as `delegated: false`. Their Solana wealth plan wallet is still created, because it is a new wallet. |
| Privy's user record has not caught up with a wallet that was just made | The wallet is returned with `wallet_index: -1`. Its address, id and tag are right, and it can be signed with. The index appears once the cached record is refreshed. |
| The cached record has expired (2 hours) | The next `GET /user` reads the user again. The first wallets are on Privy's record. Each wealth plan wallet is found by its tag with one lookup, and nothing is created. |
| The caller gives up before the answer | The enclave does not stop. It finishes creating the wallets and caches them, so the caller's retry is answered from the cache. |
| Privy is slow | The host gives a request 20 seconds, and each call to Privy can take up to 30. A request that runs over is cut off at the host. Nothing is lost, for the reason in the row above. |

## Signing

### A signing request

![A signing request passing from the caller to the router, the signing service, the user service and the Privy service, with the Privy service's calls to Privy, and the signature returning the same way](diagrams/signing-request.png)

The steps, and the status each one fails with, are in
[ARCHITECTURE.md](ARCHITECTURE.md#life-of-a-signing-request).

Signing only reads. It never creates a wallet, on its own chain or the other one. A caller
needs a wallet's address before it can sign with it, and `GET /user` is the only route that
returns one, so call `GET /user` for a user before their first signature.

### A wallet the user does not hold on that chain

This is what a signing request gets when the address is not one of the user's delegated
wallets on the route's chain. It covers a user who has not had `GET /user` called for them
yet, an address that belongs to someone else, and a wallet on the other chain.

![A signing request for a wallet the user does not hold: the user service reads the user, does not find the address among their delegated wallets, asks Privy for the user's wallets at that address, gets none, and refuses. Nothing is created and the caller gets 400](diagrams/signing-no-wallet.png)

| | |
|---|---|
| Status | `400` |
| Message | `requested wallet is not a delegated eth wallet for this user`, or the same with `solana` |
| Wallets created | None |
| Signing calls to Privy | None |

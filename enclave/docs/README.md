# Enclave documentation

| Page | Read it for |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | How the enclave works: the three services and how they are connected, how a request flows, what is checked before signing, where secrets come from, how it is built and run, and the limits of the design. |
| [FLOWS.md](FLOWS.md) | A diagram for each request flow: getting a user's wallets, signing, and the edge cases, such as an existing user with no Solana wallets, a wallet that cannot be created, and two requests at once. |
| [API.md](API.md) | The HTTP contract: every route, its request and response, the HMAC preimages and the errors. |
| [PRIVY_ENDPOINTS.md](PRIVY_ENDPOINTS.md) | Every Privy endpoint the enclave calls, with links to Privy's documentation. |
| [SOLANA_BACKEND.md](SOLANA_BACKEND.md) | Backend integration notes for Solana signing, with a worked HMAC example. |

The host process on the other side of the vsock is documented in
[host/docs/ARCHITECTURE.md](../../host/docs/ARCHITECTURE.md).

## Diagrams

The pages embed PNG images from [diagrams/](diagrams/). Each one is generated from the `.dot`
file of the same name, which is the file to edit. To rebuild the images:

```bash
./diagrams/render.sh                     # all of them
./diagrams/render.sh system-context.dot  # one
```

The script needs [Graphviz](https://graphviz.org/download/) (`brew install graphviz`, or
`sudo apt-get install graphviz`). Commit a `.dot` and its `.png` together. The host's diagram
has the same script in `host/docs/diagrams/`.

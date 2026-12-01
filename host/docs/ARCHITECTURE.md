# Host architecture

The host is the process that runs on the parent EC2 instance, beside the Nitro Enclave. An
enclave has no network interface: its only link to anything is a vsock connection to its parent.
The host is that link. It runs four proxies and nothing else.

It holds no secrets, makes no decisions about requests and has no configuration file.

What the enclave does with the traffic is described in the
[enclave architecture](../../enclave/docs/ARCHITECTURE.md).

## Terms

| Term | Meaning here |
|---|---|
| vsock | The socket family a Nitro Enclave and its parent instance use to talk to each other. An address is a context id (CID) and a port. |
| CID | Context id. The parent instance is CID 3. The enclave is launched as CID 5. |
| IMDS | The EC2 instance metadata service at `169.254.169.254`, which hands out the instance role's temporary credentials. |

## Where it sits

![The host's HTTP proxy carrying requests into the enclave, and its three forwarders carrying the enclave's traffic out to Privy, Secrets Manager and instance metadata](diagrams/host-proxies.png)

Green arrows are vsock hops between the enclave and the host. Blue arrows are network hops. The four
boxes labelled "Host" are one process.

The diagrams on this page are generated from the `.dot` files in [diagrams/](diagrams/). After editing one,
run `diagrams/render.sh` to rebuild its PNG. It needs Graphviz.

## The four proxies

All four are started by [cmd/main.go](../cmd/main.go), with these values written into the code.

| Listens on | Forwards to | Kind | Used for |
|---|---|---|---|
| vsock port 50001 | `secretsmanager.us-east-2.amazonaws.com:443` | Byte forwarder | The enclave reads its secrets at startup |
| vsock port 50002 | `api.privy.io:443` | Byte forwarder | Every call the enclave makes to Privy |
| TCP port 8080 | Enclave CID 5, vsock port 50003 | HTTP proxy | Callers reaching the enclave's API |
| vsock port 50004 | `169.254.169.254:80` | Byte forwarder | The enclave fetches the instance role's credentials at startup |

Changing a port, the region or the enclave's CID means editing `cmd/main.go`. The other side has
to change with it: the ports in the enclave's `config.yaml`, and the CID in the scripts under
[enclave-scripts/](../../enclave-scripts/).

### Outbound: the byte forwarders

`NewVsockProxy` in [common/vsock/proxy/proxy.go](../../common/vsock/proxy/proxy.go) accepts a
connection on a vsock port, opens a TCP connection to the target, and copies bytes in both
directions until one side closes. It does not parse what it carries. The target's hostname is
resolved on the host, once per connection.

For Secrets Manager and Privy the enclave runs TLS through this pipe and verifies the server's
certificate for the hostname it expects. The host carries ciphertext, and cannot put another
server in the target's place.

The instance metadata forwarder carries plain HTTP. The credentials that pass through it are
this instance's own role credentials.

### Inbound: the HTTP proxy

`InitSimpleHTTPToVsockProxy` in [network/proxy.go](../network/proxy.go) is an HTTP server on
port 8080, on all interfaces. For each request it:

1. builds a new request with the same method, path, query, headers and body;
2. sends it to the enclave over a new vsock connection;
3. copies the enclave's status, headers and body back to the caller.

| Setting | Value |
|---|---|
| Read timeout | 20 seconds |
| Write timeout | 20 seconds |
| Idle timeout | 60 seconds |
| Timeout on the call to the enclave | 30 seconds |

| Failure | Response to the caller |
|---|---|
| The forwarded request cannot be built | `500` with the error text |
| The enclave cannot be reached, or does not answer | `502` with the error text |

The proxy has no TLS, no authentication, no path filtering and no rate limiting. Every path is
forwarded, including the enclave's health and attestation routes. Who can reach port 8080 is
decided by the network around the instance, and who may sign is decided by the enclave.

## What the host can see and do

| | Can the host do it? |
|---|---|
| Read API requests and responses, including user JWTs, HMAC values, hashes, transactions and signatures | Yes. They pass through as plain HTTP. |
| Drop, delay or repeat an API request | Yes. |
| Change an Axal request without the enclave noticing | No. The HMAC covers what is signed, the user and the wallet. |
| Read or change traffic to Privy or Secrets Manager | No. It can drop or delay it. |
| Read instance metadata traffic | Yes. |
| Read the enclave's memory | No. |
| Read the enclave's console output | Only when the enclave runs in debug mode. |

What follows from this for the system as a whole is set out under
[Limits of the current design](../../enclave/docs/ARCHITECTURE.md#limits-of-the-current-design)
in the enclave's architecture page.

## Running it

The host needs Linux with vsock support, which a Nitro parent instance has, and a Go toolchain.
On other operating systems the vsock calls return "not implemented".

The scripts in `host/` manage the process. They can be run from any directory.

| Script | What it does |
|---|---|
| `run.sh` | Builds the host into `bin/verified-signer-host` and starts it in the background. Logs go to `log/host.log`, the process id to `log/app.pid`. It fails, and stops the host again, if a proxy could not bind its port. |
| `status.sh` | Reports whether the process is running and whether the HTTP proxy accepts connections, and prints the last log lines. Exits with 1 if either is not so. |
| `logs.sh` | Prints the last 50 lines of the log. It takes a line count, or `-f` to follow. |
| `stop.sh` | Stops the process named in the pid file, and its children. |
| `common.sh` | Settings and helpers shared by the others. |

**Start the host before the enclave.** At boot the enclave fetches credentials and secrets
through the metadata and Secrets Manager forwarders, and exits if it cannot reach them.

The host is the same in every environment. The enclave is built and started with the scripts in
[enclave-scripts/](../../enclave-scripts/), on the same machine. The whole sequence is under
[Deploying](../../README.md#deploying) in the repository README.

## When a proxy fails

A forwarder that cannot bind its vsock port logs the error and stops. A forwarder whose accept
call returns an error does the same. The HTTP proxy logs a failed start in the same way.

In each case the host process keeps running, because `main` only sleeps after starting the
proxies.

- **At startup**, `run.sh` reads the log for these errors and treats any of them as a failed
  start.
- **Later on**, nothing notices. `status.sh` checks the process and the HTTP port, and cannot see
  a vsock forwarder that has stopped accepting. Check `log/host.log` when the enclave cannot
  reach something.

## Code map

| Path | Responsibility |
|---|---|
| `host/cmd/main.go` | Starts the four proxies. |
| `host/network/proxy.go` | The HTTP proxy, and thin wrappers around the byte forwarders. |
| `common/vsock/proxy/proxy.go` | The byte forwarders. |
| `common/network/` | The HTTP client that dials vsock in place of TCP, used by the HTTP proxy. |
| `common/vsock/` | A vendored copy of `mdlayher/vsock`. |
| `host/*.sh` | Process management. |

`InitTcpToVsockProxy` in `host/network/proxy.go` is a raw TCP-to-vsock forwarder that nothing
calls.

The host is its own Go module, `github.com/getaxal/verified-signer/host`, and uses `common`
through a `replace` directive pointing at `../common`.

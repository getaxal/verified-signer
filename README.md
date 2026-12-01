# Axal Verified Signer Service
Axal leverages Trusted Execution Environments (TEEs) to handle yield automations for users while maintaining self-custody. More information available on the [docs site](https://docs.axal.com).

This is a service that handles the signatures for transactions on behalf of users using privy's delegated signing (session keys).
In order to ensure that we do not maliciously sign transactions and our strategies follow a set of user-defined rules, we verify every signature request with a TEE. This way, we can manage the users money without committing any malicious signatures. The enclave repository will be open sourced.

It is broken down into 3 sections, common, enclave and host. To run them, see [Deploying](#deploying).

### 1. Common 

This is a set of common libraries used by both the host and the enclave. These are not meant to be run as a service themselves. 

### 2. Enclave

This is the code that will be running inside the enclave. It consists of 2 logical parts, the privy signer and the transaction verifier. 

The privy signer is a service that sends transaction signature requests to the privy backend to sign after they have been verfied by the verifier. It does so through a secure HTTPS connection, which the host cannot intercept due to TLS encryption.

The transaction verifier verifies traits in the transaction to ensure that the transactions are safe and represent the users interests. These include safeguards to guard user funds. The verifier gets up to date information of onchain events through RPC feeds (in HTTPS)

The enclave is documented in [enclave/docs](/enclave/docs/README.md): its
[architecture](/enclave/docs/ARCHITECTURE.md), with diagrams of how it connects to the host,
Privy and AWS, its [HTTP API](/enclave/docs/API.md) and the
[Privy endpoints it calls](/enclave/docs/PRIVY_ENDPOINTS.md). There is more in the enclave's
[README](/enclave/README.md).


### 3. Host
The host simply provides APIs Axals strategy backend to call. This allows for communication with the TEE as the host will proxy any requests to the backend via VSOCK. This is still a temporary solution, we will in future initiate the backend connection with HTTPs to ensure the host cannot see or tamper with any requests.

The host is documented in [host/docs/ARCHITECTURE.md](/host/docs/ARCHITECTURE.md).

## Deploying

The host and the enclave run together on one Nitro-enabled EC2 instance: the host as an ordinary
process, the enclave beside it. An instance runs one environment at a time.

```bash
./host/run.sh                          # once per instance, before the enclave
./enclave-scripts/deploy.sh staging    # or dev, or prod
```

The scripts can be run from any directory.

### What differs between environments

| | dev | staging | prod |
|---|---|---|---|
| Command | `deploy.sh dev` | `deploy.sh staging` | `deploy.sh prod` |
| Secrets the enclave reads | `dev/axal`, `dev/privy` | `staging/axal`, `staging/privy` | `prod/axal`, `prod/privy` |
| Enclave mode | Debug | Debug | Production |
| Enclave logs | `enclave-scripts/enclave-logs/console.log` | `enclave-scripts/enclave-logs/console.log` | None |
| Docker build | Uses the cache | Uses the cache | No cache |
| Attestation PCRs | All zeros | All zeros | The image's measurements |
| Expired user JWTs | Accepted | Rejected | Rejected |

The host is the same in every environment.

`deploy.sh` also accepts `local`, which behaves like dev. In that environment the enclave takes
its AWS credentials and its HMAC key from `config.yaml` instead of the instance role.

### Before the first deploy

Do these once per instance.

1. **Tools.** The instance needs Nitro Enclaves enabled, with `nitro-cli`, Docker, Go 1.24 or
   newer, and `curl`. The scripts call `nitro-cli` through `sudo`.
2. **Enclave resources.** The enclave is given 2 vCPUs and 512 MiB. The Nitro Enclaves allocator
   (`/etc/nitro_enclaves/allocator.yaml`) has to reserve at least that.
3. **IAM role.** The instance role needs `secretsmanager:GetSecretValue` on the environment's
   two secrets, in `us-east-2`.
4. **Secrets.** `<environment>/axal` and `<environment>/privy` must exist in AWS Secrets Manager.
   Their fields are listed in the
   [enclave architecture](/enclave/docs/ARCHITECTURE.md#configuration-and-secrets).
5. **Configuration.** Create `enclave/config.yaml`. It is not in the repository, and it is copied
   into the enclave image:

   ```yaml
   environment: staging        # dev, staging or prod
   ports:
     aws_secret_manager_vsock_port: 50001
     privy_api_vsock_port: 50002
     router_vsock_port: 50003
     ec2_creds_vsock_port: 50004
   ```

   The four ports are the ones the host listens on, set in
   [host/cmd/main.go](/host/cmd/main.go).
6. **Network.** The host serves the enclave's API on port 8080, on every interface, with no
   authentication of its own. Limit who can reach that port with the instance's security group.

### Running a deploy

1. Start the host, unless `./host/status.sh` shows it running:

   ```bash
   ./host/run.sh
   ```

   The enclave reads its secrets through the host when it boots, so the host comes first.

2. Deploy the enclave, naming the environment:

   ```bash
   ./enclave-scripts/deploy.sh staging
   ```

`deploy.sh` does this, in order:

1. Checks that `environment` in `enclave/config.yaml` is the environment you named, and that the
   host is running. If either check fails, nothing is built and nothing is stopped.
2. Builds the Docker image, then the enclave image (`enclave-scripts/signer.eif`). An enclave that
   is already running keeps serving during the build.
3. Stops the running enclave and starts the new one.
4. Waits about a minute for the enclave to answer its health route through the host. If it does
   not answer, the script exits with an error.

The first check is what keeps a production configuration from being started in debug mode:
`deploy.sh dev` refuses to run against a `config.yaml` that says `prod`.

To check a deploy yourself:

```bash
curl http://localhost:8080/api/v1/health/ping     # {"message":"pong from tee"}
./enclave-scripts/status.sh
```

### Deploying a new version

```bash
git pull
./enclave-scripts/deploy.sh staging
```

The host needs a restart only when `host/` or `common/` changed:

```bash
./host/stop.sh && ./host/run.sh
```

While the host is down the enclave cannot reach Privy or its callers. It does not need to be
redeployed afterwards.

### Logs

| Log | File | Command |
|---|---|---|
| Enclave console (dev and staging only) | `enclave-scripts/enclave-logs/console.log` | `./enclave-scripts/logs.sh -f` |
| Last build, with the image's measurements | `enclave-scripts/enclave-logs/build.log` | |
| Deploy history | `enclave-scripts/enclave-logs/deploy.log` | |
| Host | `host/log/host.log` | `./host/logs.sh -f` |

Both `logs.sh` scripts print the last 50 lines by default, and take a line count or `-f`.

### Status and stopping

| Command | What it does |
|---|---|
| `./enclave-scripts/status.sh` | Shows whether the enclave is running, in which mode, and whether its API answers. Exits with 1 if not. |
| `./enclave-scripts/stop.sh` | Stops the enclave and its console logger. |
| `./host/status.sh` | Shows whether the host is running and listening. Exits with 1 if not. |
| `./host/stop.sh` | Stops the host. |

### What debug mode means for dev and staging

- **The console is readable on the instance.** Everything the enclave prints goes to
  `console.log`. At startup the enclave prints the configuration it loaded, which includes the
  HMAC key, the Privy app secret and the Privy authorization key. On dev and staging those are
  therefore on the instance's disk. The scripts create the log readable by its owner and group
  only.
- **Attestation cannot be checked.** A debug-mode enclave reports PCRs of all zeros, so its
  attestation documents say nothing about which image is running.

### What production mode means for prod

- **There are no enclave logs.** If a production deploy fails, deploy the same commit to staging
  to see why.
- **The image's measurements are printed during the deploy** and kept in `build.log`. Those are
  the PCR values a verifier compares an attestation document against. `deploy.sh prod` warns if
  the working tree has uncommitted changes, because the image then matches no commit.

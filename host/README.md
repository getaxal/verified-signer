# verified-signer-service

The host is the process on the parent EC2 instance that proxies traffic between the Nitro Enclave
and everything outside it. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Start it with `./run.sh`, before the enclave. The deployment steps are under
[Deploying](../README.md#deploying) in the repository README.

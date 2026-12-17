# Public portfolio deployment

Use a dedicated Linux VM with Docker Engine, Compose v2 and OpenSSL.
The template works on Oracle Cloud or another Docker host. It creates no
cloud resources. Check quota, regional capacity, public IPv4, storage,
network costs and the Always Free label before provisioning. Building Rust
can require more memory than serving the compiled binary.

## Network and first launch

1. Point a DNS A record at the VM. Add an AAAA record only if IPv6 works.
   Allow incoming TCP 80 and 443 in both the cloud network and host firewall.
   Restrict SSH to the operator's address. Keep PostgreSQL, Redis, the runner
   and the test mailbox off the public network.
2. Check out the reviewed revision on the VM. From the repository root run
   the following commands, substituting your public hostname. Use a clean
   shell without exported service secrets that could override Compose.

```sh
cd deploy
sh setup.sh lab.example.org
docker compose --env-file .env -f compose.yaml config --quiet
docker compose --env-file .env -f compose.yaml up --build -d
docker compose --env-file .env -f compose.yaml ps
```

The setup script creates `deploy/.env` with mode 0600 and refuses to
replace it. Back it up securely. Never commit it, print resolved Compose
configuration in CI, or share the Docker socket. Keep a distinct Compose
project and volumes for each environment. The database init script creates
an unprivileged login on first boot. Check for initialization errors before
reusing an existing volume.

3. Caddy obtains and renews certificates when the public hostname resolves
   and the challenge can reach the VM. After startup check the boundary.

```sh
origin=https://lab.example.org
curl -fsS "$origin/health"
curl -fsS -X POST -H 'X-Demo-Run: 1' "$origin/demo/replay"
curl -fsS -X POST -H 'X-Demo-Run: 1' "$origin/demo/logout"
curl -sS -o /dev/null -w '%{http_code}\n' "$origin/api/v1/admin/users"
```

Expect a health response, two six-step traces ending in 401, and a 404 on
the admin URL. Test both scenarios in the browser. The team vote calculator
is a browser-only illustration. Real incident decisions require the private
API and reauthentication.

## Isolation and operations

Caddy serves the files in `site/` and proxies only the two fixed POST paths
and health. Its public network is separate from the internal data network.
The Rust `showcase` command exposes a dedicated router. Each run signs in a
random ordinary user and exercises the actual Axum handlers, PostgreSQL and
Redis inside the service. No visitor supplies credentials, upstream URLs,
permissions or IDs. The runner returns method-independent paths, HTTP status
codes and timing only. It refuses bootstrap credentials.

Each process admits two concurrent jobs and twelve starts per rolling
minute before hashing. NAT and shared limits can make a busy demo unavailable.
Configure upstream abuse protection before promoting the link. Keep the
private identity API and Mailpit on a separate host or private network.

The runner cleans up fixture accounts and refresh rows after a run. A crash
may leave synthetic data behind. Revocation audit entries remain. Monitor
disk space, container restarts and certificates. Plan volume replacement
for a disposable demo, retaining any audit history required by policy.
Never mount real identity data into the demo.

Run `docker compose --env-file .env -f compose.yaml stop` to take it offline.
For upgrades back up the database and Caddy volume, review migrations, then
rebuild from the reviewed commit. Restoring a previous image alone cannot
undo SQL migrations. Preserve the encryption keys and migration history.

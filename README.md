# UCAM Discovery

Network asset inventory and guided camera management, with **Quick / Detailed Nmap
profiles**, timestamped identification evidence and stale-port tracking.

This is an independent development repository based on
[ioctlsg/UCAM](https://github.com/ioctlsg/UCAM) at commit `f8bee76`, with upstream
history and the MIT licence retained. It does **not** update an existing UCAM
installation automatically.

> **Status:** discovery unit tests, disposable-database/API checks and a real Nmap
> test against a local mock server passed. Browser rendering, real-camera accuracy
> gains, the optional LAN networking mode and the full inherited E2E suite have
> **not** been verified for this fork. This is not a claim of production readiness.

## What is different from UCAM?

| Feature | UCAM Discovery |
|---|---|
| Scan selection | Quick or Detailed, selected per job in the UI/API |
| Detailed profile | Top 1,000 TCP ports, T4 timing, service detection and conditional OS detection |
| Identification scripts | `http-title`, `http-server-header`, `ssl-cert`, `rtsp-methods` |
| Evidence | Timestamped JSON in asset details and the authenticated asset API |
| Freshness | Older port observations marked `stale`; current unknown OS clears the old guess |
| Deployment defaults | Separate `ucam-discovery` Compose project; UI at `127.0.0.1:8081` |
| Optional LAN access for scanner | Linux host-network overlay for the worker only |

The inherited application includes searchable/subnet-grouped inventory, CSV export,
operator-owned asset metadata, camera suggestions, a credential vault, and explicit
Hikvision ISAPI / Axis VAPIX enrichment, syslog and NTP workflows. Camera suggestions
are not verified identity: an operator must select a vendor before its engine runs.

It supplements vendor tools; it does not implement firmware upgrades, password resets,
video/codec configuration or tender-compliance certification. ONVIF WS-Discovery is
**not implemented**. An ontology engine is an optional external consumer, not a service
started by this stack; see [agent/ontology foundations](docs/AGENTICS.md).

## Quick start — new, separate installation

Requires Docker Engine and the Docker Compose plugin. Linux is recommended for
scanner network access. Scan only networks you own or are authorized to assess.

```bash
git clone https://github.com/ioctlsg/UCAM-Discovery.git
cd UCAM-Discovery
cp .env.example .env
```

**Before starting**, edit `.env`:

- Set new `POSTGRES_PASSWORD`, `SECRET_KEY` and `ADMIN_PASSWORD` values; do not use
  the example credentials. A random hexadecimal database password avoids URI
  delimiter issues in the Compose connection string.
- Set `ADMIN_USERNAME` as required. The admin account is seeded only when absent;
  editing `.env` later does not reset an existing account's password.
- Set `VAULT_KEY` if you need stored camera credentials. It must be a Fernet key
  (URL-safe base64 encoding of 32 random bytes). Back it up securely; changing or
  losing it prevents decryption of existing vault entries.
- Check that the Docker subnet below does not overlap your LAN, VPN or camera networks.

Optional deployment variables may be added to `.env`:

| Variable | Default | Purpose |
|---|---|---|
| `WEB_BIND` | `127.0.0.1` | Web listener address; loopback is local access only |
| `WEB_PORT` | `8081` | Web port, separate from an existing UCAM on 8080 |
| `DOCKER_SUBNET` | `192.168.223.0/24` | Private Docker bridge network |

Then start and inspect the new stack:

```bash
docker compose config --quiet
docker compose up -d --build
docker compose ps
```

Open **http://127.0.0.1:8081** on the Docker host. Sign in using the admin values
from your new `.env`. For access from another computer, explicitly set `WEB_BIND`
to the host's LAN IP and configure appropriate firewall access. The bundled web
server uses HTTP; use an HTTPS reverse proxy before sending credentials over an
untrusted network. Do not expose this administration interface directly to the Internet.

The default project creates separate volumes and does not import old UCAM records.
Do not reuse production volumes, production credentials or an existing project's name
for this experimental installation.

## Scan workflow and profiles

1. Open **Scans** and enter an IPv4 address or CIDR (`/16` through `/32`). Networks
   larger than `/24` are split into `/24` tasks; a smaller range stays a single task.
2. Select **Quick** or **Detailed** and start the scan.
3. Browse **Assets**. Open an asset's details and expand **Latest discovery evidence**.
4. For exact camera model/firmware, explicitly select its vendor and use the existing
   credentialed enrichment workflow. Nmap alone does not establish exact camera identity.

| Behaviour | Quick | Detailed |
|---|---|---|
| TCP port coverage | `SCAN_PORTS`, default `top-100` | `top-1000` |
| Timing | `SCAN_TIMING`, default `3` | `4` |
| Service/version probing | `-sV` on discovered open ports | Same |
| OS fingerprinting | `-O` if `SCAN_OS=true` and raw sockets available | Same |
| Explicit NSE scripts | None | Four identification scripts listed above |
| Script timeout | Not applicable | `30s` |

Both profiles retain the upstream discovery phase: ARP for directly connected
networks, ICMP echo and TCP SYN probes for routed targets, with a TCP-connect
fallback when raw sockets are unavailable. Only discovered hosts proceed to port
scanning. OS guesses below `OS_MIN_ACCURACY` (default 70) are hidden.

**Detailed is not identical to Zenmap's `nmap -T4 -A -v`.** It does not enable
traceroute or the broad default NSE script set. `-v` adds output, not detection
probes; T4 is faster timing, not inherently more accurate. Scripts run only when
applicable to the detected services, so not every device yields every field.

### Important limits

- No UDP port scan or ONVIF discovery. A host missed during discovery remains missed.
- Docker bridge networking limits direct LAN ARP/MAC visibility. Even host networking
  cannot retrieve MAC addresses across routers.
- An absent response is not proof a device is powered off; firewalls and sleeping
  devices affect results. Nmap OS confidence is not a guarantee of correctness.
- Detailed scans are more active and may take longer. Pilot them on a small authorized
  set before scanning fragile devices or large networks.
- Evidence is a **latest-only snapshot**, not an immutable history. Script text is
  untrusted network data, displayed as text, and bounded to limit stored output.
- `stale` means a previous port observation was not renewed by the latest successful
  scan, **not** proof the port is closed. Different profiles cover different ports.
- Raw script evidence is available in asset details/API; the inherited CSV export is
  not a full evidence export. Camera configuration is a separate, explicit workflow.

See [discovery implementation and verification notes](docs/DISCOVERY.md).

## Optional Linux LAN-visible scanner

The default bridge mode is retained. On a trusted Linux scanner host, an optional
overlay gives only the worker host-network access, improving same-LAN ARP visibility:

```bash
docker compose -f docker-compose.yml -f docker-compose.lan.yml config --quiet
docker compose -f docker-compose.yml -f docker-compose.lan.yml up -d --build
```

This requires a Compose version supporting `!reset`. Check the configuration command
before starting. The overlay publishes PostgreSQL and Redis on **loopback only** at
`127.0.0.1:15432` and `127.0.0.1:16379`; ensure those ports are available. Do not expose
Redis publicly. Host networking broadens scanner access; it does not change the web
listener's `WEB_BIND`. Docker Desktop behaviour differs, and this overlay's runtime
LAN discovery has not been verified here.

## Database upgrades

Fresh databases run all files in `db/init/` automatically. Existing volumes do **not**
rerun initialization SQL.

For a separate test installation already containing the upstream schema through
`08-camera-hints.sql`, back up the database, stop its API/worker, apply
[`09-discovery.sql`](db/init/09-discovery.sql) with `psql -v ON_ERROR_STOP=1`, then
start the updated API/worker. The migration is idempotent. Older schemas need their
missing preceding migrations too. Do not point this fork at your live UCAM database.

## API examples

Endpoints are under `/api`, authenticated by login JWT or scoped API token.
Creating a scan requires the `scan` scope for API tokens. Example request body for
`POST /api/scans`:

```json
{"target": "192.168.1.0/24", "profile": "detailed"}
```

Omitting `profile` selects `quick`; unknown values are rejected.

- `GET /api/scans` and `GET /api/scans/{id}` include the saved profile.
- `GET /api/assets/{id}` includes `discovery_evidence`, `discovery_checked_at` and
  port observations with state and `last_job_id`.
- `GET /api/assets/export` retains the inventory CSV export.

FastAPI's `/docs` is on the internal API service; the default web proxy forwards
`/api/`, not `/docs`. See [API routes](api/app/routers) for other endpoints.

## Tests and verification

Run the discovery unit tests without containers or camera access:

```bash
python3 -m unittest discover -s tests -p 'test_discovery*.py' -v
```

For the real-Nmap localhost mock test, build an isolated worker image and run with
external networking disabled (the build itself requires package downloads):

```bash
docker build -t ucam-discovery-worker-test ./worker
docker run --rm --network none \
  -e PYTHONPATH=/repo/worker \
  -v "$PWD:/repo:ro" \
  ucam-discovery-worker-test python /repo/tests/discovery_nmap_smoke.py
```

The disposable-database check is in
[`tests/discovery_db_check.py`](tests/discovery_db_check.py). It writes synthetic
records: run it **only against a disposable initialized database**, never production.

Verified for the initial implementation:

- 10 discovery unit tests.
- Fresh PostgreSQL schema initialization and repeat application of migration 09.
- Worker evidence storage, stale-port marking, OS clearing and port reappearance.
- API profile validation/storage/list/detail, evidence responses and rollup SQL.
- Real Nmap service detection and HTTP-title evidence against a localhost mock.
- Python/JavaScript syntax, Compose configuration and Git whitespace checks.

**Not verified:** browser rendering, full image-build/deployment workflow, real-camera
accuracy improvement, LAN overlay runtime, or full inherited end-to-end coverage.
The inherited `tests/e2e_syslog.py` still hardcodes port **8080** and **`ucam-*`**
container names. Do not run it unchanged against this fork or alongside live UCAM;
its target configuration must first be adapted for an isolated test stack.

## Architecture and provenance

```text
Web UI (nginx, host port 8081) -> API (FastAPI) -> PostgreSQL
                                      |
                               Redis job queue -> Worker (Celery/Nmap/vendor APIs)
```

The default Compose stack has five services: `web`, `api`, `worker`, `db`, `redis`.
Syslog/NTP changes retain the inherited verification gates and explicit apply workflow;
scanning does not apply camera configuration. Keep credentials and `.env` files out of
Git, protect the vault key and database backups, and review adapter support for each
model/firmware before bulk changes.

Upstream: [UCAM](https://github.com/ioctlsg/UCAM), built on
[IPAsset](https://github.com/ioctlsg/IPAsset) and
[hikvision-syslog](https://github.com/ioctlsg/hikvision-syslog).
Licence: [MIT](LICENSE).

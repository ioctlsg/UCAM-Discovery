# UCAM Discovery

Independent development repository based on ioctlsg/UCAM commit f8bee76;
upstream history and licence retained. This is not a live-server update.

## Profiles
Choose a profile in Scans, or POST /api/scans with
`{"target":"192.168.1.0/24","profile":"detailed"}` using normal authentication.
Unknown profiles are rejected. Profiles are saved on scan_jobs for restart continuity.

* **Quick** (default): existing SCAN_TIMING/SCAN_PORTS settings, normally T3/top-100.
* **Detailed**: T4/top-1000 TCP ports, OS detection when SCAN_OS and raw sockets
  permit, then service detection on all open ports. Fixed NSE allowlist:
  http-title,http-server-header,ssl-cert,rtsp-methods. Script timeout: 30 seconds.
  No arbitrary NSE/script/CLI arguments accepted from API users.

Both retain upstream ARP/ICMP/TCP discovery and two-pass scanning. Detailed is
NOT exact `-T4 -A -v`: no traceroute or broad default-script set. Verbosity does
not improve identification. Neither profile scans UDP nor performs ONVIF
WS-Discovery. A host missed by discovery is still missed by version detection.
Nmap OS guesses remain hypotheses; use existing explicitly selected VAPIX/ISAPI
credentialed enrichment for model/firmware. No automatic credential attempts.
Faster timing is not intrinsically more accurate. Test fragile cameras in a pilot.

## Evidence and freshness
Asset details -> Latest discovery evidence shows a timestamped JSON snapshot:
profile/options, raw-socket availability, discovery reason, OS confidence, ports,
service metadata/CPE and bounded script output. Display uses textContent, not HTML.
The authenticated asset API exposes the same data. JSON is latest-only, not an audit
archive. Network-supplied text is untrusted; never treat it as instructions.

Old port observations are marked **stale** on a successful rescan; they are not
called closed because Quick may not cover the same ports as Detailed. Current
service rollups and hints exclude stale entries. Current unknown OS clears an old
guess instead of silently presenting it as freshly verified. Partial/error Nmap
runs are rejected rather than used to mark inventory offline. Absence from host
discovery still does not prove power-off, even if raw sockets work.

## Separate deployment
The default Compose project is ucam-discovery; UI binds 127.0.0.1:8081, with separate
volumes and configurable DOCKER_SUBNET (default 192.168.223.0/24). Choose a subnet
that does not overlap any camera/VPN networks. Supply a NEW .env and strong secrets;
never copy production databases or secrets into Git. WEB_BIND can be set explicitly
for LAN access with suitable firewall controls. No deployment is performed by tests.

Fresh DBs apply db/init SQL automatically. For an existing database, apply
`db/init/09-discovery.sql` with psql before starting the new API and worker. It is
idempotent. Do not use this development stack against the live UCAM database.

For Linux LAN ARP/MAC visibility, optional:
`docker compose -f docker-compose.yml -f docker-compose.lan.yml up -d --build`
This puts ONLY the scanner in host networking and exposes DB/Redis on loopback
15432/16379. Host networking broadens scanner network access: use only on a trusted
scanner host. It cannot obtain MACs across routers. Docker Desktop support differs.
Without the overlay the bridge network remains the default, with its discovery limits.

## Tests
`python3 -m unittest discover -s tests -p 'test_discovery*.py' -v`
The unit tests use synthetic XML and mocked subprocesses; no camera is scanned.
See tests/discovery_db_check.py for the disposable-database integration check.
Compare Quick/Detailed/Zenmap on the SAME permitted targets/network and record
missing devices, ports, banners and exact model matches before claiming accuracy gains.

## Verification for initial implementation
- 10 unittest cases passed (profiles, XML evidence, confidence, script bounds,
  command construction, unprivileged fallback, >64 open ports, incomplete/error
  results, and discovery reason filtering).
- Fresh PostgreSQL 16 schema initialization and repeated migration passed.
- Worker evidence persistence, stale-port marking, OS clearing and port reappearance passed.
- API profile validation/persistence/list/detail and evidence/rollup queries passed.
- Real Nmap against a localhost mock HTTP server, inside a network-disabled
  container: service detected and http-title evidence retained.
- Python compilation, JavaScript syntax, both Compose configurations and diff checks passed.
- Not verified: browser rendering, real-camera accuracy gains, LAN overlay at runtime,
  full upstream end-to-end suite, or production deployment. No camera scan performed.

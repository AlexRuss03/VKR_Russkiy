# IPv6 Guard installation and operation

## Docker launch on Windows and Linux

### Prerequisites

Only Docker is required on the host: Docker Desktop using Linux containers on Windows, or Docker Engine with Compose 2.24+ on Linux. Start the engine before launching. The first build needs access to image registries, npm and PyPI. Docker builds Node.js 24 frontend assets and Python 3.11 dependencies inside the image.

```sh
docker version
docker compose version
docker info
```

### First start

1. Open a terminal in the project root containing `docker-compose.yml`.
2. Optional: copy `.env.example` to `.env` if it does not exist; do not overwrite existing credentials. Without a file, demo defaults work.
3. For a demonstration, ensure `GUARD_MODE=demo`; `.env` can explicitly select live mode.
4. Run:

```sh
docker compose config --quiet
docker compose up --build --detach --wait --wait-timeout 300
docker compose ps
```

5. Open **http://127.0.0.1:8000**. `/docs` serves API documentation. Check startup logs with `docker compose logs --tail=100 console`.

Compose waits for database/Redis health. The entrypoint creates `/app/data/tmp` and caches, runs `alembic upgrade head`, then launches Uvicorn with one worker. Migration failure stops startup. First demo startup trains a model before readiness succeeds. The wait timeout measures startup, not the preceding image build.

The default stack includes PostgreSQL/TimescaleDB and Redis; application code does not require enabling a Timescale extension. Database and Redis ports stay internal. The application filesystem is read-only except `/app/data`, owned by UID 10001. Temporary files and ML caches also use this directory. The source tree and `.env` are not mounted into the runtime container.

### Launch shortcuts and port changes

```bash
bash scripts/start.sh
bash scripts/start.sh --port 8080
bash scripts/start.sh --build-only
```

```powershell
.\scripts\start.ps1
.\scripts\start.ps1 -Port 8080
.\scripts\start.ps1 -BuildOnly
```

Both wrappers resolve the project root, check Docker availability and use the same Compose command. `--install` / `-Install` remain accepted for old callers, but install nothing on the host. Every start rebuilds changed layers. `--host` and `PYTHON_BIN` are no longer supported. For persistent port configuration set `GUARD_HTTP_PORT=8080` in `.env`; shortcut port overrides affect that invocation only. If PowerShell blocks script execution, use the direct Docker command above.

### Routine operations

```sh
docker compose logs -f console
docker compose exec console python scripts/preflight.py
docker compose exec console python -m alembic current
docker compose stop
docker compose start
docker compose down
```

`stop` preserves containers; `down` removes containers/networks and preserves named volumes. `down -v` deletes persistent state. After changing `.env`, run `docker compose up --detach --force-recreate --wait --wait-timeout 300`; `restart` alone does not reload environment values. After changing source, use `up --build` again.

Compose project names prefix the `guard-data`, `postgres-data` and `redis-data` volumes. Keep the same project name/directory when updating. Existing host `data/guard.db`, models and collector checkpoints are not automatically imported into these volumes; plan and verify a separate data migration before retiring a previous installation.

## Optional Linux systemd management

Docker's `restart: unless-stopped` normally handles restarts when the Docker daemon starts. If explicit systemd ownership is needed, the provided unit manages Compose rather than a native Python process.

Place this repository at `/opt/ipv6-guard`, configure `.env` there, then build the image before enabling the unit:

```sh
cd /opt/ipv6-guard
sudo docker compose build console
sudo install -m 644 deploy/ipv6-guard.service /etc/systemd/system/ipv6-guard.service
sudo systemctl daemon-reload
sudo systemctl enable --now ipv6-guard
sudo systemctl status ipv6-guard
```

The template assumes system Docker at `/usr/bin/docker` and the standard `docker.service`; adapt these paths for another installation. It executes Compose as root because it controls the Docker daemon. The application container still runs as UID 10001. `systemctl stop ipv6-guard` stops containers and retains volumes. Inspect application logs with `docker compose logs`, not just the oneshot unit journal. Do not separately manage the same stack while the unit is active.

## Telemetry and credential mounts

Live files must exist inside the container. Create an optional **docker-compose.override.yml** with required read-only mounts:

```yaml
services:
  console:
    volumes:
      - /srv/ipv6-guard/telemetry:/inputs:ro
      - /srv/ipv6-guard/credentials:/credentials:ro
    environment:
      GUARD_EVE_PATH: /inputs/eve.json
      GUARD_PACKET_PATH: /inputs/packets.jsonl
      GUARD_SSH_KEY: /credentials/collector_ed25519
      GUARD_SSH_KNOWN_HOSTS: /credentials/known_hosts
```

Use actual host paths (Windows paths must also be shared with Docker Desktop). UID 10001 must be able to read the files; do not make private keys public. Mount containing directories for rotating logs. For SFTP, `GUARD_EVE_PATH` is a remote appliance path, while key/known-host paths are container paths. Set `GUARD_INSTALL_TSHARK=true` in `.env` and rebuild for PCAP replay. No privileged capture or host networking is enabled.

For host-based HTTPS termination, adapt `deploy/nginx.conf.example`. Set `GUARD_SECURE_COOKIES=true`. Docker bridge connections may not appear as 127.0.0.1 inside Uvicorn: set `FORWARDED_ALLOW_IPS` in `.env` to the actual trusted proxy source address/network and verify HTTPS login and same-origin checks. Do not blindly trust all proxy sources. The optional Nginx template is separate infrastructure, not required for local Docker startup.

## Configuration reference

Compose passes `.env` values to the container. `GUARD_ENV_FILE` can select another service environment file; when using it, also pass that file through `docker compose --env-file PATH` for interpolation. External paths must refer to container locations. Relative application paths resolve from `/app`. Compose explicitly sets the database and Redis URLs to its internal services, overriding the same keys in `.env`.

| Variables | Meaning/default |
| --- | --- |
| GUARD_MODE | demo by default; live enables real adapters and authentication. |
| GUARD_DATABASE_URL | Set by Compose to its PostgreSQL service. SQLite remains available through a deliberate Compose override. |
| GUARD_REDIS_URL | Compose sets redis://redis:6379/0. |
| GUARD_HTTP_PORT | Published localhost port, default 8000; internal port remains 8000. |
| GUARD_INSTALL_TSHARK | false by default; true installs TShark during image build. |
| GUARD_ENV_FILE | Optional service env-file path, default .env. Pair with --env-file when selecting another file. |
| GUARD_DB_PASSWORD | Compose database/interpolation variable, not a native Settings field. |
| GUARD_ADMIN_USERNAME, GUARD_ADMIN_PASSWORD | Only application account; username defaults to admin and is configurable. Live password requires at least 12 characters. |
| GUARD_SECURE_COOKIES | false for local HTTP, true for HTTPS deployment. |
| GUARD_PFSENSE_URL, GUARD_PFSENSE_API_KEY | pfrest v2 HTTPS endpoint and backend credential. |
| GUARD_PFSENSE_ALIAS | Dedicated host alias, default IPV6_GUARD_BLOCKS. |
| GUARD_PFSENSE_VERIFY_TLS | true by default; verified TLS required for writes. |
| GUARD_PFSENSE_COMMISSIONED | false until ownership marker/rule/effective behavior are validated. |
| GUARD_INDEPENDENT_EXPIRY_VERIFIED | false until independent firewall expiry is tested; required for live Auto. |
| GUARD_EVE_PATH | Local EVE file, or remote EVE path when SFTP configured. |
| GUARD_SSH_HOST, GUARD_SSH_USER | Dedicated read-only SFTP source account. |
| GUARD_SSH_KEY, GUARD_SSH_KNOWN_HOSTS | Private key and pinned-host file readable by the runtime account. |
| GUARD_PACKET_PATH | JSONL metadata or existing PCAP/PCAPNG file. |
| GUARD_COLLECTOR_INTERFACE, GUARD_COLLECTOR_SENSOR | Defaults WAN/pfsense; must match model scope. |
| GUARD_COLLECTOR_SPOOL_BYTES | Durable buffer cap, default 1,073,741,824 bytes (1 GiB). |
| GUARD_TELEMETRY_STALE_SECONDS | Health freshness bound, default 30 seconds; policy checks also apply. |

UI refresh interval, appliance name and notification enablement are stored preferences. Protection policy and allowlists are also persisted. The only channel is `in_app`. Enable notifications in Settings to save future ML anomalies in the bell inbox. Demo and live inboxes are separate. Read state persists across restarts; notifications are retained for 90 days. Disabling notifications preserves existing entries and does not disable anomaly detection.

## Live commissioning

Follow [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) before enforcement:

1. Configure authentication/storage and read-only connectivity.
2. Supply Suricata EVE and complete packet-v1 metadata. EVE flow totals cannot provide all packet features.
3. Verify freshness, complete windows, sensor/interface labels and collector recovery.
4. Import/label curated windows, train a live candidate, review held-out metrics and explicitly activate it.
5. Commission the owned IPv6 host alias and ingress block rule; protect infrastructure prefixes.
6. Start with Notify, exercise Confirm, and verify actual table membership and revocation.
7. Enable Auto only after independently verified expiry/watchdog and all policy prerequisites.

Run `docker compose exec console python scripts/preflight.py` for read-only checks. It reports configuration/connectivity, not certification of model quality or enforcement. Global anomalies do not automatically justify blocking a source or /64. The console does not implement arbitrary packets-per-second shaping, state clearing, a firewall watchdog or HA failover.

## Maintenance and troubleshooting

### Updates

Back up before updating. Stop console writers, update the source while preserving `.env` and named volumes, rebuild and start:

```sh
docker compose stop console
docker compose build console
docker compose up --detach --wait --wait-timeout 300
docker compose exec console python -m alembic current
docker compose logs --tail=100 console
```

The startup entrypoint runs migrations automatically. Old databases created using `create_all` are handled by the existing idempotent initial migration. Changing `GUARD_DB_PASSWORD` does not rotate an initialized PostgreSQL user's password: coordinate database credential changes before recreating the console. Use a long URL-safe value because it is interpolated into the connection URL.

### Backups

Stop console writers, take a database dump, and copy it without host-shell binary redirection:

```sh
docker compose stop console
docker compose exec database pg_dump -U guard -d guard -Fc -f /tmp/guard.dump
docker compose cp database:/tmp/guard.dump ./data/guard.dump
docker compose cp console:/app/data ./data/application-backup
docker compose exec database rm /tmp/guard.dump
docker compose start console
```

Create the host backup directory first. Preserve protected `.env`/credentials separately and retain a consistent Redis volume snapshot if replay recovery is required. Use fresh backup destinations to avoid nesting copies. Docker volumes are not a backup by themselves. Restore PostgreSQL and application state together, start in Notify mode, and reconcile action state before allowing enforcement. Do not use `down -v` as an update procedure.

### Troubleshooting

| Symptom | Action |
| --- | --- |
| Docker daemon unavailable / missing named pipe | Start Docker Desktop with Linux containers or start the Linux Docker service. |
| env_file.required rejected | Use Compose 2.24+ with `docker compose`, not legacy `docker-compose`. |
| Build download fails | Check registry, npm/PyPI connectivity and Docker proxy settings, then rebuild. |
| Startup is unhealthy | Inspect `docker compose logs --tail=100`; migration, live password or model initialization errors appear there. |
| Port occupied | Set GUARD_HTTP_PORT to an available port and recreate the console. |
| Data appears missing | Check Compose project name and volumes; old host data is not imported automatically. |
| Database authentication fails after password edit | Restore the original value or perform coordinated PostgreSQL password rotation. |
| Read-only filesystem error | Put writable runtime/cache paths under /app/data; input mounts should remain read-only. |
| EVE/key file unavailable | Check the container path, read-only bind mount and UID 10001 read permissions. |
| HTTPS login or mutations fail | Check Secure cookies, forwarded scheme, trusted proxy address and Host preservation. |

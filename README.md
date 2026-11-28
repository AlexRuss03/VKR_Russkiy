# IPv6 Guard

A **desktop-only** pfSense-style web console for IPv6 DDoS monitoring, machine-learning analysis, and controlled firewall protection.

## Start with Docker

Install and start **Docker Desktop with Linux containers** on Windows, or Docker Engine with the **Compose plugin 2.24+** on Linux. Host Python, Node.js and npm are not required.

From the project root:

```sh
docker compose up --build --detach --wait --wait-timeout 300
```

Open **http://127.0.0.1:8000**. Docker builds the frontend, installs Python dependencies, starts PostgreSQL and Redis, runs Alembic migrations, and starts one Uvicorn worker serving both UI and API. The first build downloads dependencies and may take several minutes.

Without `.env`, startup uses Demo mode: simulated traffic/firewall actions and real ML. An existing `.env` is respected; keep `GUARD_MODE=demo` for a simulation. To customize settings, copy `.env.example` to `.env` only if `.env` does not already exist. Set `GUARD_HTTP_PORT=8080` there to change the localhost port.

Optional shortcuts perform the same Docker startup:

```powershell
.\scripts\start.ps1
```

```bash
bash scripts/start.sh
```

Stop with `docker compose down`; named volumes retain application data, PostgreSQL and Redis. **Do not add `-v` unless you intend to erase these volumes.** Closing the terminal does not stop the containers. Restart after source changes using the startup command above.

See [INSTRUCTIONS.md](INSTRUCTIONS.md) for Docker operations, optional systemd management of Compose, live-input mounts, backups and troubleshooting.

## Live deployment

Use the same Docker workflow and follow [the commissioning guide](docs/DEPLOYMENT.md). Live mode requires a strong administrator password and commissioned telemetry/firewall integration. Configure HTTPS for remote access. The default console port is bound to localhost; PostgreSQL and Redis are not published to the host.

The console runs as UID 10001 with a read-only root filesystem and writable `/app/data`. Named volumes are separate from any existing host `data/` directory; Docker startup does not import a former SQLite installation automatically.

The current console runs the API and independently scheduled processing modules in **one application process**, with inference/training offloaded from the event loop. Use **one Uvicorn worker**; multiple workers would duplicate collectors and policy timers. Suricata itself runs independently on pfSense. Redis gives collection replay durability; the prototype does not claim a distributed, highly available ML platform.

## API and data

Interactive API documentation: `/docs`. OpenAPI: `/openapi.json`.

PostgreSQL stores records in `postgres-data`; server-owned models and collector state live in `/app/data` in `guard-data`. Secrets belong in `.env` or the deployment secret store. Back up the database, collector spool/checkpoints, and `data/models` together. Do not import untrusted pickle/joblib artifacts; the app accepts feature-window JSON and trains its own artifacts.

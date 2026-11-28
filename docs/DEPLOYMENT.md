# Live commissioning

For Docker-only launch on Windows/Linux, optional systemd management of Compose and troubleshooting, start with [INSTRUCTIONS.md](../INSTRUCTIONS.md). This document covers the appliance and live-telemetry commissioning that follows application installation.

## Prerequisites

- Record the exact pfSense edition/version, Suricata version, and pfrest REST API v2 package version. The API is an unofficial provider; validate the installed endpoints rather than assuming compatibility across upgrades.
- Run the application on a companion host. Do not install the Python/ML dependency tree onto pfSense.
- Use the management network, HTTPS with a trusted certificate, and a provider account limited to the commissioned alias and required read/apply endpoints.
- Set `GUARD_MODE=live`, a unique administrator password of at least 12 characters, and `GUARD_SECURE_COOKIES=true` behind HTTPS. Only the configured administrator can sign in. Existing sessions with any other role are rejected; obsolete account password settings have no effect and can be removed from `.env`. Configure a strong database password for Compose; its fallback is only for local demo use.

## EVE collection

Set `GUARD_EVE_PATH` to a local EVE JSONL file, or to the remote per-interface EVE path together with `GUARD_SSH_HOST`, `GUARD_SSH_USER`, `GUARD_SSH_KEY`, and `GUARD_SSH_KNOWN_HOSTS`. Use a dedicated non-root/non-admin account with read permission on current and rotated logs. Pin the SSH host key. The collector does not silently fall back to a privileged account.

Keep rotated logs uncompressed and readable longer than the intended outage recovery period. The collector drains rotations, retains partial lines, checkpoints offsets, deduplicates replay, and stops advancing checkpoints when its 1 GiB spool is full. Source-log deletion can still make recovery impossible; the GUI exposes collection errors. No claim of losslessness extends beyond source retention and buffer capacity.

Set `GUARD_COLLECTOR_SENSOR` and `GUARD_COLLECTOR_INTERFACE` consistently with training data. Configure `GUARD_REDIS_URL` for durable stream handoff. Redis 6.2+ is required; Compose uses Redis 7.4 with AOF persistence and `noeviction`. The live stream is `suricata:events`; demo streams are separate. Consumers ACK only after successful persistence. The database event ID is the downstream deduplication key.

## Packet metadata and ML

EVE flow totals cannot recover precise five-second packet timing or every IPv6 header measurement. Provide complete packet-v1 JSONL through `GUARD_PACKET_PATH`, or replay a PCAP/PCAPNG with TShark installed. The adapter reads existing captures; it never silently starts privileged live capture. Use a separately commissioned mirror-port capture/metadata exporter for ongoing packet measurements.

Metadata records include timezone-bearing timestamp, source/destination IPv6, protocol, frame length, ports, SYN/ACK booleans, ICMPv6 type, extension-header list and fragmentation boolean. Missing measurements mark windows incomplete. See `config/features.yaml` and `src/telemetry/tshark.py`.

In Machine Learning → Models & training, import labeled JSON windows or label observed windows. Train on curated normal traffic and validate against separate mixed attack/normal periods. Models must match deployment mode, sensor, interface, feature order, and profile. Only internal artifacts can be activated. Demo models are never automatically reused in live mode.

## Firewall commissioning

1. Create a dedicated **host alias**, default name `IPV6_GUARD_BLOCKS`, with description containing the ownership marker `IPv6 Guard`.
2. Create an IPv6 ingress block rule using that alias as its source on the selected interface. Verify ordering and effect in the lab. The application does not create/reorder unrelated firewall rules.
3. Set `GUARD_PFSENSE_URL`, `GUARD_PFSENSE_API_KEY`, and `GUARD_PFSENSE_ALIAS`. Keep TLS verification enabled. Verify read-only connectivity in Settings.
4. Add management, gateway, DNS, NTP, and other infrastructure prefixes to Protection → Policies/Allowlist.
5. Verify the rule manually and set `GUARD_PFSENSE_COMMISSIONED=true`. Begin in Notify, then exercise Confirm.
6. Test creation, effective table read-back, revocation, timeout ambiguity, and restart recovery. Mutation uses a freshly resolved alias ID, followed by apply-status and `/diagnostics/table?id=<alias>` verification.
7. For production Auto, demonstrate independently functioning expiry/watchdog behavior before setting `GUARD_INDEPENDENT_EXPIRY_VERIFIED=true`. This application does **not** install that firewall-side mechanism. Without it, use Notify/Confirm and understand that TTL cleanup is best effort during a companion/API outage.

Auto requires fresh, complete telemetry and three distinct consecutive five-second windows for the same source, plus source-specific corroboration, threshold, allowlist, cooldown and active-action limits. Current live attribution requires a nearby Suricata IPv6 DDoS alert for the leading observed source. An aggregate ML anomaly without this corroboration remains informational. `/64` feature aggregation never becomes automatic `/64` blocking.

Application-owned alias entries are added or removed idempotently. An uncertain write is never called active. A revoke failure remains unresolved and is retried by expiry reconciliation. Existing connection states are not cleared automatically. Rate shaping is not exposed until a provider-specific bandwidth profile is implemented and validated; packets/s are not interchangeable with bits/s.

## Operations

- `/health/live` checks the application process; `/health/ready` checks storage readiness and reports firewall connectivity. Service-level health is shown separately in the console.
- `/metrics` requires an authenticated user in live mode. Scraping may use a session cookie issued through `/api/v1/auth/login`.
- Raw events/flows retain seven days; traffic/windows retain ninety days. Audit and action evidence are retained separately. Size storage for the actual traffic rate.
- Stop the application before filesystem-level SQLite backup; back up the whole data directory. For PostgreSQL, use a consistent database backup plus collector/model snapshots. Restore in Notify mode and reconcile action state before enabling enforcement.
- After appliance/API upgrades, redo alias and effective-table verification in a lab before resuming writes.

## Validation still requiring your environment

Actual pfSense/SFTP connectivity, API permissions, rule ordering, effective live blocking, packet capture accuracy/loss, independent expiry, and sustained-load performance require the target lab. Verify these deployment properties against the target appliance before enabling enforcement.
